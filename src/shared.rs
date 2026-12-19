use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pnet::util::MacAddr;

/// Pasif/aktif trafikte gorulmeyen hedefler bu sureden sonra spoof listesinden
/// cikarilir. Tek hedef modunda kilitli cihazlar bu sureden muaftir.
pub const TARGET_TTL: Duration = Duration::from_secs(600);

pub trait MutexExt<T> {
    fn lock_ok(&self) -> MutexGuard<'_, T>;
    /// Kilit zehirlenmişse içeriği kurtarır; yalnızca kilit meşgulse `None`.
    fn try_lock_ok(&self) -> Option<MutexGuard<'_, T>>;
}

impl<T> MutexExt<T> for Mutex<T> {
    fn lock_ok(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn try_lock_ok(&self) -> Option<MutexGuard<'_, T>> {
        match self.try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }
}

/// Picker ve durum ekraninda gosterilen cihaz (IPv4 veya IPv6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub ip: IpAddr,
    pub mac: MacAddr,
}

#[derive(Clone, Copy, Debug)]
pub struct TargetEntry {
    pub mac: MacAddr,
    pub last_seen: Instant,
    /// Kesif sirasi; picker listesinde yeni cihazlar en alta eklenir.
    pub first_seen: u64,
}

/// Uygulamanin calisma (saldiri) modu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttackMode {
    /// Yalnizca secilen cihaz(lar)i kes.
    Single,
    /// Secilen cihaz(lar) haric agdaki herkesi kes (korunan cihazlar).
    ExceptOne,
    /// Agdaki herkesi kes.
    Everyone,
    /// Secilenlere yuksek oncelik ver; digerleri sinirli hizla internete devam etsin.
    Priority,
}

pub struct Shared {
    pub running: AtomicBool,
    /// Hedefler onaylanıp saldırı başladıktan sonra true olur. Okuyucu
    /// anlık ARP/NDP cevaplarını bundan önce göndermez.
    pub attack_active: AtomicBool,
    pub targets: Mutex<HashMap<Ipv4Addr, TargetEntry>>,
    pub targets_v6: Mutex<HashMap<Ipv6Addr, TargetEntry>>,
    pinned_list: Mutex<Vec<Device>>,
    pinned_macs: Mutex<HashSet<MacAddr>>,
    pinned_active: AtomicBool,
    excluded_list: Mutex<Vec<Device>>,
    excluded_macs: Mutex<HashSet<MacAddr>>,
    excluded_active: AtomicBool,
    /// Excluded listesi "korunan" degil "oncelikli" cihazlar olarak kullaniliyor mu?
    priority_active: AtomicBool,
    /// Bant onceligi modunda onceliksiz cihaz basina hiz siniri (kbit/s).
    pub qos_limit_kbit: AtomicU64,
    /// Yeni cihazlara verilen artan kesif numarasi.
    discovery_seq: AtomicU64,
    pub scan_cycles: AtomicU64,
    pub spoof_packets: AtomicU64,
    pub instant_replies: AtomicU64,
    pub discovery_events: AtomicU64,
    pub scan_quiet: Duration,
    pub start_time: Instant,

    pub reader_alive: AtomicBool,
    pub sender_alive: AtomicBool,
    pub bg_alive: AtomicBool,
    pub display_alive: AtomicBool,
}

impl Shared {
    pub fn new(scan_quiet: Duration) -> Self {
        Self {
            running: AtomicBool::new(true),
            attack_active: AtomicBool::new(false),
            targets: Mutex::new(HashMap::new()),
            targets_v6: Mutex::new(HashMap::new()),
            pinned_list: Mutex::new(Vec::new()),
            pinned_macs: Mutex::new(HashSet::new()),
            pinned_active: AtomicBool::new(false),
            excluded_list: Mutex::new(Vec::new()),
            excluded_macs: Mutex::new(HashSet::new()),
            excluded_active: AtomicBool::new(false),
            priority_active: AtomicBool::new(false),
            qos_limit_kbit: AtomicU64::new(0),
            discovery_seq: AtomicU64::new(0),
            scan_cycles: AtomicU64::new(0),
            spoof_packets: AtomicU64::new(0),
            instant_replies: AtomicU64::new(0),
            discovery_events: AtomicU64::new(0),
            scan_quiet,
            start_time: Instant::now(),
            reader_alive: AtomicBool::new(true),
            sender_alive: AtomicBool::new(true),
            bg_alive: AtomicBool::new(true),
            display_alive: AtomicBool::new(true),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn is_attack_active(&self) -> bool {
        self.attack_active.load(Ordering::Acquire)
    }

    /// Hedef listelerini mod filtresine (`is_mac_allowed`) gore budar.
    /// Mod secimi degistikten hemen sonra cagrilir.
    pub fn retain_allowed(&self) {
        let pinned = self.pinned_macs_for_prune();
        let excluded = if self.excluded_active.load(Ordering::Acquire) {
            Some(self.excluded_macs.lock_ok().clone())
        } else {
            None
        };
        let allowed = |mac: MacAddr| {
            if let Some(pinned) = &pinned {
                pinned.contains(&mac)
            } else if let Some(excluded) = &excluded {
                !excluded.contains(&mac)
            } else {
                true
            }
        };
        self.targets.lock_ok().retain(|_, e| allowed(e.mac));
        self.targets_v6.lock_ok().retain(|_, e| allowed(e.mac));
    }

    /// Picker'da gosterilecek/korunacak MAC filtresi.
    /// Tek hedef modunda yalnizca kilitliler, hedef haric modunda korunanlar disindakiler.
    pub fn is_mac_allowed(&self, mac: MacAddr) -> bool {
        if self.pinned_active.load(Ordering::Acquire) {
            return self.pinned_macs.lock_ok().contains(&mac);
        }
        if self.excluded_active.load(Ordering::Acquire) {
            return !self.excluded_macs.lock_ok().contains(&mac);
        }
        true
    }

    /// IPv4 cihazi kaydeder. Yeni cihaz veya MAC degisimi `discovery_events`i artirir.
    pub fn record_v4(&self, ip: Ipv4Addr, mac: MacAddr) -> bool {
        if !self.is_mac_allowed(mac) {
            return false;
        }
        let mut changed = false;
        let now = Instant::now();
        {
            let mut targets = self.targets.lock_ok();
            match targets.get_mut(&ip) {
                Some(entry) => {
                    entry.last_seen = now;
                    if entry.mac != mac {
                        entry.mac = mac;
                        entry.first_seen = self.discovery_seq.fetch_add(1, Ordering::Relaxed);
                        changed = true;
                    }
                }
                None => {
                    let first_seen = self.discovery_seq.fetch_add(1, Ordering::Relaxed);
                    targets.insert(
                        ip,
                        TargetEntry {
                            mac,
                            last_seen: now,
                            first_seen,
                        },
                    );
                    changed = true;
                }
            }
        }
        if changed {
            self.discovery_events.fetch_add(1, Ordering::Relaxed);
        }
        changed
    }

    /// IPv6 cihazi kaydeder. Yeni cihaz veya MAC degisimi `discovery_events`i artirir.
    pub fn record_v6(&self, ip: Ipv6Addr, mac: MacAddr) -> bool {
        if !self.is_mac_allowed(mac) {
            return false;
        }
        let mut changed = false;
        let now = Instant::now();
        {
            let mut targets = self.targets_v6.lock_ok();
            match targets.get_mut(&ip) {
                Some(entry) => {
                    entry.last_seen = now;
                    if entry.mac != mac {
                        entry.mac = mac;
                        entry.first_seen = self.discovery_seq.fetch_add(1, Ordering::Relaxed);
                        changed = true;
                    }
                }
                None => {
                    let first_seen = self.discovery_seq.fetch_add(1, Ordering::Relaxed);
                    targets.insert(
                        ip,
                        TargetEntry {
                            mac,
                            last_seen: now,
                            first_seen,
                        },
                    );
                    changed = true;
                }
            }
        }
        if changed {
            self.discovery_events.fetch_add(1, Ordering::Relaxed);
        }
        changed
    }

    fn pinned_macs_for_prune(&self) -> Option<HashSet<MacAddr>> {
        if self.pinned_active.load(Ordering::Acquire) {
            Some(self.pinned_macs.lock_ok().clone())
        } else {
            None
        }
    }

    /// IPv4 hedeflerinin anlik goruntusu. `prune` true ise TTL'i dolmus
    /// (tek hedef modunda kilitli olmayan) kayitlar temizlenir.
    pub fn snapshot_targets_v4(&self, prune: bool) -> Vec<(Ipv4Addr, MacAddr)> {
        let pinned = if prune {
            self.pinned_macs_for_prune()
        } else {
            None
        };
        let mut map = self.targets.lock_ok();
        if prune {
            map.retain(|_, e| {
                e.last_seen.elapsed() <= TARGET_TTL
                    || pinned.as_ref().is_some_and(|set| set.contains(&e.mac))
            });
        }
        map.iter().map(|(ip, e)| (*ip, e.mac)).collect()
    }

    pub fn snapshot_targets_v6(&self, prune: bool) -> Vec<(Ipv6Addr, MacAddr)> {
        let pinned = if prune {
            self.pinned_macs_for_prune()
        } else {
            None
        };
        let mut map = self.targets_v6.lock_ok();
        if prune {
            map.retain(|_, e| {
                e.last_seen.elapsed() <= TARGET_TTL
                    || pinned.as_ref().is_some_and(|set| set.contains(&e.mac))
            });
        }
        map.iter().map(|(ip, e)| (*ip, e.mac)).collect()
    }

    /// Picker icin cihazlari kesif sirasina gore dondurur. Ayni MAC'in IPv4
    /// ve IPv6 kayitlari birlestirilir; IPv4 adresi tercih edilir. Yeni
    /// kesfedilen cihazlar listenin sonuna eklenir.
    pub fn snapshot_devices(&self, prune: bool) -> Vec<Device> {
        let pinned = if prune {
            self.pinned_macs_for_prune()
        } else {
            None
        };
        let mut targets = self.targets.lock_ok();
        let mut targets_v6 = self.targets_v6.lock_ok();
        if prune {
            let keep = |entry: &TargetEntry| {
                entry.last_seen.elapsed() <= TARGET_TTL
                    || pinned.as_ref().is_some_and(|set| set.contains(&entry.mac))
            };
            targets.retain(|_, entry| keep(entry));
            targets_v6.retain(|_, entry| keep(entry));
        }

        // (kesif sirasi, secilen IP'nin sirasi, gosterilecek cihaz)
        let mut merged: HashMap<MacAddr, (u64, u64, Device)> = HashMap::new();
        let mut record = |entry: &TargetEntry, ip: IpAddr| {
            let device = Device { ip, mac: entry.mac };
            match merged.entry(entry.mac) {
                Entry::Occupied(mut slot) => {
                    let (order_seq, candidate_seq, existing) = slot.get_mut();
                    *order_seq = (*order_seq).min(entry.first_seen);
                    let existing_v4 = matches!(existing.ip, IpAddr::V4(_));
                    let candidate_v4 = matches!(ip, IpAddr::V4(_));
                    let replace = match (existing_v4, candidate_v4) {
                        // Ayni MAC icin IPv4 kaydi varsa IPv6 yerine onu goster.
                        (false, true) => true,
                        (true, false) => false,
                        _ => {
                            entry.first_seen < *candidate_seq
                                || (entry.first_seen == *candidate_seq && ip < existing.ip)
                        }
                    };
                    if replace {
                        *candidate_seq = entry.first_seen;
                        existing.ip = ip;
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert((entry.first_seen, entry.first_seen, device));
                }
            }
        };
        for (ip, entry) in targets.iter() {
            record(entry, IpAddr::V4(*ip));
        }
        for (ip, entry) in targets_v6.iter() {
            record(entry, IpAddr::V6(*ip));
        }
        drop(record);

        let mut list: Vec<(u64, Device)> = merged
            .into_values()
            .map(|(order_seq, _, device)| (order_seq, device))
            .collect();
        list.sort_by_key(|(seq, _)| *seq);
        list.into_iter().map(|(_, device)| device).collect()
    }

    pub fn pinned_targets(&self) -> Vec<Device> {
        self.pinned_list.lock_ok().clone()
    }

    pub fn excluded_targets(&self) -> Vec<Device> {
        self.excluded_list.lock_ok().clone()
    }

    pub fn pinned_mode(&self) -> bool {
        self.pinned_active.load(Ordering::Acquire)
    }

    pub fn excluded_mode(&self) -> bool {
        self.excluded_active.load(Ordering::Acquire)
    }

    pub fn priority_mode(&self) -> bool {
        self.priority_active.load(Ordering::Acquire)
    }

    pub fn set_pinned(&self, targets: Vec<Device>) {
        let macs: HashSet<MacAddr> = targets.iter().map(|d| d.mac).collect();
        let active = !targets.is_empty();
        *self.pinned_list.lock_ok() = targets;
        *self.pinned_macs.lock_ok() = macs;
        self.pinned_active.store(active, Ordering::Release);
        self.priority_active.store(false, Ordering::Release);
    }

    pub fn set_excluded(&self, targets: Vec<Device>) {
        let macs: HashSet<MacAddr> = targets.iter().map(|d| d.mac).collect();
        let active = !targets.is_empty();
        *self.excluded_list.lock_ok() = targets;
        *self.excluded_macs.lock_ok() = macs;
        self.excluded_active.store(active, Ordering::Release);
        self.priority_active.store(false, Ordering::Release);
    }

    /// Bant onceligi modunda secilen cihazlari "dokunulmaz/oncelikli" yapar.
    /// Bunlar spoof ve QoS sinirlamasindan muaf tutulur; digerleri excluded
    /// kapsamiymis gibi ele alinir.
    pub fn set_prioritized(&self, targets: Vec<Device>) {
        let macs: HashSet<MacAddr> = targets.iter().map(|d| d.mac).collect();
        let active = !targets.is_empty();
        *self.excluded_list.lock_ok() = targets;
        *self.excluded_macs.lock_ok() = macs;
        self.excluded_active.store(active, Ordering::Release);
        self.priority_active.store(active, Ordering::Release);
    }

    /// Hedefli bir modda kesilecek bir cihazin IPv6 adresi henuz ogrenilmediyse
    /// true doner. "Herkesi kes" modunda kesif gerekmez.
    pub fn v6_discovery_needed(&self) -> bool {
        let pinned_active = self.pinned_active.load(Ordering::Acquire);
        let excluded_active = self.excluded_active.load(Ordering::Acquire);
        if !pinned_active && !excluded_active {
            return false;
        }

        let known_v6: HashSet<MacAddr> = self
            .snapshot_targets_v6(true)
            .into_iter()
            .map(|(_, mac)| mac)
            .collect();

        if pinned_active {
            let pinned = self.pinned_macs.lock_ok();
            if pinned.is_empty() {
                return false;
            }
            return pinned.iter().any(|mac| !known_v6.contains(mac));
        }

        let excluded = self.excluded_macs.lock_ok().clone();
        let any_victim_v6 = known_v6.iter().any(|mac| !excluded.contains(mac));
        if !any_victim_v6 {
            // IPv6-only cihazlari kesfedebilmek icin ff02::1'e echo gonder.
            return true;
        }
        self.snapshot_targets_v4(true)
            .iter()
            .any(|(_, mac)| !excluded.contains(mac) && !known_v6.contains(mac))
    }

    pub fn alive_count(&self) -> u32 {
        let mut n = 0;
        if self.reader_alive.load(Ordering::SeqCst) {
            n += 1;
        }
        if self.sender_alive.load(Ordering::SeqCst) {
            n += 1;
        }
        if self.bg_alive.load(Ordering::SeqCst) {
            n += 1;
        }
        if self.display_alive.load(Ordering::SeqCst) {
            n += 1;
        }
        n
    }

    pub fn alive_report(&self) -> String {
        format!(
            "reader={} sender={} bg={} display={}",
            self.reader_alive.load(Ordering::SeqCst),
            self.sender_alive.load(Ordering::SeqCst),
            self.bg_alive.load(Ordering::SeqCst),
            self.display_alive.load(Ordering::SeqCst),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: MacAddr = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x0a);
    const MAC_B: MacAddr = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x0b);

    #[test]
    fn record_updates_events_and_filters_membership() {
        let shared = Shared::new(Duration::from_millis(10));
        let ip = Ipv4Addr::new(192, 168, 1, 10);
        assert!(shared.record_v4(ip, MAC_A));
        assert_eq!(shared.discovery_events.load(Ordering::Relaxed), 1);
        // Ayni MAC tekrar gorulunce olay artmaz, last_seen tazelenir.
        assert!(!shared.record_v4(ip, MAC_A));
        assert_eq!(shared.discovery_events.load(Ordering::Relaxed), 1);
        // MAC degisimi olay artirir.
        assert!(shared.record_v4(ip, MAC_B));
        assert_eq!(shared.discovery_events.load(Ordering::Relaxed), 2);

        shared.set_pinned(vec![Device {
            ip: IpAddr::V4(ip),
            mac: MAC_B,
        }]);
        assert!(shared.is_mac_allowed(MAC_B));
        assert!(!shared.is_mac_allowed(MAC_A));
        assert!(!shared.record_v4(Ipv4Addr::new(192, 168, 1, 11), MAC_A));
        assert!(shared.record_v4(Ipv4Addr::new(192, 168, 1, 11), MAC_B));

        let shared2 = Shared::new(Duration::from_millis(10));
        shared2.set_excluded(vec![Device {
            ip: IpAddr::V4(ip),
            mac: MAC_A,
        }]);
        assert!(!shared2.is_mac_allowed(MAC_A));
        assert!(shared2.is_mac_allowed(MAC_B));
        assert!(!shared2.record_v4(ip, MAC_A));
        assert!(shared2.record_v4(ip, MAC_B));
    }

    #[test]
    fn snapshot_devices_keeps_discovery_order_and_prefers_ipv4() {
        let shared = Shared::new(Duration::from_millis(10));
        let mac_a = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x21);
        let mac_b = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x22);
        let ip_a_old = Ipv4Addr::new(192, 168, 1, 20);
        let ip_a_new = Ipv4Addr::new(192, 168, 1, 10);
        let ip_b = Ipv4Addr::new(192, 168, 1, 30);
        let v6_b = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x22);

        shared.record_v4(ip_a_old, mac_a);
        shared.record_v4(ip_a_new, mac_a);
        shared.record_v6(v6_b, mac_b);
        shared.record_v4(ip_b, mac_b);

        assert_eq!(
            shared.snapshot_devices(false),
            vec![
                Device {
                    ip: IpAddr::V4(ip_a_old),
                    mac: mac_a,
                },
                Device {
                    ip: IpAddr::V4(ip_b),
                    mac: mac_b,
                },
            ]
        );
    }

    #[test]
    fn ttl_prunes_stale_entries_except_pinned() {
        let shared = Shared::new(Duration::from_millis(10));
        let ip_a = Ipv4Addr::new(192, 168, 1, 20);
        let ip_b = Ipv4Addr::new(192, 168, 1, 21);
        shared.record_v4(ip_a, MAC_A);
        shared.record_v4(ip_b, MAC_B);
        {
            let mut map = shared.targets.lock_ok();
            for entry in map.values_mut() {
                entry.last_seen = Instant::now() - TARGET_TTL - Duration::from_secs(1);
            }
        }
        // Pinned degilse bayat kayitlar temizlenir.
        assert!(shared.snapshot_targets_v4(true).is_empty());

        shared.record_v4(ip_a, MAC_A);
        shared.set_pinned(vec![Device {
            ip: IpAddr::V4(ip_a),
            mac: MAC_A,
        }]);
        {
            let mut map = shared.targets.lock_ok();
            map.get_mut(&ip_a).unwrap().last_seen =
                Instant::now() - TARGET_TTL - Duration::from_secs(1);
        }
        // Pinned cihaz TTL'den muaf tutulur.
        let active = shared.snapshot_targets_v4(true);
        assert_eq!(active, vec![(ip_a, MAC_A)]);
    }

    #[test]
    fn retain_allowed_prunes_existing_entries_by_mode() {
        let ip_a = Ipv4Addr::new(192, 168, 1, 50);
        let ip_b = Ipv4Addr::new(192, 168, 1, 51);
        let v6_a = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x50);
        let v6_b = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x51);

        let pinned = Shared::new(Duration::from_millis(10));
        pinned.record_v4(ip_a, MAC_A);
        pinned.record_v4(ip_b, MAC_B);
        pinned.record_v6(v6_a, MAC_A);
        pinned.record_v6(v6_b, MAC_B);
        pinned.set_pinned(vec![Device {
            ip: IpAddr::V4(ip_a),
            mac: MAC_A,
        }]);
        pinned.retain_allowed();
        assert_eq!(pinned.snapshot_targets_v4(false), vec![(ip_a, MAC_A)]);
        assert_eq!(pinned.snapshot_targets_v6(false), vec![(v6_a, MAC_A)]);

        let excluded = Shared::new(Duration::from_millis(10));
        excluded.record_v4(ip_a, MAC_A);
        excluded.record_v4(ip_b, MAC_B);
        excluded.record_v6(v6_a, MAC_A);
        excluded.record_v6(v6_b, MAC_B);
        excluded.set_excluded(vec![Device {
            ip: IpAddr::V4(ip_a),
            mac: MAC_A,
        }]);
        excluded.retain_allowed();
        assert_eq!(excluded.snapshot_targets_v4(false), vec![(ip_b, MAC_B)]);
        assert_eq!(excluded.snapshot_targets_v6(false), vec![(v6_b, MAC_B)]);
        assert!(!pinned.is_attack_active());
    }

    #[test]
    fn priority_mode_excludes_prioritized_devices_from_spoof_scope() {
        let shared = Shared::new(Duration::from_millis(10));
        let ip_a = Ipv4Addr::new(192, 168, 1, 60);
        let ip_b = Ipv4Addr::new(192, 168, 1, 61);
        let v6_a = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x60);
        shared.record_v4(ip_a, MAC_A);
        shared.record_v4(ip_b, MAC_B);
        shared.record_v6(v6_a, MAC_A);

        assert!(!shared.priority_mode());
        shared.set_prioritized(vec![Device {
            ip: IpAddr::V4(ip_a),
            mac: MAC_A,
        }]);
        assert!(shared.priority_mode());
        assert!(shared.excluded_mode());
        // Oncelik modu artik IPv6'yi de kapsar; onceliksiz cihazlarin v6 adresi gerekir.
        assert!(shared.v6_discovery_needed());
        assert!(!shared.is_mac_allowed(MAC_A));
        assert!(shared.is_mac_allowed(MAC_B));
        shared.retain_allowed();
        assert_eq!(shared.snapshot_targets_v4(false), vec![(ip_b, MAC_B)]);
        assert!(shared.snapshot_targets_v6(false).is_empty());
        assert!(!shared.record_v4(Ipv4Addr::new(192, 168, 1, 62), MAC_A));

        // Baska bir moda gecince oncelik bayragi temizlenir.
        shared.set_excluded(vec![Device {
            ip: IpAddr::V4(ip_b),
            mac: MAC_B,
        }]);
        assert!(!shared.priority_mode());
        assert!(shared.excluded_mode());
    }

    #[test]
    fn v6_discovery_needed_modes() {
        let shared = Shared::new(Duration::from_millis(10));
        let pinned_ip = Ipv4Addr::new(192, 168, 1, 30);
        let victim_mac = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x30);
        // Herkes modu: kesif gerekmez.
        assert!(!shared.v6_discovery_needed());

        shared.set_pinned(vec![Device {
            ip: IpAddr::V4(pinned_ip),
            mac: victim_mac,
        }]);
        assert!(shared.v6_discovery_needed());
        let victim_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x30);
        shared.record_v6(victim_v6, victim_mac);
        assert!(!shared.v6_discovery_needed());

        // Hedef haric modu, hic v6 kaydi yoksa echo ister.
        let shared2 = Shared::new(Duration::from_millis(10));
        let protected_mac = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x40);
        shared2.set_excluded(vec![Device {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 40)),
            mac: protected_mac,
        }]);
        assert!(shared2.v6_discovery_needed());
        shared2.record_v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x40), protected_mac);
        // Korunan cihazin v6 kaydi kaydedilmez; hala kesilecek v6 cihaz yok.
        assert!(shared2.v6_discovery_needed());
    }
}
