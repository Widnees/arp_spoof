use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pnet::datalink::DataLinkSender;

use crate::net::NetworkInfo;
use crate::packet::{
    build_arp_request, build_arp_request_unicast, build_icmpv6_echo_request, ALL_NODES_V6,
    IPV6_PACKET_SIZE, PACKET_SIZE,
};
use crate::shared::{MutexExt, Shared};

pub const DEFAULT_QUIET_MS: u64 = 600;
pub const INITIAL_SCAN_WAIT_MS: u64 = 6_000;
pub const BG_SCAN_WAIT_MS: u64 = 2_000;
/// Picker arka plan taramasi araliksiz denemeye yakin calisir; iki tur
/// arasindaki kisa bosluk agi bogmadan tekrar deneme sansi verir.
pub const PICKER_SCAN_INTERVAL_MS: u64 = 150;
/// `--discover` iki turu arasinda cevaplarin islenmesi icin kisa bekleme.
pub const DISCOVER_PASS_GAP_MS: u64 = 100;
/// Saldiri basladiktan sonra ilk ek tarama; picker'da kacirilan cihazlar
/// icin hizli ikinci sans.
pub const FOLLOWUP_SCAN_DELAY_MS: u64 = 1_000;
pub const SCAN_INTERVAL_MS: u64 = 60_000;
/// `--discover` tek atislik rapor oldugu icin kaybolan ARP/echo cevaplarini
/// yakalamak amaciyla iki tur tarar. Diger modlar arka planda zaten yineler.
pub const DISCOVER_PASSES: u32 = 2;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanStats {
    /// Bilinmeyen adreslere gonderilen broadcast ARP istekleri.
    pub probed: usize,
    /// Daha once bu calismada kesfedilen IPv4 cihazlara gonderilen tekil
    /// (unicast) ARP yenilemeleri.
    pub refreshed: usize,
    /// Yerel/gateway/bilinen adresler gibi broadcast ile atlananlar.
    pub skipped: usize,
}

impl ScanStats {
    pub fn merge(&mut self, other: ScanStats) {
        self.probed += other.probed;
        self.refreshed += other.refreshed;
        self.skipped += other.skipped;
    }
}

/// `cancel` bayrağı true olursa iptal edilmiş sayılır.
fn cancel_requested(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// `total` suresi boyunca calisir; kapatma sinyali veya iptal bayragi gelirse
/// erken false doner.
pub fn interruptible_sleep(shared: &Shared, total: Duration, cancel: Option<&AtomicBool>) -> bool {
    let deadline = Instant::now() + total;
    loop {
        if !shared.is_running() || cancel_requested(cancel) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}

/// Tarama sonrasi yeni cihaz/MAC olayi gelmiyorsa sessizlik suresi kadar bekleyip
/// erken doner; en fazla `max_wait` kadar kalir.
pub fn wait_for_quiet(shared: &Shared, max_wait: Duration, cancel: Option<&AtomicBool>) {
    let start = Instant::now();
    let mut last_event = shared.discovery_events.load(Ordering::Relaxed);
    let mut last_change = Instant::now();
    let quiet = shared.scan_quiet;

    loop {
        if !shared.is_running() || cancel_requested(cancel) {
            return;
        }
        let elapsed = start.elapsed();
        if elapsed >= max_wait {
            return;
        }
        if last_change.elapsed() >= quiet {
            return;
        }
        let remaining_max = max_wait.saturating_sub(elapsed);
        let step = Duration::from_millis(20).min(remaining_max);
        if step.is_zero() {
            return;
        }
        thread::sleep(step);
        let now_event = shared.discovery_events.load(Ordering::Relaxed);
        if now_event != last_event {
            last_event = now_event;
            last_change = Instant::now();
        }
    }
}

/// Tek bir aktif tarama turu yapar, sessizlik beklemesi yapmaz:
/// 1. `ff02::1` all-nodes echo istegi gonderir (tum modlarda IPv6 kesfi icin).
/// 2. Yeni cihazlar icin yerel /24 (ve gateway /24) oncelikli sirayla
///    bilinmeyen adreslere broadcast ARP istegi gonderir. Paket araligi
///    `NetworkInfo::scan_pacing` (Wi-Fi'de arp-scan varsayilan hizina yakin).
/// 3. Bu calismada kesfedilmis IPv4 cihazlara unicast ARP istegi gonderir;
///    boylece Wi-Fi guc tasarrufundaki cihazlar daha guvenilir yanit verir
///    ve `last_seen` tazelenir (OS onbellegi kullanilmaz).
///
/// Her paket oncesi `cancel`/kapanma denetlenir.
pub fn scan_pass(
    tx: &Arc<Mutex<Box<dyn DataLinkSender>>>,
    net: &NetworkInfo,
    shared: &Shared,
    cancel: Option<&AtomicBool>,
) -> ScanStats {
    let mut stats = ScanStats::default();
    // Tum modlarda IPv6 cihazlarini kesfetmek icin echo istegi gonder.
    send_ipv6_echo(
        tx,
        net,
        (shared.scan_cycles.load(Ordering::Relaxed) & 0xffff) as u16,
    );

    let mut known_list = shared.snapshot_targets_v4(true);
    let known: HashSet<Ipv4Addr> = known_list.iter().map(|(ip, _)| *ip).collect();
    let pacing = net.scan_pacing();
    let mut buf = [0u8; PACKET_SIZE];

    for target_ip in net.probe_order() {
        if !shared.is_running() || cancel_requested(cancel) {
            return stats;
        }
        if target_ip == net.local_ip || target_ip == net.gateway_ip || known.contains(&target_ip) {
            stats.skipped += 1;
            continue;
        }
        build_arp_request(&mut buf, net.local_mac, net.local_ip, target_ip);
        {
            let mut guard = tx.lock_ok();
            let _ = guard.send_to(&buf, None);
        }
        stats.probed += 1;
        if !pacing.is_zero() {
            thread::sleep(pacing);
        }
    }

    // Bilinen cihazlara unicast yenileme: yeni cihaz taramasini geciktirmemek
    // icin turun sonunda gonderilir.
    known_list.sort_by_key(|(ip, _)| ip.octets());
    for (target_ip, target_mac) in known_list {
        if !shared.is_running() || cancel_requested(cancel) {
            return stats;
        }
        if target_ip == net.local_ip || target_ip == net.gateway_ip {
            continue;
        }
        build_arp_request_unicast(&mut buf, net.local_mac, net.local_ip, target_mac, target_ip);
        {
            let mut guard = tx.lock_ok();
            let _ = guard.send_to(&buf, None);
        }
        stats.refreshed += 1;
        if !pacing.is_zero() {
            thread::sleep(pacing);
        }
    }

    stats
}

/// Bir aktif tarama turu yapip ardindan yeni cihaz olayi gelmeyince
/// `max_wait` sinirina kadar sessizlik bekler. Ilk/arka plan/`--discover`
/// taramalari icin kullanilir; picker cevaplari okuyucu thread'den aninda
/// aldigi icin dogrudan `scan_pass` dongusu kullanir.
pub fn scan_full_subnet(
    tx: &Arc<Mutex<Box<dyn DataLinkSender>>>,
    net: &NetworkInfo,
    shared: &Shared,
    max_wait: Duration,
    cancel: Option<&AtomicBool>,
) -> ScanStats {
    let stats = scan_pass(tx, net, shared, cancel);
    wait_for_quiet(shared, max_wait, cancel);
    stats
}

pub fn send_ipv6_echo(tx: &Arc<Mutex<Box<dyn DataLinkSender>>>, net: &NetworkInfo, seq: u16) {
    let Some(src_v6) = net.local_ipv6 else {
        return;
    };
    let mut buf = [0u8; IPV6_PACKET_SIZE];
    let len = build_icmpv6_echo_request(&mut buf, net.local_mac, src_v6, ALL_NODES_V6, seq);
    let mut guard = tx.lock_ok();
    let _ = guard.send_to(&buf[..len], None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_wait_returns_early_after_no_events() {
        let shared = Shared::new(Duration::from_millis(40));
        let started = Instant::now();
        wait_for_quiet(&shared, Duration::from_secs(2), None);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(30),
            "çok erken: {:?}",
            elapsed
        );
        assert!(
            elapsed < Duration::from_millis(1500),
            "çok yavaş: {:?}",
            elapsed
        );
    }

    #[test]
    fn quiet_wait_respects_cancel_flag() {
        let shared = Shared::new(Duration::from_millis(500));
        let cancel = AtomicBool::new(false);
        cancel.store(true, Ordering::Relaxed);
        let started = Instant::now();
        wait_for_quiet(&shared, Duration::from_secs(5), Some(&cancel));
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn interruptible_sleep_stops_on_shared_shutdown() {
        let shared = Shared::new(Duration::from_millis(10));
        shared.running.store(false, Ordering::SeqCst);
        let started = Instant::now();
        assert!(!interruptible_sleep(&shared, Duration::from_secs(2), None));
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn wait_for_quiet_extends_when_discovery_event_arrives() {
        let shared = Arc::new(Shared::new(Duration::from_millis(200)));
        let shared2 = shared.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            shared2.discovery_events.fetch_add(1, Ordering::Relaxed);
        });
        let started = Instant::now();
        wait_for_quiet(&shared, Duration::from_secs(2), None);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(220),
            "olay sessizliği uzatmadı: {:?}",
            elapsed
        );
        assert!(elapsed < Duration::from_millis(1500));
    }

    #[test]
    fn scan_stats_merge_sums_fields() {
        let mut a = ScanStats {
            probed: 1,
            refreshed: 2,
            skipped: 3,
        };
        a.merge(ScanStats {
            probed: 10,
            refreshed: 20,
            skipped: 30,
        });
        assert_eq!(
            a,
            ScanStats {
                probed: 11,
                refreshed: 22,
                skipped: 33
            }
        );
    }
}
