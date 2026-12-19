use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pnet::datalink::{self, DataLinkReceiver, DataLinkSender, NetworkInterface};
use pnet::ipnetwork::IpNetwork;
use pnet::util::MacAddr;

use crate::cli::Options;
use crate::packet::{
    build_arp_request, build_ndp_rs, extract_arp_reply, is_link_local_v6, is_valid_host_ipv4,
    is_valid_unicast_mac, IPV6_PACKET_SIZE, PACKET_SIZE,
};
use crate::shared::{MutexExt, Shared};

/// Alt ag cok buyukse tarama en fazla bu prefix'e kadar genisletilir (/22).
pub const MAX_SCAN_PREFIX: u8 = 22;

const SYSCTL_IPV4_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
const SYSCTL_IPV6_FORWARD: &str = "/proc/sys/net/ipv6/conf/all/forwarding";
const RS_RETRIES: u32 = 3;
const RS_RETRY_INTERVAL_MS: u64 = 600;
const GATEWAY_ARP_ATTEMPTS: u32 = 3;
const GATEWAY_ARP_WAIT_MS: u64 = 1000;

fn effective_cap(bit: u32) -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(caps) = line.strip_prefix("CapEff:\t") {
                if let Ok(mask) = u64::from_str_radix(caps.trim(), 16) {
                    return mask & (1u64 << bit) != 0;
                }
            }
        }
    }
    false
}

pub fn has_cap_net_raw() -> bool {
    effective_cap(13)
}

pub fn has_cap_net_admin() -> bool {
    effective_cap(12)
}

fn read_sysctl_flag(path: &str) -> Option<bool> {
    fs::read_to_string(path).ok().map(|s| s.trim() == "1")
}

pub fn ip_forward_enabled() -> Option<bool> {
    read_sysctl_flag(SYSCTL_IPV4_FORWARD)
}

/// Sysctl yazma islemi basariliysa true doner. Dogrulama ayrica yapilir;
/// boylece yazma basarili olup okuma basarisiz olsa bile geri alma bayragi set edilir.
fn write_sysctl_flag(path: &str, on: bool) -> bool {
    fs::write(path, if on { "1" } else { "0" }).is_ok()
}

fn warn_if_verify_failed(path: &str, expected: bool) {
    if read_sysctl_flag(path) != Some(expected) {
        eprintln!(
            "⚠️  Sysctl yazıldı ama doğrulanamadı: {} (beklenen {})",
            path,
            if expected { 1 } else { 0 }
        );
    }
}

/// Yonlendirme sysctl'lerini gecici olarak degistirir ve cikista ozgun
/// degerlerine dondurur. Kesme modlari yonlendirmeyi kapatir; bant onceligi
/// modu acik olmasini garantiler.
pub struct ForwardGuard {
    /// Degistirdiysek geri yuklenecek ozgun deger.
    v4_restore: Option<bool>,
    v6_restore: Option<bool>,
}

impl ForwardGuard {
    pub fn enforce() -> Self {
        let mut guard = Self {
            v4_restore: None,
            v6_restore: None,
        };

        if read_sysctl_flag(SYSCTL_IPV4_FORWARD) == Some(true) {
            if write_sysctl_flag(SYSCTL_IPV4_FORWARD, false) {
                guard.v4_restore = Some(true);
                warn_if_verify_failed(SYSCTL_IPV4_FORWARD, false);
                crate::say!(
                    "ℹ️  net.ipv4.ip_forward=1 idi; kesme için 0 yapıldı (çıkışta geri alınacak)."
                );
            } else {
                crate::say!("⚠️  net.ipv4.ip_forward=1 ve değiştirilemedi!");
                crate::say!("   Trafik yönlendirilir, kesme yerine MITM olur.");
                crate::say!("   sudo ile çalıştır veya: sudo sysctl -w net.ipv4.ip_forward=0");
            }
        }

        if read_sysctl_flag(SYSCTL_IPV6_FORWARD) == Some(true) {
            if write_sysctl_flag(SYSCTL_IPV6_FORWARD, false) {
                guard.v6_restore = Some(true);
                warn_if_verify_failed(SYSCTL_IPV6_FORWARD, false);
                crate::say!(
                    "ℹ️  IPv6 yönlendirme açıktı; kesme için kapatıldı (çıkışta geri alınacak)."
                );
            } else {
                crate::say!(
                    "⚠️  IPv6 yönlendirme açık ve değiştirilemedi; IPv6 trafiği yönlendirilebilir."
                );
            }
        }

        guard
    }

    /// Bant onceligi modu icin IPv4 (ve arayuzde IPv6 varsa IPv6)
    /// yonlendirmesini acik tutar. Kapaliysa acar ve cikista geri kapatir.
    /// Gerekli izin yoksa mod baslamadan hata dondurur.
    pub fn enable_for_priority(need_v6: bool) -> Result<Self, String> {
        let mut guard = Self {
            v4_restore: None,
            v6_restore: None,
        };

        match read_sysctl_flag(SYSCTL_IPV4_FORWARD) {
            Some(true) => {}
            Some(false) => {
                if !write_sysctl_flag(SYSCTL_IPV4_FORWARD, true) {
                    return Err("Bant önceliği için net.ipv4.ip_forward=1 gerekli; \
                         CAP_NET_ADMIN/root olmadan değiştirilemedi"
                        .to_string());
                }
                guard.v4_restore = Some(false);
                warn_if_verify_failed(SYSCTL_IPV4_FORWARD, true);
                crate::say!(
                    "ℹ️  net.ipv4.ip_forward=0 idi; bant modu için 1 yapıldı (çıkışta geri alınacak)."
                );
            }
            None => {
                return Err(
                    "net.ipv4.ip_forward okunamadı; bant önceliği modu başlatılamadı".to_string(),
                );
            }
        }

        if need_v6 {
            match read_sysctl_flag(SYSCTL_IPV6_FORWARD) {
                Some(true) => {}
                Some(false) => {
                    if !write_sysctl_flag(SYSCTL_IPV6_FORWARD, true) {
                        guard.restore();
                        return Err("Bant önceliği için IPv6 yönlendirme (net.ipv6.conf.all.forwarding=1) gerekli; \
                             CAP_NET_ADMIN/root olmadan değiştirilemedi"
                            .to_string());
                    }
                    guard.v6_restore = Some(false);
                    warn_if_verify_failed(SYSCTL_IPV6_FORWARD, true);
                    crate::say!(
                        "ℹ️  IPv6 yönlendirme 0 idi; bant modu için açıldı (çıkışta geri alınacak)."
                    );
                }
                None => {
                    guard.restore();
                    return Err(
                        "IPv6 yönlendirme ayarı okunamadı; bant önceliği modu başlatılamadı"
                            .to_string(),
                    );
                }
            }
        }

        Ok(guard)
    }

    /// Degistirdigimiz ayarlari ozgun degerlerine geri alir. `_exit`
    /// oncesinde acikca cagrilmali.
    pub fn restore(&mut self) {
        if let Some(original) = self.v4_restore.take() {
            if !write_sysctl_flag(SYSCTL_IPV4_FORWARD, original) {
                eprintln!("⚠️  net.ipv4.ip_forward geri yüklenemedi!");
            } else {
                warn_if_verify_failed(SYSCTL_IPV4_FORWARD, original);
            }
        }
        if let Some(original) = self.v6_restore.take() {
            if !write_sysctl_flag(SYSCTL_IPV6_FORWARD, original) {
                eprintln!("⚠️  IPv6 yönlendirme geri yüklenemedi!");
            } else {
                warn_if_verify_failed(SYSCTL_IPV6_FORWARD, original);
            }
        }
    }
}

impl Drop for ForwardGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

fn prefix_mask(prefix: u8) -> u32 {
    let prefix = prefix.min(32);
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

pub fn ipv4_in_subnet(ip: Ipv4Addr, local_ip: Ipv4Addr, prefix: u8) -> bool {
    let mask = prefix_mask(prefix);
    (u32::from(ip) & mask) == (u32::from(local_ip) & mask)
}

pub fn effective_scan_prefix(local_prefix: u8, cli_prefix: Option<u8>) -> u8 {
    let mut prefix = local_prefix.clamp(MAX_SCAN_PREFIX, 32);
    if let Some(extra) = cli_prefix {
        // Yalnizca daraltma yapilabilir; /22'den buyuk aglar taranmaz.
        prefix = prefix.max(extra.min(32));
    }
    prefix
}

pub fn scan_host_range_for(local_ip: Ipv4Addr, scan_prefix: u8) -> (u32, u32) {
    let mask = prefix_mask(scan_prefix);
    let base = u32::from(local_ip) & mask;
    let broadcast = base | !mask;
    (base.saturating_add(1), broadcast.saturating_sub(1))
}

fn block_intersects(base: u32, first: u32, last: u32) -> bool {
    (base | 0xff) >= first && base <= last
}

/// Alt ag taramasinda yerel /24 (ve farkliysa gateway /24) once, kalan /24
/// bloklari artan sirada dondurulur. Boylece ayni /24'teki cihazlar (ornek:
/// Wi-Fi telefonu) /22 taramasinin ilk ~0.3 saniyesinde sorgulanir.
pub fn scan_probe_order(
    local_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    scan_prefix: u8,
) -> Vec<Ipv4Addr> {
    let (first, last) = scan_host_range_for(local_ip, scan_prefix);
    if last < first {
        return Vec::new();
    }
    let host_count = (last - first + 1) as usize;
    let mut order = Vec::with_capacity(host_count);
    if scan_prefix >= 24 {
        for raw in first..=last {
            order.push(Ipv4Addr::from(raw));
        }
        return order;
    }

    const BLOCK_MASK: u32 = 0xffff_ff00;
    let end_block = last & BLOCK_MASK;
    let mut blocks: Vec<u32> = Vec::new();
    for base in [
        u32::from(local_ip) & BLOCK_MASK,
        u32::from(gateway_ip) & BLOCK_MASK,
    ] {
        if block_intersects(base, first, last) && !blocks.contains(&base) {
            blocks.push(base);
        }
    }
    let mut base = first & BLOCK_MASK;
    loop {
        if block_intersects(base, first, last) && !blocks.contains(&base) {
            blocks.push(base);
        }
        if base == end_block {
            break;
        }
        base = base.saturating_add(256);
    }
    for base in blocks {
        let block_first = base.max(first);
        let block_last = (base | 0xff).min(last);
        for raw in block_first..=block_last {
            order.push(Ipv4Addr::from(raw));
        }
    }
    order
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub iface: String,
    pub gateway: Ipv4Addr,
    pub metric: u32,
}

/// `/proc/net/route` icindeki acik (UP) varsayilan rotalari metric sirasiyla dondurur.
pub fn parse_default_routes(content: &str) -> Vec<DefaultRoute> {
    let mut routes = Vec::new();
    for line in content.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[1] != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(f[3], 16) else {
            continue;
        };
        if flags & 0x1 == 0 {
            continue;
        }
        let Ok(gw_raw) = u32::from_str_radix(f[2], 16) else {
            continue;
        };
        // Cekirdek gateway alanini host byte order'da hex yazar; x86_64'te
        // little-endian byte dizisine cevirmek adresi geri verir.
        let gateway = Ipv4Addr::from(gw_raw.to_le_bytes());
        if gateway.is_unspecified() {
            continue;
        }
        let metric = f[6].parse::<u32>().unwrap_or(0);
        routes.push(DefaultRoute {
            iface: f[0].to_string(),
            gateway,
            metric,
        });
    }
    routes.sort_by_key(|r| r.metric);
    routes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpCacheEntry {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub iface: String,
}

/// `/proc/net/arp` icindeki tamamlanmis (ATF_COM) ve gecerli MAC'li kayitlari ayristirir.
pub fn parse_arp_cache(content: &str) -> Vec<ArpCacheEntry> {
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let Ok(ip) = f[0].parse::<Ipv4Addr>() else {
            continue;
        };
        if !is_valid_host_ipv4(ip) {
            continue;
        }
        let hw_type_hex = f[1]
            .strip_prefix("0x")
            .or_else(|| f[1].strip_prefix("0X"))
            .unwrap_or(f[1]);
        let Ok(hw_type) = u32::from_str_radix(hw_type_hex, 16) else {
            continue;
        };
        if hw_type != 1 {
            continue;
        }
        let flags_hex = f[2]
            .strip_prefix("0x")
            .or_else(|| f[2].strip_prefix("0X"))
            .unwrap_or(f[2]);
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if flags & 0x2 == 0 {
            continue;
        }
        let Ok(mac) = f[3].parse::<MacAddr>() else {
            continue;
        };
        if !is_valid_unicast_mac(mac) {
            continue;
        }
        entries.push(ArpCacheEntry {
            ip,
            mac,
            iface: f[5].to_string(),
        });
    }
    entries
}

fn read_arp_cache() -> Vec<ArpCacheEntry> {
    fs::read_to_string("/proc/net/arp")
        .map(|content| parse_arp_cache(&content))
        .unwrap_or_default()
}

pub fn lookup_gateway_mac_in_cache(net: &NetworkInfo) -> Option<MacAddr> {
    read_arp_cache()
        .into_iter()
        .find(|e| e.iface == net.interface.name && e.ip == net.gateway_ip)
        .map(|e| e.mac)
}

pub fn resolve_gateway_mac(
    tx: &mut Box<dyn DataLinkSender>,
    rx: &mut Box<dyn DataLinkReceiver>,
    net: &NetworkInfo,
) -> Option<MacAddr> {
    let mut buf = [0u8; PACKET_SIZE];
    build_arp_request(&mut buf, net.local_mac, net.local_ip, net.gateway_ip);

    for _ in 0..GATEWAY_ARP_ATTEMPTS {
        let _ = tx.send_to(&buf, None);
        let deadline = Instant::now() + Duration::from_millis(GATEWAY_ARP_WAIT_MS);
        while Instant::now() < deadline {
            match rx.next() {
                Ok(packet) => {
                    if let Some((ip, mac)) = extract_arp_reply(packet, net.local_mac) {
                        if ip == net.gateway_ip {
                            return Some(mac);
                        }
                    }
                }
                Err(_) => thread::sleep(Duration::from_millis(1)),
            }
        }
    }
    None
}

pub fn is_wireless_interface(name: &str) -> bool {
    let base = Path::new("/sys/class/net").join(name);
    base.join("wireless").exists() || base.join("phy80211").exists()
}

pub fn is_virtual_interface(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "docker",
        "veth",
        "virbr",
        "vmnet",
        "vnet",
        "br",
        "podman",
        "cni",
        "flannel",
        "cali",
        "kube",
        "lxc",
        "lxd",
        "incus",
        "tailscale",
        "tun",
        "tap",
        "wg",
        "zt",
        "dummy",
    ];
    if name == "lo" || PREFIXES.iter().any(|p| name.starts_with(p)) {
        return true;
    }
    let sys_path = Path::new("/sys/class/net").join(name);
    if let Ok(real) = sys_path.canonicalize() {
        if real.to_string_lossy().contains("/devices/virtual/") {
            return true;
        }
    }
    false
}

fn interface_link_up(iface: &NetworkInterface) -> bool {
    if !iface.is_up() {
        return false;
    }
    let carrier_path = format!("/sys/class/net/{}/carrier", iface.name);
    match fs::read_to_string(carrier_path) {
        Ok(s) => s.trim() == "1",
        Err(_) => iface.is_running(),
    }
}

fn iface_has_ipv4(iface: &NetworkInterface) -> bool {
    iface.ips.iter().any(|ip| matches!(ip, IpNetwork::V4(_)))
}

fn iface_has_ipv4_in_subnet(iface: &NetworkInterface, gateway: Ipv4Addr) -> bool {
    iface.ips.iter().any(|ip| match ip {
        IpNetwork::V4(v4) => ipv4_in_subnet(gateway, v4.ip(), v4.prefix()),
        _ => false,
    })
}

fn interface_eligible_auto(iface: &NetworkInterface) -> bool {
    if !iface.is_up() || iface.is_loopback() || is_virtual_interface(&iface.name) {
        return false;
    }
    if !interface_link_up(iface) {
        return false;
    }
    iface_has_ipv4(iface)
}

pub struct NetworkInfo {
    pub interface: NetworkInterface,
    pub local_ip: Ipv4Addr,
    pub local_prefix: u8,
    pub scan_prefix: u8,
    pub local_mac: MacAddr,
    pub gateway_ip: Ipv4Addr,
    pub gateway_mac: MacAddr,
    pub local_ipv6: Option<Ipv6Addr>,
    gateway_ipv6: Mutex<Option<Ipv6Addr>>,
    pub is_wireless: bool,
}

impl NetworkInfo {
    /// Prefix uzunlugundan IPv4 alt ag maskesi uretir.
    fn prefix_mask(prefix: u8) -> u32 {
        prefix_mask(prefix)
    }

    /// Arayuzun gercek alt ag maskesi.
    pub fn subnet_mask(&self) -> u32 {
        Self::prefix_mask(self.local_prefix)
    }

    /// Taranacak alt agin ilk/son kullanilabilir adresi (ag ve yayin haric).
    pub fn scan_host_range(&self) -> (u32, u32) {
        scan_host_range_for(self.local_ip, self.scan_prefix)
    }

    /// Yeni cihazlar icin ARP istegi gonderilecek adres sirasi.
    pub fn probe_order(&self) -> Vec<Ipv4Addr> {
        scan_probe_order(self.local_ip, self.gateway_ip, self.scan_prefix)
    }

    /// Verilen IPv4 adresi bu arayuzun alt aginda mi?
    pub fn in_subnet(&self, ip: Ipv4Addr) -> bool {
        let mask = self.subnet_mask();
        (u32::from(ip) & mask) == (u32::from(self.local_ip) & mask)
    }

    /// Arayuzun gercek alt agi taranirken kullanilacak paket araligi.
    pub fn scan_pacing(&self) -> Duration {
        if self.is_wireless {
            Duration::from_micros(1200)
        } else {
            Duration::from_micros(400)
        }
    }

    pub fn gateway_ipv6(&self) -> Option<Ipv6Addr> {
        *self.gateway_ipv6.lock_ok()
    }

    /// Gateway IPv6 adresi henuz bilinmiyorsa kaydeder ve true doner.
    pub fn set_gateway_ipv6(&self, addr: Ipv6Addr) -> bool {
        let mut guard = self.gateway_ipv6.lock_ok();
        if guard.is_none() {
            *guard = Some(addr);
            true
        } else {
            false
        }
    }
}

pub fn detect_network(opts: &Options) -> Result<NetworkInfo, String> {
    let routes = fs::read_to_string("/proc/net/route")
        .map(|content| parse_default_routes(&content))
        .unwrap_or_default();
    let interfaces = datalink::interfaces();

    let (iface, gateway_ip) = if let Some(name) = opts.iface.as_deref() {
        let iface = interfaces
            .into_iter()
            .find(|i| i.name == name)
            .ok_or_else(|| format!("Arayüz bulunamadı: {}", name))?;
        if !iface.is_up() {
            return Err(format!("Arayüz hazır değil (UP değil): {}", name));
        }
        if !iface_has_ipv4(&iface) {
            return Err(format!("Arayüzde IPv4 adresi yok: {}", name));
        }
        let gateway = if let Some(g) = opts.gateway {
            g
        } else {
            routes
                .iter()
                .find(|r| r.iface == name)
                .map(|r| r.gateway)
                .ok_or_else(|| {
                    format!(
                        "{} için varsayılan rota bulunamadı; --gateway ile belirtin",
                        name
                    )
                })?
        };
        (iface, gateway)
    } else {
        let mut selected: Option<(NetworkInterface, Ipv4Addr)> = None;
        for route in &routes {
            let gateway = match opts.gateway {
                Some(g) if g != route.gateway => continue,
                Some(g) => g,
                None => route.gateway,
            };
            let Some(iface) = interfaces.iter().find(|i| i.name == route.iface) else {
                continue;
            };
            if !interface_eligible_auto(iface) || !iface_has_ipv4_in_subnet(iface, gateway) {
                continue;
            }
            selected = Some((iface.clone(), gateway));
            break;
        }
        if selected.is_none() {
            if let Some(gateway) = opts.gateway {
                for iface in &interfaces {
                    if interface_eligible_auto(iface) && iface_has_ipv4_in_subnet(iface, gateway) {
                        selected = Some((iface.clone(), gateway));
                        break;
                    }
                }
            }
        }
        selected.ok_or_else(|| {
            if routes.is_empty() {
                "Varsayılan rota bulunamadı; --iface ve --gateway kullanın".to_string()
            } else {
                "Uygun arayüz ve varsayılan rota çifti bulunamadı (arayüz down/carrier yok ya da sanal olabilir); --iface ve --gateway kullanın".to_string()
            }
        })?
    };

    let candidates: Vec<(Ipv4Addr, u8)> = iface
        .ips
        .iter()
        .filter_map(|ip| match ip {
            IpNetwork::V4(v4) => Some((v4.ip(), v4.prefix())),
            _ => None,
        })
        .collect();
    let (local_ip, local_prefix) = candidates
        .iter()
        .copied()
        .find(|(ip, prefix)| ipv4_in_subnet(gateway_ip, *ip, *prefix))
        .or_else(|| candidates.first().copied())
        .ok_or_else(|| format!("{} arayüzünde IPv4 adresi yok", iface.name))?;
    if !ipv4_in_subnet(gateway_ip, local_ip, local_prefix) {
        return Err(format!(
            "Gateway {} seçilen arayüzün {} ({}/{}) alt ağında değil",
            gateway_ip, iface.name, local_ip, local_prefix
        ));
    }

    let local_mac = iface
        .mac
        .ok_or_else(|| format!("{} arayüzünün MAC adresi yok", iface.name))?;
    let local_ipv6 = iface.ips.iter().find_map(|ip| match ip {
        IpNetwork::V6(v6) if is_link_local_v6(v6.ip()) => Some(v6.ip()),
        _ => None,
    });
    let is_wireless = is_wireless_interface(&iface.name);
    let scan_prefix = effective_scan_prefix(local_prefix, opts.scan_prefix);

    Ok(NetworkInfo {
        interface: iface,
        local_ip,
        local_prefix,
        scan_prefix,
        local_mac,
        gateway_ip,
        gateway_mac: MacAddr::zero(),
        local_ipv6,
        gateway_ipv6: Mutex::new(None),
        is_wireless,
    })
}

/// Router Solicitation'i arka planda birkac kez dener; RA cevabi reader
/// tarafindan `gateway_ipv6` alanina yazilir. Ana akisi bloklamaz.
pub fn spawn_router_solicitation(
    tx: Arc<Mutex<Box<dyn DataLinkSender>>>,
    net: Arc<NetworkInfo>,
    shared: Arc<Shared>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let Some(src_v6) = net.local_ipv6 else {
            return;
        };
        let mut buf = [0u8; IPV6_PACKET_SIZE];
        let len = build_ndp_rs(&mut buf, net.local_mac, src_v6);

        for attempt in 0..RS_RETRIES {
            if !shared.is_running() || net.gateway_ipv6().is_some() {
                break;
            }
            {
                let mut t = tx.lock_ok();
                let _ = t.send_to(&buf[..len], None);
            }
            if attempt + 1 == RS_RETRIES {
                break;
            }
            let deadline = Instant::now() + Duration::from_millis(RS_RETRY_INTERVAL_MS);
            while Instant::now() < deadline {
                if !shared.is_running() || net.gateway_ipv6().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn routes_are_filtered_and_sorted_by_metric() {
        let content = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan1\t00000000\t0144A8C0\t0003\t0\t0\t601\t00000000\t0\t0\t0
enp7s0\t00000000\t0101A8C0\t0001\t0\t0\t100\t00000000\t0\t0\t0
wlan1\t0044A8C0\t00000000\t0001\t0\t0\t601\t00FCFFFF\t0\t0\t0
bad\t00000000\tZZZZ\t0003\t0\t0\t10\t00000000\t0\t0\t0
down\t00000000\t0102A8C0\t0000\t0\t0\t5\t00000000\t0\t0\t0
zero\t00000000\t00000000\t0003\t0\t0\t1\t00000000\t0\t0\t0
";
        let routes = parse_default_routes(content);
        assert_eq!(
            routes,
            vec![
                DefaultRoute {
                    iface: "enp7s0".to_string(),
                    gateway: Ipv4Addr::new(192, 168, 1, 1),
                    metric: 100,
                },
                DefaultRoute {
                    iface: "wlan1".to_string(),
                    gateway: Ipv4Addr::new(192, 168, 68, 1),
                    metric: 601,
                },
            ]
        );
    }

    #[test]
    fn arp_cache_parser_filters_incomplete_and_invalid() {
        let content = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.68.57    0x1         0x2         04:e8:b9:93:6a:2a     *        wlan1
192.168.68.1     0x1         0x0         60:83:e7:68:c4:a0     *        wlan1
192.168.68.70    0x1         0x2         00:00:00:00:00:00     *        wlan1
192.168.68.80    0x1         0x2         zz:zz:zz:zz:zz:zz     *        wlan1
192.168.68.100   0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0
";
        let entries = parse_arp_cache(content);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0],
            ArpCacheEntry {
                ip: Ipv4Addr::new(192, 168, 68, 57),
                mac: "04:e8:b9:93:6a:2a".parse().unwrap(),
                iface: "wlan1".to_string(),
            }
        );
        assert_eq!(entries[1].iface, "wlan0");
    }

    #[test]
    fn probe_order_prioritizes_local_and_gateway_slash24() {
        // /22: yerel /24 (255 host: .1-.255) ve gateway /24 once, kalan
        // bloklar artan sirada. /22'nin ic /24'lerinde .0/.255 host'tur.
        let local = Ipv4Addr::new(192, 168, 68, 153);
        let gw = Ipv4Addr::new(192, 168, 68, 1);
        let order = scan_probe_order(local, gw, 22);
        assert_eq!(order.len(), 1022);
        assert_eq!(order[0], Ipv4Addr::new(192, 168, 68, 1));
        assert_eq!(order[254], Ipv4Addr::new(192, 168, 68, 255));
        assert_eq!(order[255], Ipv4Addr::new(192, 168, 69, 0));
        assert_eq!(order[1021], Ipv4Addr::new(192, 168, 71, 254));
        let unique: HashSet<_> = order.iter().copied().collect();
        assert_eq!(unique.len(), order.len());

        // Gateway farkli /24'teyse ikinci sirada; local /24 yine ilk.
        let local2 = Ipv4Addr::new(192, 168, 69, 5);
        let order2 = scan_probe_order(local2, gw, 22);
        assert_eq!(order2[0], Ipv4Addr::new(192, 168, 69, 0));
        assert_eq!(order2[255], Ipv4Addr::new(192, 168, 69, 255));
        assert_eq!(order2[256], Ipv4Addr::new(192, 168, 68, 1));
        assert_eq!(order2[510], Ipv4Addr::new(192, 168, 68, 255));
        assert_eq!(order2[511], Ipv4Addr::new(192, 168, 70, 0));
        let unique2: HashSet<_> = order2.iter().copied().collect();
        assert_eq!(unique2.len(), 1022);

        // Dar tarama (/28) sadece alt ag araligini artan sirada dondurur.
        let narrow = scan_probe_order(local, gw, 28);
        assert_eq!(narrow.len(), 14);
        assert_eq!(narrow[0], Ipv4Addr::new(192, 168, 68, 145));
        assert_eq!(narrow[13], Ipv4Addr::new(192, 168, 68, 158));
        let slash24 = scan_probe_order(local, gw, 24);
        assert_eq!(slash24.len(), 254);
        assert_eq!(slash24[0], Ipv4Addr::new(192, 168, 68, 1));
        assert_eq!(slash24[253], Ipv4Addr::new(192, 168, 68, 254));
    }

    #[test]
    fn scan_prefix_is_capped_and_narrows_only() {
        let local = Ipv4Addr::new(192, 168, 68, 153);
        let (first, last) = scan_host_range_for(local, effective_scan_prefix(22, None));
        assert_eq!(Ipv4Addr::from(first), Ipv4Addr::new(192, 168, 68, 1));
        assert_eq!(Ipv4Addr::from(last), Ipv4Addr::new(192, 168, 71, 254));

        // /16 gibi buyuk ag /22'ye kirpilir.
        let local16 = Ipv4Addr::new(10, 5, 6, 7);
        assert_eq!(effective_scan_prefix(16, None), 22);
        let (first, last) = scan_host_range_for(local16, effective_scan_prefix(16, None));
        assert_eq!(Ipv4Addr::from(first), Ipv4Addr::new(10, 5, 4, 1));
        assert_eq!(Ipv4Addr::from(last), Ipv4Addr::new(10, 5, 7, 254));

        // CLI yalnizca daraltabilir.
        assert_eq!(effective_scan_prefix(22, Some(24)), 24);
        assert_eq!(effective_scan_prefix(24, Some(20)), 24);
        assert_eq!(effective_scan_prefix(16, Some(28)), 28);
        let (first, last) = scan_host_range_for(local, 24);
        assert_eq!(Ipv4Addr::from(first), Ipv4Addr::new(192, 168, 68, 1));
        assert_eq!(Ipv4Addr::from(last), Ipv4Addr::new(192, 168, 68, 254));
    }

    #[test]
    fn subnet_membership() {
        assert!(ipv4_in_subnet(
            Ipv4Addr::new(192, 168, 71, 254),
            Ipv4Addr::new(192, 168, 68, 153),
            22
        ));
        assert!(!ipv4_in_subnet(
            Ipv4Addr::new(192, 168, 72, 1),
            Ipv4Addr::new(192, 168, 68, 153),
            22
        ));
    }
}
