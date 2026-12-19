use std::fs::{self, File};
use std::io::Read;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use pnet::util::MacAddr;

const NMCLI: &str = "nmcli";
const RECONNECT_TIMEOUT_MS: u64 = 20_000;
const CLONED_MAC_PROP: &str = "802-11-wireless.cloned-mac-address";
const DHCP_CLIENT_ID_PROP: &str = "ipv4.dhcp-client-id";

fn run_nmcli(args: &[&str]) -> Result<String, String> {
    let output = Command::new(NMCLI).args(args).output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "nmcli bulunamadı (NetworkManager gerekli)".to_string()
        } else {
            format!("nmcli çalıştırılamadı: {}", e)
        }
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(format!("nmcli {} başarısız: {}", args.join(" "), detail));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .trim_end_matches(['\r', '\n'])
        .to_string())
}

fn unescape_terse(value: &str) -> String {
    value.replace("\\:", ":").replace("\\\\", "\\")
}

fn active_connection(iface: &str) -> Result<String, String> {
    let raw = run_nmcli(&["-g", "GENERAL.CONNECTION", "device", "show", iface])?;
    let name = unescape_terse(raw.trim());
    if name.is_empty() || name == "--" {
        return Err(format!(
            "'{}' arayüzünde etkin bir NetworkManager bağlantısı yok",
            iface
        ));
    }
    Ok(name)
}

fn get_prop(conn: &str, prop: &str) -> Result<String, String> {
    let raw = run_nmcli(&["-g", prop, "connection", "show", conn])?;
    Ok(unescape_terse(raw.trim()))
}

fn set_prop(conn: &str, prop: &str, value: &str) -> Result<(), String> {
    run_nmcli(&["connection", "modify", conn, prop, value])?;
    Ok(())
}

fn device_prop(iface: &str, prop: &str) -> String {
    run_nmcli(&["-g", prop, "device", "show", iface])
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn reconnect(conn: &str, iface: &str, expected_mac: MacAddr) -> Result<(), String> {
    let _ = run_nmcli(&["connection", "down", conn]);
    run_nmcli(&["connection", "up", conn])?;
    let deadline = Instant::now() + Duration::from_millis(RECONNECT_TIMEOUT_MS);
    let want_mac = expected_mac.to_string();
    while Instant::now() < deadline {
        let hw = device_prop(iface, "GENERAL.HWADDR").to_ascii_lowercase();
        let ip4 = device_prop(iface, "IP4.ADDRESS");
        if hw == want_mac && !ip4.trim().is_empty() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(format!(
        "'{}' bağlantısı {} ms içinde sahte MAC {} ile hazır olmadı",
        iface, RECONNECT_TIMEOUT_MS, expected_mac
    ))
}

fn ipv6_sysctl_path(iface: &str) -> String {
    format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", iface)
}

fn read_sysctl(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn write_sysctl(path: &str, value: &str) -> Result<(), String> {
    fs::write(path, value).map_err(|e| format!("{} yazılamadı ({}): {}", path, value, e))
}

fn random_fake_mac(avoid: MacAddr) -> Result<MacAddr, String> {
    let mut bytes = [0u8; 6];
    let mut file =
        File::open("/dev/urandom").map_err(|e| format!("/dev/urandom açılamadı: {}", e))?;
    loop {
        file.read_exact(&mut bytes)
            .map_err(|e| format!("/dev/urandom okunamadı: {}", e))?;
        // Yerel yönetimli (bit 1 = 1), unicast (bit 0 = 0) MAC.
        bytes[0] = (bytes[0] & 0xfc) | 0x02;
        let mac = MacAddr::new(bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
        if mac != avoid && !mac.is_multicast() {
            return Ok(mac);
        }
    }
}

/// `--hide-id`: MAC adresini rastgele sahte bir MAC ile değiştirir, Wi-Fi'ye
/// yeniden bağlanır (yeni IPv4 için DHCP), IPv6'yı arayüzde kapatır ve
/// `Drop`/`restore` ile eski haline döndürür.
pub struct IdentityGuard {
    iface: String,
    conn: String,
    original_mac: MacAddr,
    old_cloned_mac: String,
    old_dhcp_client_id: String,
    ipv6_sysctl: String,
    old_ipv6_disable: Option<String>,
    restored: AtomicBool,
}

impl IdentityGuard {
    pub fn apply(iface: &str, original_mac: MacAddr) -> Result<Self, String> {
        let conn = active_connection(iface)?;
        let old_cloned_mac = get_prop(&conn, CLONED_MAC_PROP)?;
        let old_dhcp_client_id = get_prop(&conn, DHCP_CLIENT_ID_PROP)?;

        let ipv6_sysctl = ipv6_sysctl_path(iface);
        let old_ipv6_disable = match read_sysctl(&ipv6_sysctl) {
            Some(v) => Some(v),
            None => {
                crate::say!(
                    "ℹ️  IPv6 sysctl okunamadı ({}); IPv6 kapatma atlanıyor.",
                    ipv6_sysctl
                );
                None
            }
        };

        let fake_mac = random_fake_mac(original_mac)?;

        let guard = Self {
            iface: iface.to_string(),
            conn: conn.clone(),
            original_mac,
            old_cloned_mac,
            old_dhcp_client_id,
            ipv6_sysctl: ipv6_sysctl.clone(),
            old_ipv6_disable: old_ipv6_disable.clone(),
            restored: AtomicBool::new(false),
        };

        // Geri alma bilgileri hazır; aşağıdaki herhangi bir adım hata verirse
        // Drop çağrılınca eski ayarlar geri yüklenir.
        let apply_result = (|| -> Result<(), String> {
            if old_ipv6_disable.is_some() {
                write_sysctl(&ipv6_sysctl, "1")?;
            }
            set_prop(&conn, CLONED_MAC_PROP, &fake_mac.to_string())?;
            // DHCP istemci kimliği arayüz MAC'ine bağlansın: yeni MAC ile
            // modem yeni bir IPv4 kiralar.
            let _ = set_prop(&conn, DHCP_CLIENT_ID_PROP, "mac");
            reconnect(&conn, iface, fake_mac)?;
            Ok(())
        })();

        if let Err(e) = apply_result {
            guard.restore();
            return Err(format!("Kimlik gizleme uygulanamadı: {}", e));
        }

        crate::say!(
            "🕶️  Kimlik gizleme: {} MAC {} → {} (IPv6 {})",
            iface,
            original_mac,
            fake_mac,
            if old_ipv6_disable.is_some() {
                "kapatıldı"
            } else {
                "zaten yok"
            }
        );
        Ok(guard)
    }

    pub fn restore(&self) {
        if self.restored.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(old) = &self.old_ipv6_disable {
            if let Err(e) = write_sysctl(&self.ipv6_sysctl, old) {
                eprintln!("⚠️  IPv6 ayarı geri yüklenemedi: {}", e);
            }
        }
        // Eski DHCP istemci kimliği ayarını geri yaz (boşsa temizle).
        if let Err(e) = set_prop(&self.conn, DHCP_CLIENT_ID_PROP, &self.old_dhcp_client_id) {
            eprintln!("⚠️  DHCP istemci kimliği geri yüklenemedi: {}", e);
        }
        let cloned_value = if self.old_cloned_mac.is_empty() {
            "preserve"
        } else {
            self.old_cloned_mac.as_str()
        };
        if let Err(e) = set_prop(&self.conn, CLONED_MAC_PROP, cloned_value) {
            eprintln!("⚠️  MAC ayarı geri yüklenemedi: {}", e);
        }
        match reconnect(&self.conn, &self.iface, self.original_mac) {
            Ok(()) => crate::say!(
                "🕶️  Kimlik geri yüklendi: {} MAC {}",
                self.iface,
                self.original_mac
            ),
            Err(e) => eprintln!("⚠️  Önceki ağ bağlantısı geri yüklenemedi: {}", e),
        }
    }
}

impl Drop for IdentityGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_mac_is_locally_administered_unicast() {
        let avoid = MacAddr::new(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff);
        for _ in 0..20 {
            let mac = random_fake_mac(avoid).unwrap();
            let first = mac.octets()[0];
            assert_eq!(first & 0x02, 0x02, "locally administered bit set");
            assert_eq!(first & 0x01, 0x00, "multicast bit clear");
            assert!(!mac.is_multicast());
            assert_ne!(mac, avoid);
        }
    }

    #[test]
    fn unescapes_nmcli_terse_colons() {
        assert_eq!(unescape_terse("Ev\\: Wi-Fi"), "Ev: Wi-Fi");
        assert_eq!(unescape_terse("MyNet"), "MyNet");
    }
}
