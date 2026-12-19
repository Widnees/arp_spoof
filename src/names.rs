use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use pnet::util::MacAddr;

pub const MAX_NAME_LEN: usize = 32;

/// MAC adresine bagli cihaz isimleri. Isimler `device-names.tsv` dosyasinda
/// tutulur; ayni MAC bir sonraki taramada gorunurse isim otomatik yuklenir.
pub struct DeviceNames {
    path: Option<PathBuf>,
    names: HashMap<MacAddr, String>,
}

impl DeviceNames {
    pub fn load() -> Self {
        let path = names_path();
        let names = path
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .map(|content| parse(&content))
            .unwrap_or_default();
        Self { path, names }
    }

    pub fn get(&self, mac: MacAddr) -> Option<&str> {
        self.names.get(&mac).map(String::as_str)
    }

    /// Bos isim kaydi siler. Kayit basariliysa true doner; dosya yolu yoksa
    /// veya yazilamazsa isim yine bellekte guncellenir.
    pub fn set(&mut self, mac: MacAddr, raw_name: &str) -> bool {
        let name = sanitize_name(raw_name);
        if name.is_empty() {
            self.names.remove(&mac);
        } else {
            self.names.insert(mac, name);
        }
        self.save()
    }

    fn save(&self) -> bool {
        let Some(path) = &self.path else {
            return false;
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if fs::create_dir_all(parent).is_err() {
                return false;
            }
        }
        let mut lines: Vec<String> = self
            .names
            .iter()
            .map(|(mac, name)| format!("{}\t{}", mac, name))
            .collect();
        lines.sort();
        let mut content = lines.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, content).is_err() {
            return false;
        }
        fs::rename(&tmp, path).is_ok()
    }
}

pub fn sanitize_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(MAX_NAME_LEN).collect()
}

fn parse(content: &str) -> HashMap<MacAddr, String> {
    let mut names = HashMap::new();
    for line in content.lines() {
        let Some((mac, name)) = line.split_once('\t') else {
            continue;
        };
        let Ok(mac) = mac.trim().parse::<MacAddr>() else {
            continue;
        };
        let name = sanitize_name(name);
        if !name.is_empty() {
            names.insert(mac, name);
        }
    }
    names
}

fn names_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ARP_SPOOF_NAMES") {
        let path = PathBuf::from(path);
        if !path.as_os_str().is_empty() {
            return Some(path);
        }
    }
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
    Some(config.join("arp_spoof").join("device-names.tsv"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_collapses_whitespace_and_strips_controls() {
        assert_eq!(sanitize_name("  Ali\n\tTelefon  "), "Ali Telefon");
        assert_eq!(sanitize_name("\u{7}\n\t"), "");
    }

    #[test]
    fn sanitize_limits_length() {
        let long = "a".repeat(MAX_NAME_LEN + 10);
        assert_eq!(sanitize_name(&long).chars().count(), MAX_NAME_LEN);
    }

    #[test]
    fn set_saves_and_loads_entries_by_mac() {
        use pnet::util::MacAddr;

        let dir = std::env::temp_dir().join(format!("arp_spoof_names_test_{}", std::process::id()));
        let path = dir.join("device-names.tsv");
        let _ = fs::remove_dir_all(&dir);
        let mut names = DeviceNames {
            path: Some(path.clone()),
            names: HashMap::new(),
        };
        let mac = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x10);

        assert!(names.set(mac, "  Telefon  "));
        assert_eq!(names.get(mac), Some("Telefon"));
        let loaded = parse(&fs::read_to_string(&path).unwrap());
        assert_eq!(loaded.get(&mac).map(String::as_str), Some("Telefon"));

        assert!(names.set(mac, ""));
        assert!(names.get(mac).is_none());

        assert!(names.set(mac, "Telefon"));
        assert!(names.set(mac, "  \t  "));
        assert!(names.get(mac).is_none());
        let loaded = parse(&fs::read_to_string(&path).unwrap());
        assert!(loaded.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_skips_invalid_lines_and_empty_names() {
        let content = "\
aa:bb:cc:dd:ee:ff\tTelefon
bad-line
00:11:22:33:44:55\t   \n";
        let names = parse(content);
        assert_eq!(names.len(), 1);
        assert_eq!(
            names
                .get(&"aa:bb:cc:dd:ee:ff".parse().unwrap())
                .map(String::as_str),
            Some("Telefon")
        );
    }
}
