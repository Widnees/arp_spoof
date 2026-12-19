use std::net::Ipv4Addr;

use crate::qos::{MAX_LIMIT_KBIT, MIN_LIMIT_KBIT};
use crate::shared::AttackMode;

pub const USAGE: &str = "\
Kullanım: arp_spoof [SEÇENEKLER]

Yetkili laboratuvar ağlarında ARP/NDP keşfi ve spoofing.

Seçenekler:
  --iface <ad>           Arayüzü elle seç (veth gibi sanal laboratuvar arayüzleri dahil)
  --gateway <ipv4>       Varsayılan rota yerine gateway IPv4 adresini kullan
  --scan-prefix <1-32>   Tarama prefix'ini daralt (arayüz prefix'i ve /22 ile sınırlı)
  --quiet-ms <ms>        Tarama sonrası sessizlik süresi (varsayılan 600, en fazla 60000)
  --mode <1|2|3|4>       Mod: 1 single, 2 everyone, 3 except, 4 priority (bant önceliği)
  --limit-kbit <kbit>    Bant modunda önceliksiz cihaz başına hız sınırı (8-1000000, varsayılan 256)
  --qos-force            Yedeklenemeyen özel root qdisc'i zorla değiştir (eski yapılandırma kaybolur)
  --hide-id              Sahte MAC ile Wi-Fi'ye yeniden bağlan, IPv6'yı kapat; çıkışta geri yükle (NetworkManager)
  --discover             Yalnızca cihazları keşfet ve raporla (spoof/sysctl/qdisc yok)
  --verbose              Ayrıntılı [DEBUG] günlükleri (ARP_SPOOF_DEBUG=1 de çalışır)
  -h, --help             Bu yardımı göster
";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub help: bool,
    pub verbose: bool,
    pub discover: bool,
    pub iface: Option<String>,
    pub gateway: Option<Ipv4Addr>,
    pub scan_prefix: Option<u8>,
    pub quiet_ms: Option<u64>,
    pub mode: Option<AttackMode>,
    pub limit_kbit: Option<u32>,
    pub qos_force: bool,
    pub hide_id: bool,
}

fn take_value(
    flag: &str,
    inline: Option<String>,
    args: &mut impl Iterator<Item = String>,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    args.next()
        .ok_or_else(|| format!("{} için değer gerekli", flag))
}

fn reject_inline(flag: &str, inline: &Option<String>) -> Result<(), String> {
    if inline.is_some() {
        Err(format!("{} değer almaz", flag))
    } else {
        Ok(())
    }
}

fn parse_mode(value: &str) -> Result<AttackMode, String> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "single" => Ok(AttackMode::Single),
        "2" | "everyone" | "all" => Ok(AttackMode::Everyone),
        "3" | "except" | "except-one" => Ok(AttackMode::ExceptOne),
        "4" | "priority" | "qos" | "bandwidth" | "band" => Ok(AttackMode::Priority),
        _ => Err(format!(
            "geçersiz mod '{}' (1/single, 2/everyone, 3/except veya 4/priority)",
            value
        )),
    }
}

pub fn parse_args<I>(args: I) -> Result<Options, String>
where
    I: IntoIterator<Item = String>,
{
    let mut opts = Options::default();
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };

        match flag.as_str() {
            "-h" | "--help" => {
                reject_inline(&flag, &inline)?;
                opts.help = true;
            }
            "-v" | "--verbose" => {
                reject_inline(&flag, &inline)?;
                opts.verbose = true;
            }
            "--qos-force" => {
                reject_inline(&flag, &inline)?;
                opts.qos_force = true;
            }
            "--hide-id" => {
                reject_inline(&flag, &inline)?;
                opts.hide_id = true;
            }
            "--discover" => {
                reject_inline(&flag, &inline)?;
                opts.discover = true;
            }
            "--iface" => {
                let v = take_value(&flag, inline, &mut args)?;
                if v.is_empty() {
                    return Err("--iface boş olamaz".to_string());
                }
                opts.iface = Some(v);
            }
            "--gateway" => {
                let v = take_value(&flag, inline, &mut args)?;
                let ip: Ipv4Addr = v
                    .parse()
                    .map_err(|_| format!("geçersiz IPv4 gateway: '{}'", v))?;
                opts.gateway = Some(ip);
            }
            "--scan-prefix" => {
                let v = take_value(&flag, inline, &mut args)?;
                let prefix: u8 = v
                    .parse()
                    .map_err(|_| format!("geçersiz scan-prefix: '{}'", v))?;
                if !(1..=32).contains(&prefix) {
                    return Err("--scan-prefix 1-32 arasında olmalı".to_string());
                }
                opts.scan_prefix = Some(prefix);
            }
            "--quiet-ms" => {
                let v = take_value(&flag, inline, &mut args)?;
                let ms: u64 = v
                    .parse()
                    .map_err(|_| format!("geçersiz quiet-ms: '{}'", v))?;
                if ms > 60_000 {
                    return Err("--quiet-ms en fazla 60000 olabilir".to_string());
                }
                opts.quiet_ms = Some(ms);
            }
            "--mode" => {
                let v = take_value(&flag, inline, &mut args)?;
                opts.mode = Some(parse_mode(&v)?);
            }
            "--limit-kbit" => {
                let v = take_value(&flag, inline, &mut args)?;
                let kbit: u32 = v
                    .parse()
                    .map_err(|_| format!("geçersiz limit-kbit: '{}'", v))?;
                if !(MIN_LIMIT_KBIT..=MAX_LIMIT_KBIT).contains(&kbit) {
                    return Err(format!(
                        "--limit-kbit {}-{} arasında olmalı",
                        MIN_LIMIT_KBIT, MAX_LIMIT_KBIT
                    ));
                }
                opts.limit_kbit = Some(kbit);
            }
            _ if flag.starts_with('-') => return Err(format!("bilinmeyen seçenek: {}", flag)),
            _ => return Err(format!("beklenmeyen konumsal argüman: {}", arg)),
        }
    }

    Ok(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(items: &[&str]) -> Result<Options, String> {
        parse_args(items.iter().map(|s| s.to_string()))
    }

    #[test]
    fn parses_all_options() {
        let opts = parse(&[
            "--iface",
            "veth0",
            "--gateway=192.168.50.1",
            "--scan-prefix",
            "24",
            "--quiet-ms=250",
            "--mode",
            "3",
            "--limit-kbit",
            "512",
            "--qos-force",
            "--hide-id",
            "--discover",
            "--verbose",
        ])
        .unwrap();
        assert_eq!(opts.iface.as_deref(), Some("veth0"));
        assert_eq!(opts.gateway, Some(Ipv4Addr::new(192, 168, 50, 1)));
        assert_eq!(opts.scan_prefix, Some(24));
        assert_eq!(opts.quiet_ms, Some(250));
        assert_eq!(opts.mode, Some(AttackMode::ExceptOne));
        assert_eq!(opts.limit_kbit, Some(512));
        assert!(opts.qos_force);
        assert!(opts.hide_id);
        assert!(opts.discover);
        assert!(opts.verbose);
        assert!(!opts.help);
    }

    #[test]
    fn parses_modes_and_help() {
        assert_eq!(parse(&["--mode=1"]).unwrap().mode, Some(AttackMode::Single));
        assert_eq!(
            parse(&["--mode", "everyone"]).unwrap().mode,
            Some(AttackMode::Everyone)
        );
        assert_eq!(
            parse(&["--mode", "EXCEPT"]).unwrap().mode,
            Some(AttackMode::ExceptOne)
        );
        assert_eq!(
            parse(&["--mode", "4"]).unwrap().mode,
            Some(AttackMode::Priority)
        );
        assert_eq!(
            parse(&["--mode", "priority"]).unwrap().mode,
            Some(AttackMode::Priority)
        );
        assert_eq!(
            parse(&["--mode", "qos", "--limit-kbit=1024"])
                .unwrap()
                .limit_kbit,
            Some(1024)
        );
        assert!(parse(&["-h"]).unwrap().help);
        assert!(parse(&["--help"]).unwrap().help);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse(&["--unknown"]).is_err());
        assert!(parse(&["positional"]).is_err());
        assert!(parse(&["--iface"]).is_err());
        assert!(parse(&["--iface="]).is_err());
        assert!(parse(&["--gateway", "not-an-ip"]).is_err());
        assert!(parse(&["--scan-prefix", "0"]).is_err());
        assert!(parse(&["--scan-prefix", "33"]).is_err());
        assert!(parse(&["--quiet-ms", "60001"]).is_err());
        assert!(parse(&["--mode", "5"]).is_err());
        assert!(parse(&["--limit-kbit", "0"]).is_err());
        assert!(parse(&["--limit-kbit", "7"]).is_err());
        assert_eq!(parse(&["--limit-kbit", "8"]).unwrap().limit_kbit, Some(8));
        assert!(parse(&["--limit-kbit", "1000001"]).is_err());
        assert!(parse(&["--limit-kbit", "abc"]).is_err());
        assert!(parse(&["--qos-force=yes"]).is_err());
        assert!(parse(&["--hide-id=yes"]).is_err());
        assert!(parse(&["--verbose=yes"]).is_err());
    }
}
