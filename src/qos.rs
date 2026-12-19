use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use pnet::ipnetwork::IpNetwork;
use pnet::util::MacAddr;

use crate::net::NetworkInfo;
use crate::shared::{MutexExt, Shared};

/// Bant onceligi modunda onceliksiz cihaz basina varsayilan hiz siniri.
pub const DEFAULT_LIMIT_KBIT: u32 = 256;
/// Alt sinir, kontrol/NDP trafiginin acliktan etkilenmemesi icin makul tutulur.
pub const MIN_LIMIT_KBIT: u32 = 8;
pub const MAX_LIMIT_KBIT: u32 = 1_000_000;

const ROOT_RATE: &str = "1gbit";
const DEFAULT_CLASS: &str = "1:999";
const FIRST_LOW_CLASS: u16 = 0x10;
const LAST_LOW_CLASS: u16 = 0xfff0;

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn spawn_tc(args: &[String]) -> Result<Output, String> {
    Command::new("tc").args(args).output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "tc komutu bulunamadı (iproute2 paketi gerekli)".to_string()
        } else {
            format!("tc çalıştırılamadı: {}", e)
        }
    })
}

fn tc_error(args: &[String], output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    format!("tc {} başarısız: {}", args.join(" "), detail)
}

fn run_tc(args: &[String]) -> Result<(), String> {
    let output = spawn_tc(args)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(tc_error(args, &output))
    }
}

fn run_tc_stdout(args: &[String]) -> Result<String, String> {
    let output = spawn_tc(args)?;
    if !output.status.success() {
        return Err(tc_error(args, &output));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn qdisc_add_args(iface: &str) -> Vec<String> {
    argv(&[
        "qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "999", "r2q", "10",
    ])
}

fn qdisc_replace_args(iface: &str) -> Vec<String> {
    argv(&[
        "qdisc", "replace", "dev", iface, "root", "handle", "1:", "htb", "default", "999", "r2q",
        "10",
    ])
}

fn qdisc_del_args(iface: &str) -> Vec<String> {
    argv(&["qdisc", "del", "dev", iface, "root"])
}

fn qdisc_show_args(iface: &str) -> Vec<String> {
    argv(&["qdisc", "show", "dev", iface])
}

fn class_show_args(iface: &str) -> Vec<String> {
    argv(&["class", "show", "dev", iface])
}

fn filter_show_args(iface: &str) -> Vec<String> {
    argv(&["filter", "show", "dev", iface])
}

fn parse_root_qdisc_info(output: &str) -> Option<(String, String)> {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("qdisc") {
            continue;
        }
        let Some(kind) = parts.next() else {
            continue;
        };
        let Some(handle) = parts.next() else {
            continue;
        };
        if parts.any(|p| p == "root") {
            return Some((kind.to_string(), handle.to_string()));
        }
    }
    None
}

fn is_default_root_qdisc(kind: &str) -> bool {
    matches!(
        kind,
        "noqueue"
            | "fq_codel"
            | "pfifo_fast"
            | "pfifo"
            | "mq"
            | "fq"
            | "sfq"
            | "codel"
            | "pie"
            | "hhf"
    )
}

#[derive(Debug)]
enum QdiscBackup {
    /// Kernel-selected/default root qdisc; deleting our qdisc restores the default.
    Default,
    /// Commands that recreate the pre-existing HTB root qdisc after ours is deleted.
    Restore(Vec<Vec<String>>),
    /// Explicit `--qos-force` override for configurations that cannot be backed up.
    Discard,
}

fn parse_u32_auto(token: &str) -> Result<u32, String> {
    if let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).map_err(|_| format!("geçersiz sayı: '{}'", token))
    } else {
        token
            .parse::<u32>()
            .map_err(|_| format!("geçersiz sayı: '{}'", token))
    }
}

fn parse_hex_u32(token: &str) -> Result<u32, String> {
    let hex = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    u32::from_str_radix(hex, 16).map_err(|_| format!("geçersiz hex değer: '{}'", token))
}

fn parse_htb_qdisc_show(output: &str) -> Result<(String, Vec<String>), String> {
    let mut root: Option<(String, Vec<String>)> = None;
    for line in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 4 || toks[0] != "qdisc" {
            return Err(format!("beklenmeyen qdisc satırı: {}", line));
        }
        let kind = toks[1];
        let handle = toks[2];
        let Some(root_pos) = toks.iter().position(|t| *t == "root") else {
            return Err(format!("alt qdisc yapılandırması desteklenmiyor: {}", line));
        };
        if root.is_some() {
            return Err("birden fazla root qdisc satırı".to_string());
        }
        if kind != "htb" {
            return Err(format!("root qdisc htb değil: {}", kind));
        }
        if root_pos != 3 {
            return Err(format!("beklenmeyen root qdisc satırı: {}", line));
        }

        let mut opts = Vec::new();
        let mut i = root_pos + 1;
        while i < toks.len() {
            let need_value = |i: usize| {
                toks.get(i + 1)
                    .copied()
                    .ok_or_else(|| format!("qdisc alanı eksik: {}", toks[i]))
            };
            match toks[i] {
                "refcnt" | "direct_packets_stat" => {
                    need_value(i)?;
                    i += 2;
                }
                "default" => {
                    let raw = need_value(i)?;
                    let value = parse_u32_auto(raw)?;
                    opts.push("default".to_string());
                    opts.push(format!("0x{:x}", value));
                    i += 2;
                }
                "r2q" | "direct_qlen" => {
                    let key = toks[i];
                    let raw = need_value(i)?;
                    let _: u32 = raw
                        .parse()
                        .map_err(|_| format!("geçersiz {} değeri: '{}'", key, raw))?;
                    opts.push(key.to_string());
                    opts.push(raw.to_string());
                    i += 2;
                }
                "offload" => {
                    opts.push("offload".to_string());
                    i += 1;
                }
                other => return Err(format!("desteklenmeyen htb qdisc alanı: {}", other)),
            }
        }
        root = Some((handle.to_string(), opts));
    }
    root.ok_or_else(|| "root qdisc satırı bulunamadı".to_string())
}

struct HtbClassSpec {
    handle: String,
    parent: String,
    is_root: bool,
    rate: String,
    ceil: Option<String>,
    burst: Option<String>,
    cburst: Option<String>,
    prio: Option<String>,
    quantum: Option<String>,
}

fn parse_htb_class_line(line: &str, qdisc_handle: &str) -> Result<HtbClassSpec, String> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 4 || toks[0] != "class" || toks[1] != "htb" {
        return Err(format!("beklenmeyen sınıf satırı: {}", line));
    }
    let handle = toks[2].to_string();
    let mut is_root = false;
    let mut parent: Option<String> = None;
    let mut rate: Option<String> = None;
    let mut ceil = None;
    let mut burst = None;
    let mut cburst = None;
    let mut prio = None;
    let mut quantum = None;

    let mut i = 3;
    while i < toks.len() {
        let next_value = |i: usize| {
            toks.get(i + 1)
                .copied()
                .ok_or_else(|| format!("sınıf alanı eksik: {}", toks[i]))
        };
        match toks[i] {
            "root" => {
                if is_root || parent.is_some() {
                    return Err(format!("çelişkili root/parent: {}", line));
                }
                is_root = true;
                i += 1;
            }
            "parent" => {
                if is_root || parent.is_some() {
                    return Err(format!("çelişkili root/parent: {}", line));
                }
                parent = Some(next_value(i)?.to_string());
                i += 2;
            }
            "prio" => {
                let raw = next_value(i)?;
                let _: u32 = raw
                    .parse()
                    .map_err(|_| format!("geçersiz prio değeri: '{}'", raw))?;
                prio = Some(raw.to_string());
                i += 2;
            }
            "rate" => {
                rate = Some(next_value(i)?.to_ascii_lowercase());
                i += 2;
            }
            "ceil" => {
                ceil = Some(next_value(i)?.to_ascii_lowercase());
                i += 2;
            }
            "burst" => {
                burst = Some(next_value(i)?.to_ascii_lowercase());
                i += 2;
            }
            "cburst" => {
                cburst = Some(next_value(i)?.to_ascii_lowercase());
                i += 2;
            }
            "quantum" => {
                quantum = Some(next_value(i)?.to_ascii_lowercase());
                i += 2;
            }
            "leaf" => {
                return Err(format!(
                    "sınıf alt qdisc yapılandırması desteklenmiyor: {}",
                    line
                ));
            }
            other => return Err(format!("desteklenmeyen htb sınıf alanı: {}", other)),
        }
    }

    if is_root == parent.is_some() {
        return Err(format!("sınıf root/parent bilgisi eksik: {}", handle));
    }
    let parent = parent.unwrap_or_else(|| qdisc_handle.to_string());
    let rate = rate.ok_or_else(|| format!("sınıf rate bilgisi yok: {}", handle))?;
    Ok(HtbClassSpec {
        handle,
        parent,
        is_root,
        rate,
        ceil,
        burst,
        cburst,
        prio,
        quantum,
    })
}

fn restore_class_args(iface: &str, spec: &HtbClassSpec) -> Vec<String> {
    let mut args = argv(&[
        "class",
        "add",
        "dev",
        iface,
        "parent",
        &spec.parent,
        "classid",
        &spec.handle,
        "htb",
        "rate",
        &spec.rate,
    ]);
    if let Some(v) = &spec.ceil {
        args.push("ceil".to_string());
        args.push(v.clone());
    }
    if let Some(v) = &spec.burst {
        args.push("burst".to_string());
        args.push(v.clone());
    }
    if let Some(v) = &spec.cburst {
        args.push("cburst".to_string());
        args.push(v.clone());
    }
    if let Some(v) = &spec.prio {
        args.push("prio".to_string());
        args.push(v.clone());
    }
    if let Some(v) = &spec.quantum {
        args.push("quantum".to_string());
        args.push(v.clone());
    }
    args
}

#[derive(Debug, PartialEq, Eq)]
struct FilterMatch {
    value: u32,
    mask: u32,
    offset: u32,
}

#[derive(Debug, PartialEq, Eq)]
struct FilterRule {
    parent: String,
    protocol: String,
    pref: String,
    flowid: String,
    matches: Vec<FilterMatch>,
}

fn parse_u32_match(text: &str) -> Result<FilterMatch, String> {
    let toks: Vec<&str> = text.split_whitespace().collect();
    if toks.len() != 3 || toks[1] != "at" {
        return Err(format!("desteklenmeyen u32 match: {}", text));
    }
    let (val, mask) = toks[0]
        .split_once('/')
        .ok_or_else(|| format!("geçersiz u32 match: {}", toks[0]))?;
    let value = parse_hex_u32(val)?;
    let mask = parse_hex_u32(mask)?;
    let offset: u32 = toks[2]
        .parse()
        .map_err(|_| format!("geçersiz match offset: {}", toks[2]))?;
    Ok(FilterMatch {
        value,
        mask,
        offset,
    })
}

/// Parses one non-indented `tc filter show` line. Returns `None` for u32
/// header/hash-table lines that are not rules themselves.
fn parse_u32_filter_line(line: &str) -> Result<Option<FilterRule>, String> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 10
        || toks[0] != "filter"
        || toks[1] != "parent"
        || toks[3] != "protocol"
        || toks[5] != "pref"
    {
        return Err(format!("beklenmeyen filtre satırı: {}", line));
    }
    let parent = toks[2].to_string();
    let protocol = toks[4].to_string();
    let pref = toks[6].to_string();
    let kind = toks[7];
    if kind != "u32" {
        return Err(format!("desteklenmeyen filtre türü: {}", kind));
    }
    if toks[8] != "chain" || toks[9] != "0" {
        return Err(format!("desteklenmeyen filtre zinciri: {}", line));
    }
    if toks.len() == 10 {
        return Ok(None);
    }
    if toks[10] != "fh" || toks.len() < 12 {
        return Err(format!("beklenmeyen u32 filtre başlığı: {}", line));
    }
    if !toks[11].contains("::") {
        return Ok(None);
    }

    let mut flowid = None;
    let mut i = 12;
    while i < toks.len() {
        match toks[i] {
            "order" | "bkt" | "handle" => {
                if toks.get(i + 1).is_none() {
                    return Err(format!("eksik filtre alanı: {}", toks[i]));
                }
                i += 2;
            }
            "key" => {
                if toks.get(i + 1) != Some(&"ht") || toks.get(i + 2).is_none() {
                    return Err(format!("beklenmeyen key alanı: {}", line));
                }
                i += 3;
            }
            "flowid" => {
                let val = toks
                    .get(i + 1)
                    .ok_or_else(|| format!("flowid değeri yok: {}", line))?;
                flowid = Some((*val).to_string());
                i += 2;
            }
            "not_in_hw" => i += 1,
            other => return Err(format!("desteklenmeyen u32 filtre alanı: {}", other)),
        }
    }
    let flowid = flowid.ok_or_else(|| format!("u32 filtresinde flowid yok: {}", line))?;
    Ok(Some(FilterRule {
        parent,
        protocol,
        pref,
        flowid,
        matches: Vec::new(),
    }))
}

fn parse_htb_filter_rules(output: &str) -> Result<Vec<FilterRule>, String> {
    let mut rules = Vec::new();
    let mut current: Option<FilterRule> = None;
    let finalize = |rule: FilterRule| -> Result<FilterRule, String> {
        if rule.matches.is_empty() {
            return Err(format!("u32 filtresinde match yok (pref {})", rule.pref));
        }
        Ok(rule)
    };

    for raw in output.lines() {
        if raw.trim().is_empty() {
            continue;
        }
        if raw.chars().next().is_some_and(|c| c.is_whitespace()) {
            let Some(rule) = current.as_mut() else {
                return Err(format!("beklenmeyen filtre devam satırı: {}", raw.trim()));
            };
            let trimmed = raw.trim();
            let Some(rest) = trimmed.strip_prefix("match ") else {
                return Err(format!("desteklenmeyen filtre devam satırı: {}", trimmed));
            };
            rule.matches.push(parse_u32_match(rest.trim())?);
            continue;
        }
        if let Some(rule) = current.take() {
            rules.push(finalize(rule)?);
        }
        if let Some(rule) = parse_u32_filter_line(raw.trim())? {
            current = Some(rule);
        }
    }
    if let Some(rule) = current.take() {
        rules.push(finalize(rule)?);
    }
    Ok(rules)
}

fn restore_filter_args(iface: &str, rule: &FilterRule) -> Vec<String> {
    let mut args = argv(&[
        "filter",
        "add",
        "dev",
        iface,
        "parent",
        &rule.parent,
        "protocol",
        &rule.protocol,
        "pref",
        &rule.pref,
        "u32",
    ]);
    for m in &rule.matches {
        args.extend(argv(&["match", "u32"]));
        args.push(format!("0x{:08x}", m.value));
        args.push(format!("0x{:08x}", m.mask));
        args.push("at".to_string());
        args.push(m.offset.to_string());
    }
    args.extend(argv(&["flowid", &rule.flowid]));
    args
}

fn parse_htb_restore_plan(
    iface: &str,
    qdisc_out: &str,
    class_out: &str,
    filter_out: &str,
) -> Result<Vec<Vec<String>>, String> {
    let (qdisc_handle, qdisc_opts) = parse_htb_qdisc_show(qdisc_out)?;
    let qdisc_major = qdisc_handle
        .split_once(':')
        .map(|(major, _)| major)
        .ok_or_else(|| format!("geçersiz qdisc handle: {}", qdisc_handle))?;

    let mut classes = Vec::new();
    let mut root_count = 0usize;
    for line in class_out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let spec = parse_htb_class_line(line, &qdisc_handle)?;
        if spec.is_root {
            root_count += 1;
        }
        let class_major = spec
            .handle
            .split_once(':')
            .map(|(major, _)| major)
            .ok_or_else(|| format!("geçersiz sınıf kimliği: {}", spec.handle))?;
        if class_major != qdisc_major {
            return Err(format!(
                "sınıf {} qdisc {} ile uyumsuz",
                spec.handle, qdisc_handle
            ));
        }
        classes.push(spec);
    }
    if root_count != 1 {
        return Err(format!("htb kök sınıfı sayısı beklenmedik: {}", root_count));
    }

    let filters = parse_htb_filter_rules(filter_out)?;
    let mut commands = Vec::new();
    let mut qdisc_args = argv(&[
        "qdisc",
        "add",
        "dev",
        iface,
        "root",
        "handle",
        &qdisc_handle,
        "htb",
    ]);
    qdisc_args.extend(qdisc_opts);
    commands.push(qdisc_args);

    let mut pending = classes;
    let mut created: HashSet<String> = HashSet::new();
    created.insert(qdisc_handle.clone());
    while !pending.is_empty() {
        let Some(pos) = pending.iter().position(|c| created.contains(&c.parent)) else {
            return Err("htb sınıf ağacı sıralanamadı".to_string());
        };
        let spec = pending.remove(pos);
        if !created.insert(spec.handle.clone()) {
            return Err(format!("yinelenen sınıf kimliği: {}", spec.handle));
        }
        commands.push(restore_class_args(iface, &spec));
    }

    for rule in &filters {
        if !created.contains(&rule.parent) {
            return Err(format!(
                "filtre parent qdisc/sınıfı bulunamadı: {}",
                rule.parent
            ));
        }
        commands.push(restore_filter_args(iface, rule));
    }
    Ok(commands)
}

fn snapshot_existing_qdisc(iface: &str, force: bool) -> Result<QdiscBackup, String> {
    let qdisc_out = run_tc_stdout(&qdisc_show_args(iface))?;
    let Some((kind, handle)) = parse_root_qdisc_info(&qdisc_out) else {
        if force {
            return Ok(QdiscBackup::Discard);
        }
        return Err(format!(
            "'{}' arayüzünün root qdisc bilgisi okunamadı; güvenli olması için değişiklik yapılmadı \
             (özel qdisc yoksa --qos-force kullanın).",
            iface
        ));
    };
    if is_default_root_qdisc(&kind) {
        return Ok(QdiscBackup::Default);
    }
    if kind == "htb" {
        let class_out = run_tc_stdout(&class_show_args(iface))?;
        let filter_out = run_tc_stdout(&filter_show_args(iface))?;
        return match parse_htb_restore_plan(iface, &qdisc_out, &class_out, &filter_out) {
            Ok(cmds) => Ok(QdiscBackup::Restore(cmds)),
            Err(e) if force => {
                crate::dbg(&format!(
                    "QoS: mevcut HTB qdisc yedeklenemedi, --qos-force ile devam ediliyor: {}",
                    e
                ));
                Ok(QdiscBackup::Discard)
            }
            Err(e) => Err(format!(
                "'{}' arayüzündeki mevcut HTB qdisc otomatik yedeklenemedi ({} {}): {}. \
                 Mevcut yapılandırmayı kaybetmeyi kabul ediyorsanız --qos-force kullanın.",
                iface, kind, handle, e
            )),
        };
    }
    if force {
        return Ok(QdiscBackup::Discard);
    }
    Err(format!(
        "'{}' arayüzünde otomatik yedeklenemeyen özel root qdisc var ({} {}). \
         Değiştirmek için --qos-force kullanın (mevcut yapılandırma çıkışta geri gelmez).",
        iface, kind, handle
    ))
}

fn class_args(
    iface: &str,
    parent: &str,
    classid: &str,
    rate: &str,
    ceil: &str,
    prio: Option<u8>,
) -> Vec<String> {
    let mut args = argv(&[
        "class", "add", "dev", iface, "parent", parent, "classid", classid, "htb", "rate", rate,
        "ceil", ceil,
    ]);
    if let Some(prio) = prio {
        args.push("prio".to_string());
        args.push(prio.to_string());
    }
    args
}

fn filter_args(iface: &str, pref: u32, ip: Ipv4Addr, source: bool, flowid: &str) -> Vec<String> {
    let mut args = argv(&[
        "filter", "add", "dev", iface, "parent", "1:", "protocol", "ip", "pref",
    ]);
    args.push(pref.to_string());
    args.extend(argv(&["u32", "match", "ip"]));
    args.push(if source {
        "src".to_string()
    } else {
        "dst".to_string()
    });
    args.push(format!("{}/32", ip));
    args.extend(argv(&["flowid", flowid]));
    args
}

fn filter_args_v6(iface: &str, pref: u32, ip: Ipv6Addr, source: bool, flowid: &str) -> Vec<String> {
    let mut args = argv(&[
        "filter", "add", "dev", iface, "parent", "1:", "protocol", "ipv6", "pref",
    ]);
    args.push(pref.to_string());
    args.extend(argv(&["u32", "match", "ip6"]));
    args.push(if source {
        "src".to_string()
    } else {
        "dst".to_string()
    });
    args.push(format!("{}/128", ip));
    args.extend(argv(&["flowid", flowid]));
    args
}

struct QosState {
    next_class: u16,
    next_pref: u32,
    mac_classes: HashMap<MacAddr, String>,
    seen_v4: HashSet<Ipv4Addr>,
    seen_v6: HashSet<Ipv6Addr>,
}

impl QosState {
    fn new() -> Self {
        Self {
            next_class: FIRST_LOW_CLASS,
            next_pref: 1,
            mac_classes: HashMap::new(),
            seen_v4: HashSet::new(),
            seen_v6: HashSet::new(),
        }
    }

    fn allocate_class(&mut self) -> Result<String, String> {
        while self.next_class <= LAST_LOW_CLASS {
            let id = self.next_class;
            self.next_class = self.next_class.saturating_add(1);
            if matches!(id, 0x1 | 0x2 | 0x999) {
                continue;
            }
            return Ok(format!("1:{:x}", id));
        }
        Err("çok fazla cihaz: QoS sınıf kimliği tükendi".to_string())
    }

    fn next_pref(&mut self) -> u32 {
        let pref = self.next_pref;
        self.next_pref = self.next_pref.saturating_add(1);
        pref
    }
}

/// Bant onceligi icin arayuz uzerinde HTB qdisc'i kurar. Oncelikli cihazlar
/// spoof edilmedigi icin trafikleri bu qdisc'e girmez; diger cihazlarin IPv4
/// trafigi `--limit-kbit` ile sinirlanir. `Drop` qdisc'i kaldirir.
pub struct QosGuard {
    iface: String,
    limit_kbit: u32,
    skip_v4: HashSet<Ipv4Addr>,
    skip_v6: HashSet<Ipv6Addr>,
    backup: QdiscBackup,
    /// Kendi qdisc'imiz kurulduysa cikista onu silmek gerekir.
    installed: AtomicBool,
    /// Onceki qdisc kaldirildiysa (veya yeni qdisc kurulamadiysa) yedegi geri yukle.
    backup_pending: AtomicBool,
    warned: AtomicBool,
    state: Mutex<QosState>,
}

impl QosGuard {
    pub fn apply(net: &NetworkInfo, limit_kbit: u32, force: bool) -> Result<Self, String> {
        if !(MIN_LIMIT_KBIT..=MAX_LIMIT_KBIT).contains(&limit_kbit) {
            return Err(format!(
                "bant sınırı {}-{} kbit arasında olmalı",
                MIN_LIMIT_KBIT, MAX_LIMIT_KBIT
            ));
        }
        let iface = net.interface.name.clone();
        if iface.is_empty() {
            return Err("QoS için arayüz adı boş olamaz".to_string());
        }

        let mut skip_v4 = HashSet::new();
        skip_v4.insert(net.local_ip);
        skip_v4.insert(net.gateway_ip);
        let mut skip_v6 = HashSet::new();
        if let Some(v6) = net.local_ipv6 {
            skip_v6.insert(v6);
        }
        if let Some(v6) = net.gateway_ipv6() {
            skip_v6.insert(v6);
        }
        for ip in &net.interface.ips {
            match ip {
                IpNetwork::V4(v4) => {
                    skip_v4.insert(v4.ip());
                }
                IpNetwork::V6(v6) => {
                    skip_v6.insert(v6.ip());
                }
            }
        }

        // Once mevcut qdisc yapilandirmasini yedekle. Varsayilan qdisc'ler
        // silinince cekirdek varsayilanina doner; HTB qdisc'lerin sinif ve
        // u32 filtreleri cikista yeniden kurulmak uzere komut listesine alinir.
        // Yedeklenemeyen ozel bir qdisc varsa --qos-force olmadan dokunma.
        let backup = snapshot_existing_qdisc(&iface, force)?;
        let guard = Self {
            iface,
            limit_kbit,
            skip_v4,
            skip_v6,
            backup,
            installed: AtomicBool::new(false),
            backup_pending: AtomicBool::new(false),
            warned: AtomicBool::new(false),
            state: Mutex::new(QosState::new()),
        };

        // `tc qdisc replace` ayni handle'li mevcut HTB qdisc'i degistirmeye
        // calisir ve HTB bunu desteklemedigi icin hata verir. Bu yuzden ozel
        // qdisc'i once kaldir, sonra kendi qdisc'imizi ekle. Eski qdisc
        // yedeklendigi icin bu andan itibaren hata olursa Drop yedegi geri kurar.
        // Varsayilan/cekirdek qdisc'inde ise dogrudan replace kullanilir; cikista
        // kendi qdisc'imiz silinince cekirdek varsayilani geri gelir.
        let custom_old_qdisc = !matches!(guard.backup, QdiscBackup::Default);
        if custom_old_qdisc {
            run_tc(&qdisc_del_args(&guard.iface))?;
            guard.backup_pending.store(true, Ordering::SeqCst);
            run_tc(&qdisc_add_args(&guard.iface))?;
        } else {
            run_tc(&qdisc_replace_args(&guard.iface))?;
        }
        guard.installed.store(true, Ordering::SeqCst);

        run_tc(&class_args(
            &guard.iface,
            "1:",
            "1:1",
            ROOT_RATE,
            ROOT_RATE,
            None,
        ))?;
        run_tc(&class_args(
            &guard.iface,
            "1:1",
            DEFAULT_CLASS,
            ROOT_RATE,
            ROOT_RATE,
            Some(2),
        ))?;
        crate::dbg(&format!(
            "QoS qdisc hazır: {} (önceliksiz cihaz sınırı {} kbit/s)",
            guard.iface, guard.limit_kbit
        ));
        Ok(guard)
    }

    /// Yeni kesfedilen onceliksiz cihazlar icin sinif/filtre ekler. Gonderici
    /// dongusunde spoof paketlerinden once cagrilir; boylece cihaz zehirlenmeden
    /// once hiz siniri hazir olur. Eklenen filtre sayisini dondurur.
    pub fn sync(&self, shared: &Shared) -> Result<usize, String> {
        let targets_v4 = shared.snapshot_targets_v4(true);
        let targets_v6 = shared.snapshot_targets_v6(true);
        let mut state = self.state.lock_ok();
        let mut added = 0usize;

        for (ip, mac) in targets_v4 {
            if !shared.is_mac_allowed(mac) || self.skip_v4.contains(&ip) {
                continue;
            }
            if self.add_low_ip(&mut state, ip, mac)? {
                added += 1;
            }
        }
        for (ip, mac) in targets_v6 {
            if !shared.is_mac_allowed(mac) || self.skip_v6.contains(&ip) {
                continue;
            }
            if self.add_low_ipv6(&mut state, ip, mac)? {
                added += 1;
            }
        }
        Ok(added)
    }

    fn low_class(&self, state: &mut QosState, mac: MacAddr) -> Result<String, String> {
        if let Some(class) = state.mac_classes.get(&mac) {
            return Ok(class.clone());
        }
        let class = state.allocate_class()?;
        let rate = format!("{}kbit", self.limit_kbit);
        run_tc(&class_args(
            &self.iface,
            "1:1",
            &class,
            &rate,
            &rate,
            Some(3),
        ))?;
        state.mac_classes.insert(mac, class.clone());
        Ok(class)
    }

    fn add_low_ip(&self, state: &mut QosState, ip: Ipv4Addr, mac: MacAddr) -> Result<bool, String> {
        if state.seen_v4.contains(&ip) {
            return Ok(false);
        }
        let class = self.low_class(state, mac)?;

        // Filtreler basarisiz olursa IP'yi gorulmus sayma; sonraki turda tekrar
        // denenir (sinif zaten varsa yeniden eklenmez).
        for source in [false, true] {
            let pref = state.next_pref();
            run_tc(&filter_args(&self.iface, pref, ip, source, &class))?;
        }
        state.seen_v4.insert(ip);
        Ok(true)
    }

    fn add_low_ipv6(
        &self,
        state: &mut QosState,
        ip: Ipv6Addr,
        mac: MacAddr,
    ) -> Result<bool, String> {
        if state.seen_v6.contains(&ip) {
            return Ok(false);
        }
        let class = self.low_class(state, mac)?;

        for source in [false, true] {
            let pref = state.next_pref();
            run_tc(&filter_args_v6(&self.iface, pref, ip, source, &class))?;
        }
        state.seen_v6.insert(ip);
        Ok(true)
    }

    pub fn warn_once(&self, msg: &str) {
        if !self.warned.swap(true, Ordering::Relaxed) {
            eprintln!("⚠️  Bant kuralı güncellenemedi: {}", msg);
        }
    }

    pub fn restore(&self) {
        let was_installed = self.installed.swap(false, Ordering::SeqCst);
        let mut can_restore = true;
        if was_installed {
            match run_tc(&qdisc_del_args(&self.iface)) {
                Ok(()) => crate::dbg(&format!("QoS: {} root qdisc kaldırıldı", self.iface)),
                Err(e) => {
                    can_restore = false;
                    eprintln!(
                        "⚠️  Bant qdisc'i kaldırılamadı ve eski qdisc geri yüklenemedi ({}): {}",
                        self.iface, e
                    );
                }
            }
        }
        if self.backup_pending.swap(false, Ordering::SeqCst) && can_restore {
            self.restore_backup();
        }
    }

    fn restore_backup(&self) {
        let QdiscBackup::Restore(commands) = &self.backup else {
            return;
        };
        let mut first_error: Option<String> = None;
        let mut error_count = 0usize;
        for args in commands {
            if let Err(e) = run_tc(args) {
                if first_error.is_none() {
                    first_error = Some(e);
                }
                error_count += 1;
            }
        }
        match first_error {
            Some(e) => eprintln!(
                "⚠️  Eski qdisc yapılandırması tam geri yüklenemedi ({} hata, ilki): {}",
                error_count, e
            ),
            None => crate::dbg(&format!(
                "QoS: {} üzerindeki önceki qdisc yapılandırması geri yüklendi ({} komut)",
                self.iface,
                commands.len()
            )),
        }
    }
}

impl Drop for QosGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_arguments_match_ipv4_src_and_dst() {
        let dst = filter_args("wlan1", 7, Ipv4Addr::new(192, 168, 1, 5), false, "1:10");
        assert_eq!(
            dst,
            vec![
                "filter",
                "add",
                "dev",
                "wlan1",
                "parent",
                "1:",
                "protocol",
                "ip",
                "pref",
                "7",
                "u32",
                "match",
                "ip",
                "dst",
                "192.168.1.5/32",
                "flowid",
                "1:10"
            ]
        );

        let src = filter_args("wlan1", 8, Ipv4Addr::new(192, 168, 1, 5), true, "1:10");
        assert_eq!(
            src,
            vec![
                "filter",
                "add",
                "dev",
                "wlan1",
                "parent",
                "1:",
                "protocol",
                "ip",
                "pref",
                "8",
                "u32",
                "match",
                "ip",
                "src",
                "192.168.1.5/32",
                "flowid",
                "1:10"
            ]
        );
    }

    #[test]
    fn ipv6_filter_arguments_match_ip6_src_and_dst() {
        let dst = filter_args_v6(
            "wlan1",
            9,
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 5),
            false,
            "1:10",
        );
        assert_eq!(
            dst,
            vec![
                "filter",
                "add",
                "dev",
                "wlan1",
                "parent",
                "1:",
                "protocol",
                "ipv6",
                "pref",
                "9",
                "u32",
                "match",
                "ip6",
                "dst",
                "fe80::5/128",
                "flowid",
                "1:10"
            ]
        );
        let src = filter_args_v6(
            "wlan1",
            10,
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5),
            true,
            "1:10",
        );
        assert_eq!(src[13], "src");
        assert_eq!(src[14], "2001:db8::5/128");
    }

    #[test]
    fn class_and_qdisc_arguments_are_well_formed() {
        assert_eq!(
            class_args("wlan1", "1:1", "1:10", "256kbit", "256kbit", Some(3)),
            vec![
                "class", "add", "dev", "wlan1", "parent", "1:1", "classid", "1:10", "htb", "rate",
                "256kbit", "ceil", "256kbit", "prio", "3"
            ]
        );
        assert_eq!(
            qdisc_add_args("wlan1"),
            vec![
                "qdisc", "add", "dev", "wlan1", "root", "handle", "1:", "htb", "default", "999",
                "r2q", "10"
            ]
        );
        assert_eq!(
            qdisc_replace_args("wlan1"),
            vec![
                "qdisc", "replace", "dev", "wlan1", "root", "handle", "1:", "htb", "default",
                "999", "r2q", "10"
            ]
        );
        assert_eq!(
            qdisc_del_args("wlan1"),
            vec!["qdisc", "del", "dev", "wlan1", "root"]
        );
    }

    #[test]
    fn parses_root_qdisc_and_distinguishes_defaults() {
        let custom = "\
qdisc htb 1: root refcnt 2 r2q 10 default 999 direct_qlen 1000
qdisc fq_codel 0: parent 1:999 limit 10240p flows 1024 quantum 1514 target 5ms
";
        let info = parse_root_qdisc_info(custom).unwrap();
        assert_eq!(info, ("htb".to_string(), "1:".to_string()));
        assert!(!is_default_root_qdisc(&info.0));

        let default = "\
qdisc noqueue 0: root refcnt 2
";
        let info = parse_root_qdisc_info(default).unwrap();
        assert_eq!(info, ("noqueue".to_string(), "0:".to_string()));
        assert!(is_default_root_qdisc(&info.0));

        let child_only = "qdisc fq_codel 0: parent 1:999 limit 10240p\n";
        assert!(parse_root_qdisc_info(child_only).is_none());
        assert!(parse_root_qdisc_info("").is_none());
    }

    #[test]
    fn state_allocates_unique_classes_and_skips_reserved_ids() {
        let mut state = QosState::new();
        let a = state.allocate_class().unwrap();
        let b = state.allocate_class().unwrap();
        assert_eq!(a, "1:10");
        assert_eq!(b, "1:11");
        assert_ne!(a, b);

        state.next_class = 0x998;
        assert_eq!(state.allocate_class().unwrap(), "1:998");
        assert_eq!(state.allocate_class().unwrap(), "1:99a");
        state.next_class = LAST_LOW_CLASS;
        assert_eq!(state.allocate_class().unwrap(), "1:fff0");
        assert!(state.allocate_class().is_err());
    }

    #[test]
    fn restores_htb_qdisc_classes_and_filters_in_order() {
        let qdisc = "qdisc htb 1: root refcnt 2 r2q 10 default 0x999 direct_packets_stat 0 direct_qlen 1000\n";
        let classes = "\
class htb 1:11 parent 1:1 prio 3 rate 256Kbit ceil 256Kbit burst 1600b cburst 1600b
class htb 1:1 root rate 1Gbit ceil 1Gbit burst 1600b cburst 1600b
class htb 1:999 parent 1:1 prio 2 rate 1Gbit ceil 1Gbit burst 1600b cburst 1600b
";
        let filters = "\
filter parent 1: protocol ip pref 20 u32 chain 0 
filter parent 1: protocol ip pref 20 u32 chain 0 fh 801: ht divisor 1 
filter parent 1: protocol ip pref 20 u32 chain 0 fh 801::800 order 2048 key ht 801 bkt 0 flowid 1:10 not_in_hw 
  match c0a84433/ffffffff at 16 
filter parent 1: protocol ip pref 1 u32 chain 0 
filter parent 1: protocol ip pref 1 u32 chain 0 fh 800: ht divisor 1 
filter parent 1: protocol ip pref 1 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 flowid 1:2 not_in_hw 
  match c0a84443/ffffffff at 16 
";
        let plan = parse_htb_restore_plan("wlan1", qdisc, classes, filters).unwrap();
        assert_eq!(
            plan[0],
            vec![
                "qdisc",
                "add",
                "dev",
                "wlan1",
                "root",
                "handle",
                "1:",
                "htb",
                "r2q",
                "10",
                "default",
                "0x999",
                "direct_qlen",
                "1000"
            ]
        );
        assert_eq!(
            plan[1],
            vec![
                "class", "add", "dev", "wlan1", "parent", "1:", "classid", "1:1", "htb", "rate",
                "1gbit", "ceil", "1gbit", "burst", "1600b", "cburst", "1600b"
            ]
        );
        assert!(plan.contains(&argv(&[
            "class", "add", "dev", "wlan1", "parent", "1:1", "classid", "1:11", "htb", "rate",
            "256kbit", "ceil", "256kbit", "burst", "1600b", "cburst", "1600b", "prio", "3"
        ])));
        assert!(plan.contains(&argv(&[
            "filter",
            "add",
            "dev",
            "wlan1",
            "parent",
            "1:",
            "protocol",
            "ip",
            "pref",
            "20",
            "u32",
            "match",
            "u32",
            "0xc0a84433",
            "0xffffffff",
            "at",
            "16",
            "flowid",
            "1:10"
        ])));
        assert!(plan.contains(&argv(&[
            "filter",
            "add",
            "dev",
            "wlan1",
            "parent",
            "1:",
            "protocol",
            "ip",
            "pref",
            "1",
            "u32",
            "match",
            "u32",
            "0xc0a84443",
            "0xffffffff",
            "at",
            "16",
            "flowid",
            "1:2"
        ])));
    }

    #[test]
    fn rejects_unsupported_htb_configuration_instead_of_losing_it() {
        let qdisc = "qdisc htb 1: root refcnt 2 r2q 10 default 0x999\n";
        let root_and_child = "\
class htb 1:1 root rate 1Gbit ceil 1Gbit burst 1600b cburst 1600b
class htb 1:2 parent 1:1 prio 1 rate 1Gbit ceil 1Gbit burst 1600b cburst 1600b
";
        assert!(parse_htb_restore_plan("wlan1", qdisc, root_and_child, "").is_ok());
        assert!(parse_htb_restore_plan(
            "wlan1",
            qdisc,
            "class htb 1:1 root rate 1Gbit\nclass htb 1:2 parent 1:1 leaf 8001: prio 1 rate 1Gbit\n",
            ""
        )
        .is_err());
        assert!(parse_htb_restore_plan(
            "wlan1",
            "qdisc htb 1: root\nqdisc pfifo 8001: parent 1:1\n",
            root_and_child,
            ""
        )
        .is_err());
        assert!(parse_htb_restore_plan(
            "wlan1",
            qdisc,
            root_and_child,
            "filter parent 1: protocol ip pref 1 flower chain 0\n"
        )
        .is_err());
        assert!(parse_htb_restore_plan(
            "wlan1",
            qdisc,
            root_and_child,
            "filter parent 1: protocol ip pref 1 u32 chain 0 fh 800::800 flowid 1:2\n  action drop\n"
        )
        .is_err());
    }
}
