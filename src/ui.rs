use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use pnet::datalink::DataLinkSender;
use pnet::util::MacAddr;

use crate::names::{DeviceNames, MAX_NAME_LEN};
use crate::net::{ip_forward_enabled, NetworkInfo};
use crate::qos::{MAX_LIMIT_KBIT, MIN_LIMIT_KBIT};
use crate::scan::{interruptible_sleep, scan_pass, PICKER_SCAN_INTERVAL_MS};
use crate::shared::{AttackMode, Device, MutexExt, Shared};

/// Açılışta kimlik gizleme (sahte MAC, yeni IPv4, IPv6 kapalı) istenip
/// istenmediğini sorar. Ctrl+C `None` döner.
pub fn ask_hide_id(shared: &Shared) -> Option<bool> {
    loop {
        crate::out!("\n  🕶️  Korunma: sahte MAC, yeni IPv4 ve IPv6 kapalı uygulansın mı? [E/h]: ");
        match read_line_interruptible(shared) {
            LineRead::Line(line) => match line.trim().to_lowercase().as_str() {
                "" | "e" | "evet" | "y" | "yes" => return Some(true),
                "h" | "hayir" | "hayır" | "n" | "no" => return Some(false),
                _ => crate::say!("  \x1B[33mEvet için E, hayır için H gir.\x1B[0m"),
            },
            LineRead::Eof => return Some(false),
            LineRead::Interrupted => return None,
        }
    }
}

enum LineRead {
    Line(String),
    Eof,
    Interrupted,
}

/// Satır okuma sırasında Ctrl+C'yi sinyal olarak değil, 0x03 baytı olarak
/// almak için ham mod (ISIG kapalı). Böylece sinyal işleyicisine bağlı
/// kalmadan Ctrl+C anında algılanır.
struct LineRawMode {
    original: libc::termios,
}

impl LineRawMode {
    fn enable() -> Option<Self> {
        unsafe {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut term) != 0 {
                return None;
            }
            let original = term;
            term.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            term.c_iflag &= !(libc::IXON | libc::IXOFF);
            term.c_cc[libc::VMIN] = 1;
            term.c_cc[libc::VTIME] = 0;
            if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &term) != 0 {
                return None;
            }
            Some(Self { original })
        }
    }
}

impl Drop for LineRawMode {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.original);
        }
    }
}

/// Ctrl+C ve kapanma isteğinde bloklu kalmadan satır okur.
fn read_line_interruptible(shared: &Shared) -> LineRead {
    if let Some(_raw) = LineRawMode::enable() {
        let mut buf = String::new();
        loop {
            if !shared.is_running() {
                return LineRead::Interrupted;
            }
            if !poll_stdin(100) {
                continue;
            }
            let Some(b) = read_stdin_byte() else {
                return LineRead::Eof;
            };
            match b {
                0x03 => {
                    crate::out!("^C\n");
                    return LineRead::Interrupted;
                }
                b'\r' | b'\n' => {
                    crate::out!("\n");
                    return LineRead::Line(buf);
                }
                0x7f | 0x08 => {
                    if buf.pop().is_some() {
                        crate::out!("\x08 \x08");
                    }
                }
                0x15 => {
                    while buf.pop().is_some() {
                        crate::out!("\x08 \x08");
                    }
                }
                0x04 if buf.is_empty() => {
                    crate::out!("\n");
                    return LineRead::Eof;
                }
                0x20..=0x7e => {
                    let c = b as char;
                    buf.push(c);
                    crate::out!("{}", c);
                }
                _ => {}
            }
        }
    }

    // TTY yoksa (boru/yonlendirme) satır tamponlu okumaya düş.
    loop {
        if !shared.is_running() {
            return LineRead::Interrupted;
        }
        let mut pfd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return LineRead::Interrupted;
        }
        if rc == 0 {
            continue;
        }
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) => return LineRead::Eof,
            Ok(_) => return LineRead::Line(line),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return LineRead::Interrupted,
        }
    }
}

/// Açılışta saldırı modunu sorar. EOF/girdi yoksa `None` döner (saldırı başlamaz).
pub fn ask_attack_mode(shared: &Shared) -> Option<AttackMode> {
    use std::fmt::Write as _;
    let mut warn: Option<&str> = None;
    loop {
        let mut frame = String::new();
        let _ = writeln!(frame, "\x1B[2J\x1B[H");
        let _ = writeln!(frame, "\x1B[1;36m  ARP + NDP SPOOF\x1B[0m");
        let _ = writeln!(
            frame,
            "\x1B[2m  ────────────────────────────────────────\x1B[0m"
        );
        let _ = writeln!(
            frame,
            "  \x1B[1m1\x1B[0m  Hedef kes         \x1B[2mseçilenler\x1B[0m"
        );
        let _ = writeln!(
            frame,
            "  \x1B[1m2\x1B[0m  Herkesi kes       \x1B[2mtüm ağ\x1B[0m"
        );
        let _ = writeln!(
            frame,
            "  \x1B[1m3\x1B[0m  Hedef hariç kes   \x1B[2mseçilenler korunur\x1B[0m"
        );
        let _ = writeln!(
            frame,
            "  \x1B[1m4\x1B[0m  Bant önceliği     \x1B[2mseçilenler hızlı\x1B[0m"
        );
        let _ = writeln!(
            frame,
            "\x1B[2m  ────────────────────────────────────────\x1B[0m"
        );
        if let Some(w) = warn {
            let _ = writeln!(frame, "  \x1B[33m{}\x1B[0m", w);
        }
        let _ = write!(frame, "  Seçim [1-4]: ");
        crate::out!("{}", frame);

        let line = match read_line_interruptible(shared) {
            LineRead::Line(line) => line,
            LineRead::Eof => {
                eprintln!("\nGiriş okunamadı (EOF); çıkılıyor.");
                return None;
            }
            LineRead::Interrupted => return None,
        };

        match line.trim() {
            "1" => return Some(AttackMode::Single),
            "2" => return Some(AttackMode::Everyone),
            "3" => return Some(AttackMode::ExceptOne),
            "4" => return Some(AttackMode::Priority),
            _ => warn = Some("1-4 arasında bir seçim yap."),
        }
    }
}

/// Bant önceliğinde önceliksiz cihazlar için indirme hızı sınırını KB/s
/// olarak sorar; girilen değeri kbit/s'ye çevirir (1 KB/s = 8 kbit/s).
/// Boş girdi `default` (kbit/s) değerini kullanır, EOF da varsayılanla
/// devam eder; okuma kesilirse (Ctrl+C) `None` döner.
pub fn ask_limit_kbit(shared: &Shared, default: u32) -> Option<u32> {
    let default_kb = (default / 8).max(MIN_LIMIT_KBIT / 8);
    loop {
        crate::out!(
            "  Diğer cihazlar için indirme hızı sınırı KB/s [varsayılan {}]: ",
            default_kb
        );
        let line = match read_line_interruptible(shared) {
            LineRead::Line(line) => line,
            LineRead::Eof => return Some(default_kb * 8),
            LineRead::Interrupted => return None,
        };
        match parse_limit_input(&line, default_kb) {
            Ok(v) => return Some(v),
            Err(msg) => crate::say!("  \x1B[33m{}\x1B[0m", msg),
        }
    }
}

/// Girdiyi KB/s kabul eder ve kbit/s değerine çevirir.
fn parse_limit_input(line: &str, default_kb: u32) -> Result<u32, String> {
    let text = line.trim();
    if text.is_empty() {
        return Ok(default_kb * 8);
    }
    let value: u32 = text
        .parse()
        .map_err(|_| format!("Geçersiz sayı: '{}'", text))?;
    let min_kb = MIN_LIMIT_KBIT / 8;
    let max_kb = MAX_LIMIT_KBIT / 8;
    if !(min_kb..=max_kb).contains(&value) {
        return Err(format!(
            "{} ile {} KB/s arasında bir değer gir.",
            min_kb, max_kb
        ));
    }
    Ok(value * 8)
}

/// Terminali ham (raw) moda alan ve kapsam dışına çıkınca eski haline
/// döndüren koruyucu.
struct RawMode {
    original: libc::termios,
}

impl RawMode {
    fn enable() -> Option<Self> {
        unsafe {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut term) != 0 {
                return None;
            }
            let original = term;
            // Yalnızca girdi tarafını değiştir: satır tamponu ve echo kapalı,
            // ama Ctrl+C (ISIG) ve çıktı satır sonları (OPOST) çalışmaya devam eder.
            term.c_lflag &= !(libc::ICANON | libc::ECHO);
            term.c_iflag &= !(libc::IXON | libc::IXOFF);
            term.c_cc[libc::VMIN] = 1;
            term.c_cc[libc::VTIME] = 0;
            if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &term) != 0 {
                return None;
            }
            Some(Self { original })
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.original);
        }
    }
}

/// Terminalin (sütun, satır) boyutu (alınamazsa 80x24).
fn terminal_size() -> (usize, usize) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        (usize::from(ws.ws_col), usize::from(ws.ws_row))
    } else {
        (80, 24)
    }
}

enum Key {
    Up,
    Down,
    Space,
    Enter,
    Escape,
    Backspace,
    Tab,
    ClearSelection,
    Char(char),
    Quit,
    Other,
}

fn poll_stdin(timeout_ms: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
}

fn read_stdin_byte() -> Option<u8> {
    let mut b = 0u8;
    let n = unsafe {
        libc::read(
            libc::STDIN_FILENO,
            &mut b as *mut u8 as *mut libc::c_void,
            1,
        )
    };
    if n == 1 {
        Some(b)
    } else {
        None
    }
}

fn read_utf8_char(first: u8) -> Option<char> {
    let extra = match first {
        0xC2..=0xDF => 1,
        0xE0..=0xEF => 2,
        0xF0..=0xF4 => 3,
        _ => return None,
    };
    let mut buf = [0u8; 4];
    buf[0] = first;
    for slot in buf.iter_mut().take(extra + 1).skip(1) {
        if !poll_stdin(30) {
            return None;
        }
        *slot = read_stdin_byte()?;
        if *slot & 0xC0 != 0x80 {
            return None;
        }
    }
    std::str::from_utf8(&buf[..=extra])
        .ok()
        .and_then(|s| s.chars().next())
}

/// `timeout_ms` boyunca tuş bekler. `None` = zaman aşımı.
fn read_key(timeout_ms: i32) -> Option<Key> {
    if !poll_stdin(timeout_ms) {
        return None;
    }
    let b = read_stdin_byte()?;
    match b {
        0x03 => Some(Key::Quit),
        0x1b => {
            // Ok tuşları: ESC [ A / ESC [ B (bazı terminaller ESC O A).
            if !poll_stdin(30) {
                return Some(Key::Escape);
            }
            let b2 = read_stdin_byte()?;
            if b2 == b'[' || b2 == b'O' {
                if !poll_stdin(30) {
                    return Some(Key::Other);
                }
                let b3 = read_stdin_byte()?;
                if b3 == b'3' {
                    // Delete: ESC [ 3 ~
                    if poll_stdin(30) {
                        let _ = read_stdin_byte();
                    }
                    return Some(Key::Other);
                }
                return Some(match b3 {
                    b'A' => Key::Up,
                    b'B' => Key::Down,
                    _ => Key::Other,
                });
            }
            Some(Key::Escape)
        }
        b'\r' | b'\n' => Some(Key::Enter),
        b'\t' => Some(Key::Tab),
        0x18 => Some(Key::ClearSelection),
        b' ' => Some(Key::Space),
        0x7f | 0x08 => Some(Key::Backspace),
        0x21..=0x7e => Some(Key::Char(b as char)),
        b if b >= 0x80 => Some(read_utf8_char(b).map(Key::Char).unwrap_or(Key::Other)),
        _ => Some(Key::Other),
    }
}

fn fit(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count > width {
        let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        let mut out = text.to_string();
        out.push_str(&" ".repeat(width - count));
        out
    }
}

fn device_matches(dev: &Device, query_lower: &str, name: Option<&str>) -> bool {
    if query_lower.is_empty() {
        return true;
    }
    dev.ip.to_string().to_lowercase().contains(query_lower)
        || dev.mac.to_string().to_lowercase().contains(query_lower)
        || name.is_some_and(|n| n.to_lowercase().contains(query_lower))
}

fn picker_list(shared: &Shared, net: &NetworkInfo, include_local: bool) -> Vec<Device> {
    let mut list = shared.snapshot_devices(true);
    if include_local && !list.iter().any(|d| d.mac == net.local_mac) {
        list.insert(
            0,
            Device {
                ip: IpAddr::V4(net.local_ip),
                mac: net.local_mac,
            },
        );
    }
    list
}

#[cfg(test)]
fn device_list(shared: &Shared) -> Vec<Device> {
    shared.snapshot_devices(true)
}

fn move_cursor(
    cursor: &mut usize,
    cursor_mac: &mut Option<MacAddr>,
    filtered: &[usize],
    list: &[Device],
    down: bool,
) {
    if filtered.is_empty() {
        return;
    }
    if down {
        if *cursor + 1 < filtered.len() {
            *cursor += 1;
        }
    } else if *cursor > 0 {
        *cursor -= 1;
    }
    *cursor_mac = Some(list[filtered[*cursor]].mac);
}

fn toggle_selected(selected: &mut Vec<Device>, dev: Device) {
    if let Some(pos) = selected.iter().position(|d| d.mac == dev.mac) {
        selected.remove(pos);
    } else {
        selected.push(dev);
    }
}

struct PickerView<'a> {
    title: &'a str,
    list: &'a [Device],
    filtered: &'a [usize],
    selected: &'a [Device],
    names: &'a DeviceNames,
    query: &'a str,
    naming: Option<(MacAddr, &'a str)>,
    cursor: usize,
    scroll: usize,
    visible: usize,
    note: Option<&'a str>,
    local_mac: MacAddr,
}

fn draw_picker(v: &PickerView<'_>) {
    use std::fmt::Write as _;
    let (cols, _) = terminal_size();
    let width = cols.clamp(52, 100);
    let mut frame = String::new();
    let _ = writeln!(frame, "\x1B[2J\x1B[H");

    let mut meta = format!("{} cihaz", v.list.len());
    if !v.selected.is_empty() {
        let _ = write!(meta, " · {} seçili", v.selected.len());
    }
    if !v.query.is_empty() {
        let _ = write!(meta, " · {} sonuç", v.filtered.len());
    }
    let _ = writeln!(
        frame,
        "\x1B[1;36m  {}\x1B[0m\x1B[2m  ·  {}\x1B[0m",
        v.title, meta
    );
    let _ = writeln!(
        frame,
        "\x1B[2m  {}\x1B[0m",
        "─".repeat(width.saturating_sub(4))
    );

    let ip_w = v
        .list
        .iter()
        .map(|d| d.ip.to_string().chars().count())
        .max()
        .unwrap_or(15)
        .clamp(15, 39);
    let name_w = width.saturating_sub(ip_w + 29).max(8);
    let _ = writeln!(
        frame,
        "        \x1B[2m{:<ip_w$}  {:<17}  İSİM\x1B[0m",
        "IP", "MAC"
    );

    if v.list.is_empty() {
        let _ = writeln!(frame, "\x1B[2m  Cihaz bekleniyor…\x1B[0m");
    } else if v.filtered.is_empty() {
        let _ = writeln!(frame, "\x1B[33m  Eşleşen cihaz yok\x1B[0m");
    } else {
        for (pos, &idx) in v.filtered.iter().enumerate().skip(v.scroll).take(v.visible) {
            let dev = &v.list[idx];
            let is_selected = v.selected.iter().any(|d| d.mac == dev.mac);
            let mark = if is_selected { "[x]" } else { "[ ]" };
            let is_local = dev.mac == v.local_mac;
            let name = match (v.names.get(dev.mac), is_local) {
                (Some(name), true) => format!("{} (bu cihaz)", name),
                (Some(name), false) => name.to_string(),
                (None, true) => "(bu cihaz)".to_string(),
                (None, false) => String::new(),
            };
            let ip_field = fit(&dev.ip.to_string(), ip_w);
            let mac_field = fit(&dev.mac.to_string(), 17);
            let name_field = fit(&name, name_w);
            if pos == v.cursor {
                let line = format!("  ▸ {} {}  {}  {}", mark, ip_field, mac_field, name_field);
                let _ = writeln!(frame, "\x1B[7m{}\x1B[0m", line);
            } else {
                let mark_colored = if is_selected {
                    format!("\x1B[32m{}\x1B[0m", mark)
                } else {
                    format!("\x1B[2m{}\x1B[0m", mark)
                };
                let ip_colored = if is_local {
                    format!("\x1B[35m{}\x1B[0m", ip_field)
                } else {
                    ip_field
                };
                let name_colored = if is_local {
                    format!("\x1B[35m{}\x1B[0m", name_field)
                } else {
                    name_field
                };
                let _ = writeln!(
                    frame,
                    "    {} {}  {}  {}",
                    mark_colored, ip_colored, mac_field, name_colored
                );
            }
        }
        if v.filtered.len() > v.visible {
            let _ = writeln!(
                frame,
                "\x1B[2m  … {}-{} / {}\x1B[0m",
                v.scroll + 1,
                (v.scroll + v.visible).min(v.filtered.len()),
                v.filtered.len()
            );
        }
    }

    if let Some(note) = v.note {
        let _ = writeln!(frame, "\x1B[33m  {}\x1B[0m", note);
    }
    let _ = writeln!(
        frame,
        "\x1B[2m  {}\x1B[0m",
        "─".repeat(width.saturating_sub(4))
    );
    if let Some((mac, buffer)) = v.naming {
        let _ = writeln!(frame, "\x1B[2m  Ara\x1B[0m   {}", v.query);
        match v.names.get(mac) {
            Some(existing) => {
                let _ = writeln!(
                    frame,
                    "  \x1B[1;33mİsim\x1B[0m  {}█  \x1B[2m(mevcut: {})\x1B[0m",
                    buffer, existing
                );
            }
            None => {
                let _ = writeln!(frame, "  \x1B[1;33mİsim\x1B[0m  {}█", buffer);
            }
        }
        let _ = writeln!(
            frame,
            "\x1B[2m  Enter kaydet · boşken Enter ismi kaldır · Esc iptal\x1B[0m"
        );
    } else {
        let _ = writeln!(frame, "  \x1B[1;33mAra\x1B[0m   {}█", v.query);
        let _ = writeln!(
            frame,
            "\x1B[2m  Yaz: ara · ↑↓ gez · Boşluk seç · Enter onayla · Tab isim · Ctrl+X temizle · Esc çık\x1B[0m"
        );
    }
    crate::out!("{}", frame);
}

/// Ağdaki cihazları canlı bir liste halinde gösterir ve seçim yaptırır.
/// Bant önceliğinde kendi cihaz listenin başında otomatik seçili gelir.
pub fn choose_targets(
    shared: &Arc<Shared>,
    tx: &Arc<Mutex<Box<dyn DataLinkSender>>>,
    net: &Arc<NetworkInfo>,
    mode: AttackMode,
) -> Option<Vec<Device>> {
    let include_local = mode == AttackMode::Priority;
    let title = match mode {
        AttackMode::Single => "KESİLECEK CİHAZLAR",
        AttackMode::ExceptOne => "KORUNACAK CİHAZLAR",
        AttackMode::Priority => "ÖNCELİKLİ CİHAZLAR",
        AttackMode::Everyone => "CİHAZLAR",
    };

    // --- Arka planda sürekli tarama yapan thread (iptal edilebilir) ---
    let stop_scan = Arc::new(AtomicBool::new(false));
    let scan_thread = {
        let shared = shared.clone();
        let tx = tx.clone();
        let net = net.clone();
        let stop_scan = stop_scan.clone();
        thread::spawn(move || {
            while shared.is_running() && !stop_scan.load(Ordering::Relaxed) {
                let stats = scan_pass(&tx, &net, &shared, Some(&stop_scan));
                crate::dbg(&format!(
                    "picker scan: probed={} refreshed={} skipped={}",
                    stats.probed, stats.refreshed, stats.skipped
                ));
                shared.scan_cycles.fetch_add(1, Ordering::Relaxed);
                if !interruptible_sleep(
                    &shared,
                    Duration::from_millis(PICKER_SCAN_INTERVAL_MS),
                    Some(&stop_scan),
                ) {
                    break;
                }
            }
        })
    };

    // Terminali ham moda al; fonksiyon dönünce (Drop) eski haline gelir.
    let raw_guard = RawMode::enable();

    let mut names = DeviceNames::load();
    let mut names_rev: u64 = 0;
    let mut selected: Vec<Device> = Vec::new();
    let mut cursor_mac: Option<MacAddr> = None;
    if include_local {
        selected.push(Device {
            ip: IpAddr::V4(net.local_ip),
            mac: net.local_mac,
        });
        cursor_mac = Some(net.local_mac);
    }
    let mut cursor: usize = 0;
    let mut scroll: usize = 0;
    let mut query = String::new();
    let mut naming: Option<(MacAddr, String)> = None;
    let mut note: Option<String> = None;
    let mut last_sig = String::new();

    let result = loop {
        if !shared.is_running() {
            break None;
        }

        let list = picker_list(shared, net, include_local);
        for sel in selected.iter_mut() {
            if let Some(dev) = list.iter().find(|d| d.mac == sel.mac) {
                sel.ip = dev.ip;
            }
        }

        let query_lower = query.to_lowercase();
        let filtered: Vec<usize> = list
            .iter()
            .enumerate()
            .filter(|(_, d)| device_matches(d, &query_lower, names.get(d.mac)))
            .map(|(i, _)| i)
            .collect();

        if let Some(mac) = cursor_mac {
            if let Some(pos) = filtered.iter().position(|&i| list[i].mac == mac) {
                cursor = pos;
            } else if !filtered.is_empty() {
                cursor = 0;
                cursor_mac = Some(list[filtered[0]].mac);
            } else {
                cursor = 0;
            }
        }
        if filtered.is_empty() {
            cursor = 0;
        } else if cursor >= filtered.len() {
            cursor = filtered.len() - 1;
        }
        if cursor_mac.is_none() && !filtered.is_empty() {
            cursor_mac = Some(list[filtered[0]].mac);
        }

        let (cols, rows) = terminal_size();
        let visible = rows.saturating_sub(12).max(3);
        if cursor < scroll {
            scroll = cursor;
        }
        if cursor >= scroll + visible {
            scroll = cursor + 1 - visible;
        }
        if scroll > filtered.len().saturating_sub(visible) {
            scroll = filtered.len().saturating_sub(visible);
        }

        let naming_debug = naming.as_ref().map(|(m, b)| (*m, b.clone()));
        let sig = format!(
            "{:?}|{:?}|{}|{}|{:?}|{:?}|{}|{}|{}|{}",
            list, selected, cursor, query, naming_debug, note, names_rev, scroll, visible, cols
        );
        if sig != last_sig {
            let naming_view = naming.as_ref().map(|(mac, buf)| (*mac, buf.as_str()));
            let view = PickerView {
                title,
                list: &list,
                filtered: &filtered,
                selected: &selected,
                names: &names,
                query: &query,
                naming: naming_view,
                cursor,
                scroll,
                visible,
                note: note.as_deref(),
                local_mac: net.local_mac,
            };
            draw_picker(&view);
            last_sig = sig;
        }

        // Yeni cihazlar listede en fazla ~100 ms içinde görünsün.
        match read_key(100) {
            None => {}
            Some(key) => {
                if let Some((mac, buffer)) = naming.as_mut() {
                    let mac_val = *mac;
                    match key {
                        Key::Quit => break None,
                        Key::Char(c) if !c.is_control() => {
                            if buffer.chars().count() < MAX_NAME_LEN {
                                buffer.push(c);
                            }
                        }
                        Key::Space => {
                            if buffer.chars().count() < MAX_NAME_LEN {
                                buffer.push(' ');
                            }
                        }
                        Key::Backspace => {
                            buffer.pop();
                        }
                        Key::Enter => {
                            let raw_name = buffer.clone();
                            let cleared = crate::names::sanitize_name(&raw_name).is_empty();
                            let saved = names.set(mac_val, &raw_name);
                            naming = None;
                            names_rev = names_rev.wrapping_add(1);
                            note = Some(if cleared {
                                if saved {
                                    "İsim kaldırıldı".to_string()
                                } else {
                                    "İsim kaldırılamadı".to_string()
                                }
                            } else if saved {
                                "İsim kaydedildi".to_string()
                            } else {
                                "İsim kaydedilemedi".to_string()
                            });
                        }
                        Key::Escape => {
                            naming = None;
                            note = None;
                        }
                        _ => {}
                    }
                } else {
                    // Arama alani her zaman etkin: yazilan karakterler filtreyi
                    // gunceller; bosluk ise her zaman secimi degistirir.
                    match key {
                        Key::Quit => break None,
                        Key::Up => {
                            move_cursor(&mut cursor, &mut cursor_mac, &filtered, &list, false);
                            note = None;
                        }
                        Key::Down => {
                            move_cursor(&mut cursor, &mut cursor_mac, &filtered, &list, true);
                            note = None;
                        }
                        Key::Space => {
                            if let Some(&idx) = filtered.get(cursor) {
                                toggle_selected(&mut selected, list[idx]);
                                note = None;
                            }
                        }
                        Key::Enter => {
                            if selected.is_empty() {
                                note = Some("Bir cihaz seç".to_string());
                            } else {
                                break Some(selected.clone());
                            }
                        }
                        Key::Tab => {
                            if let Some(&idx) = filtered.get(cursor) {
                                let dev = list[idx];
                                let existing = names.get(dev.mac).unwrap_or("").to_string();
                                naming = Some((dev.mac, existing));
                                note = None;
                            }
                        }
                        Key::ClearSelection => {
                            selected.clear();
                            note = Some("Seçim temizlendi".to_string());
                        }
                        Key::Escape => {
                            if query.is_empty() {
                                break None;
                            }
                            query.clear();
                            note = None;
                        }
                        Key::Backspace => {
                            if query.pop().is_some() {
                                note = None;
                            }
                        }
                        Key::Char(c) if !c.is_control() => {
                            query.push(c);
                            note = None;
                        }
                        _ => {}
                    }
                }
            }
        }
    };

    // Seçim bitti; terminali tarama thread'i durmadan önce eski haline getir.
    drop(raw_guard);

    // Tarama thread'ini iptal et ve kısa sürede tamamlanmasını bekle.
    stop_scan.store(true, Ordering::SeqCst);
    let _ = scan_thread.join();

    result
}

fn push_target_lines(
    frame: &mut String,
    targets: &[Device],
    names: &DeviceNames,
    local_mac: MacAddr,
) {
    use std::fmt::Write as _;
    for dev in targets.iter().take(5) {
        let mut label = dev.ip.to_string();
        if let Some(name) = names.get(dev.mac) {
            let _ = write!(label, "  ·  {}", name);
        }
        if dev.mac == local_mac {
            label.push_str("  ·  bu cihaz");
        }
        let _ = writeln!(frame, "\x1B[2m            • {}\x1B[0m", label);
    }
    if targets.len() > 5 {
        let _ = writeln!(frame, "\x1B[2m            … +{}\x1B[0m", targets.len() - 5);
    }
}

pub fn spawn_display(shared: Arc<Shared>, net: Arc<NetworkInfo>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        use std::fmt::Write as _;
        let anim = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let names = DeviceNames::load();
        let mut idx = 0usize;

        while shared.is_running() {
            let t4 = shared.targets.lock_ok().len();
            let t6 = shared.targets_v6.lock_ok().len();
            let cycles = shared.scan_cycles.load(Ordering::SeqCst);
            let packets = shared.spoof_packets.load(Ordering::Relaxed);
            let elapsed = shared.start_time.elapsed();
            let mins = elapsed.as_secs() / 60;
            let secs = elapsed.as_secs() % 60;
            let fwd = ip_forward_enabled();
            let link_type = if net.is_wireless { "Wi-Fi" } else { "Kablolu" };

            let mut frame = String::new();
            let _ = write!(frame, "\x1B[2J\x1B[H");
            let _ = writeln!(
                frame,
                "\x1B[1;36m  {} ARP + NDP SPOOF\x1B[0m  \x1B[2m· {:02}:{:02}\x1B[0m",
                anim[idx], mins, secs
            );
            let _ = writeln!(
                frame,
                "\x1B[2m  ──────────────────────────────────────────\x1B[0m"
            );
            let _ = writeln!(
                frame,
                "  \x1B[2mArayüz\x1B[0m    {}  \x1B[2m({})\x1B[0m",
                net.interface.name, link_type
            );
            let _ = writeln!(
                frame,
                "  \x1B[2mGateway\x1B[0m   {}  \x1B[2m{}\x1B[0m",
                net.gateway_ip, net.gateway_mac
            );
            let _ = writeln!(
                frame,
                "  \x1B[2mYerel\x1B[0m     {}  \x1B[2m{}\x1B[0m",
                net.local_ip, net.local_mac
            );

            let pinned = shared.pinned_targets();
            let excluded = shared.excluded_targets();
            if shared.priority_mode() {
                let limit = shared.qos_limit_kbit.load(Ordering::Relaxed);
                let _ = writeln!(
                    frame,
                    "  \x1B[2mMod\x1B[0m       \x1B[1;35mBant önceliği\x1B[0m  \x1B[2m· {} cihaz · diğerleri {} KB/s\x1B[0m",
                    excluded.len(),
                    limit / 8
                );
                push_target_lines(&mut frame, &excluded, &names, net.local_mac);
            } else if !pinned.is_empty() {
                let label = if pinned.len() == 1 {
                    "Tek hedef"
                } else {
                    "Çoklu hedef"
                };
                let _ = writeln!(
                    frame,
                    "  \x1B[2mMod\x1B[0m       \x1B[1;35m{}\x1B[0m  \x1B[2m· {} cihaz\x1B[0m",
                    label,
                    pinned.len()
                );
                push_target_lines(&mut frame, &pinned, &names, net.local_mac);
            } else if !excluded.is_empty() {
                let label = if excluded.len() == 1 {
                    "Korunan cihaz"
                } else {
                    "Korunan cihazlar"
                };
                let _ = writeln!(
                    frame,
                    "  \x1B[2mMod\x1B[0m       \x1B[1;35m{}\x1B[0m  \x1B[2m· {} cihaz\x1B[0m",
                    label,
                    excluded.len()
                );
                push_target_lines(&mut frame, &excluded, &names, net.local_mac);
            } else {
                let _ = writeln!(
                    frame,
                    "  \x1B[2mMod\x1B[0m       \x1B[1;35mHerkes\x1B[0m  \x1B[2m· tüm ağ\x1B[0m"
                );
            }

            if shared.priority_mode() {
                let (text, color) = match fwd {
                    Some(true) => ("açık", "\x1B[32m"),
                    Some(false) => ("kapalı", "\x1B[33m"),
                    None => ("bilinmiyor", "\x1B[2m"),
                };
                let _ = writeln!(
                    frame,
                    "  \x1B[2mYönlendirme\x1B[0m {}{}\x1B[0m",
                    color, text
                );
            } else {
                let (text, color) = match fwd {
                    Some(true) => ("açık · MITM", "\x1B[33m"),
                    Some(false) => ("kapalı", "\x1B[32m"),
                    None => ("bilinmiyor", "\x1B[2m"),
                };
                let _ = writeln!(
                    frame,
                    "  \x1B[2mYönlendirme\x1B[0m {}{}\x1B[0m",
                    color, text
                );
            }

            let _ = writeln!(
                frame,
                "\x1B[2m  ──────────────────────────────────────────\x1B[0m"
            );
            let _ = writeln!(
                frame,
                "  \x1B[2mIPv4\x1B[0m \x1B[1m{}\x1B[0m   \x1B[2mIPv6\x1B[0m \x1B[1m{}\x1B[0m   \x1B[2mPaket\x1B[0m \x1B[1m{}\x1B[0m   \x1B[2mTarama\x1B[0m \x1B[1m{}\x1B[0m",
                t4, t6, packets, cycles
            );
            let _ = writeln!(frame, "\x1B[2m  Ctrl+C ile durdur\x1B[0m");
            crate::out!("{}", frame);

            idx = (idx + 1) % anim.len();
            if !interruptible_sleep(&shared, Duration::from_millis(500), None) {
                break;
            }
        }

        shared.display_alive.store(false, Ordering::SeqCst);
        crate::dbg("display thread exited");
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::Shared;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    #[test]
    fn device_list_keeps_discovery_order_and_prefers_ipv4() {
        let shared = Shared::new(Duration::from_millis(10));
        let mac_v4 = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x01);
        let mac_v6_only = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x02);
        let mac_both = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x03);

        shared.record_v4(Ipv4Addr::new(192, 168, 1, 20), mac_v4);
        shared.record_v4(Ipv4Addr::new(192, 168, 1, 10), mac_v4);
        shared.record_v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2), mac_v6_only);
        shared.record_v6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 3), mac_both);
        shared.record_v4(Ipv4Addr::new(192, 168, 1, 30), mac_both);

        let list = device_list(&shared);
        assert_eq!(list.len(), 3);
        assert_eq!(
            list[0],
            Device {
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                mac: mac_v4,
            }
        );
        assert_eq!(
            list[1],
            Device {
                ip: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)),
                mac: mac_v6_only,
            }
        );
        assert_eq!(
            list[2],
            Device {
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 30)),
                mac: mac_both,
            }
        );
    }

    #[test]
    fn search_matches_ip_mac_and_name() {
        let dev = Device {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            mac: MacAddr(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff),
        };
        assert!(device_matches(&dev, "192.168.1", None));
        assert!(device_matches(&dev, "aa:bb", None));
        assert!(device_matches(&dev, "telefon", Some("Salon Telefonu")));
        assert!(!device_matches(&dev, "tablet", Some("Salon Telefonu")));
    }

    #[test]
    fn limit_input_uses_default_and_validates_range() {
        assert_eq!(parse_limit_input("", 32), Ok(256));
        assert_eq!(parse_limit_input("  \n", 32), Ok(256));
        assert_eq!(parse_limit_input("512\n", 32), Ok(4096));
        assert_eq!(parse_limit_input("250", 32), Ok(2000));
        assert_eq!(parse_limit_input("1", 32), Ok(8));
        assert_eq!(parse_limit_input("125000", 32), Ok(1_000_000));
        assert!(parse_limit_input("0", 32).is_err());
        assert!(parse_limit_input("125001", 32).is_err());
        assert!(parse_limit_input("abc", 32).is_err());
        assert!(parse_limit_input("-5", 32).is_err());
    }
}
