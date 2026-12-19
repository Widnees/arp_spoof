# ARP Spoof

A Linux command-line ARP/NDP spoofing and LAN discovery demonstration written in Rust for isolated, authorized network labs. It covers both IPv4 and IPv6 and replaces the earlier Python version of this repository.

The application discovers IPv4 devices with prioritized, repeated ARP sweeps (local `/24` first, then the rest of the interface prefix), verifies known IPv4 hosts with unicast ARP requests, learns devices passively from ARP, IPv4, and link-local IPv6 traffic, and sends repeated IPv6 all-nodes echo requests. It learns the default gateway's MAC and link-local IPv6 address without blocking startup. Device lists are populated only from active probes and traffic observed during the current run—OS ARP and kernel neighbor caches are not imported. In attack mode it sends forged ARP/NDP replies to redirect or cut traffic, and can optionally shape non-priority IPv4 devices with `tc` HTB to give selected devices full bandwidth priority. On shutdown it attempts to restore the original mappings, forwarding sysctls, and traffic-control setup.

> Run only in an isolated lab where you have explicit authorization for every affected device and the gateway. In attack mode the program prompts for an attack mode (unless `--mode` is given) and, for the targeted modes, which devices to affect or protect. `--discover` is a non-spoofing discovery/report mode.

## Features

- **Interface and gateway selection:** reads `/proc/net/route`, sorts default routes by metric, and pairs the interface with a gateway that is actually in one of that interface's IPv4 subnets. Auto mode requires the interface to be up, non-loopback, physical (common virtual-interface names and `/devices/virtual/` sysfs paths are excluded), carrier-up, and IPv4-configured. `--iface` / `--gateway` override detection, including for veth/lab interfaces.
- **Fast startup:** gateway MAC comes from a complete `/proc/net/arp` entry when available, otherwise from a short active ARP request. IPv6 gateway discovery is asynchronous: Router Solicitation retries run in the background while the reader learns the gateway from Router Advertisements. Device lists are never pre-seeded from `/proc/net/arp` or the kernel IPv6 neighbor table; everything shown comes from probing or traffic in the current run.
- **Fast, adaptive discovery:** unknown addresses are probed with a broadcast ARP sweep ordered local `/24` first (then the gateway `/24` if different, then remaining `/24` blocks). Pacing is adaptive (`~1.2 ms` per packet on Wi-Fi, close to arp-scan's 256 kbit/s default budget, `400 µs` on wired). Devices that respond appear immediately through the reader thread—no post-sweep quiet wait blocks the picker, which starts its next sweep after only a 150 ms gap. Each sweep starts with an IPv6 all-nodes echo request (except priority mode). Known IPv4 devices are refreshed at the end of each sweep with unicast ARP requests, which are delivered more reliably to Wi-Fi power-save clients and refresh `last_seen`. The reader also records any in-subnet IPv4 source address/MAC from observed IPv4 packets and link-local IPv6 sources from observed IPv6 packets, so active devices can appear even before they answer an ARP probe. `--discover` runs two passes with a 100 ms gap and then a quiet window; initial/background sweeps use the `--quiet-ms` quiet window (default 600 ms, early exit once no new device/MAC arrives). The scan prefix follows the interface subnet and is capped at `/22`; `--scan-prefix` can only narrow it.
- **Discovery-only mode:** `--discover` performs two sweep passes and prints a report with the scanned range, prefix, pass/probe counts, IPv4/IPv6 addresses, unique/dual-stack MAC counts without spoofing or touching sysctls.
- **Overlapped interactive startup:** the reader and IPv6 echo in each scan sweep run from the start, and the initial scan for everyone mode starts before/while the attack-mode prompt waits, so reading the prompt does not block discovery. Targeted modes start their own sweep immediately when the picker opens.
- **Interactive attack modes:** cut only selected targets, cut everyone, cut everyone except selected protected devices, or give selected devices bandwidth priority while limiting the rest. The picker refreshes in the background (repeatedly scanning unresolved addresses with a 150 ms gap and refreshing known IPv4 hosts with unicast ARP), shows both IPv4 and IPv6 devices merged by MAC in discovery order so new devices appear at the bottom, supports an always-active filter over IP/MAC/name while Space still toggles selection, and `Tab` naming persisted by MAC (an empty name removes it), and in priority mode lists and pre-selects the local device. It polls input every 100 ms for prompt list updates, tracks selection/cursor by MAC, and cancels the scan promptly when closed.
- **Bandwidth priority (mode 4):** selected priority devices are never poisoned, so they keep their direct full-speed path. Every other discovered device is ARP-poisoned in both directions (and NDP-poisoned for IPv6) with IPv4 and IPv6 forwarding enabled, and an `htb` qdisc on the interface classifies each non-priority MAC into its own `rate`/`ceil` limit (`--limit-kbit`, default 256 kbit/s) using IPv4 and IPv6 source/destination filters. Newly discovered non-priority devices and their IPv6 addresses get a class and filters before the next spoof burst.
- **Hybrid IPv4 + IPv6 spoofing:** ARP replies for IPv4; in everyone mode forged Router Advertisements (throttled to every 3rd 1-second cycle) plus Neighbor Advertisements; targeted modes send unicast Neighbor Advertisements only to affected devices. Missing IPv6 addresses are learned with a periodic `ff02::1` echo request. Priority mode skips IPv6/NDP spoofing entirely.
- **Scoped immediate replies:** ARP requests for the gateway, and Neighbor Solicitations for the gateway's link-local address, are answered immediately only for in-scope devices and only after the attack is confirmed; local-address replies are normal host behavior. Priority mode keeps the ARP replies but disables NDP replies.
- **Background refresh (everyone/except/priority modes):** first follow-up at 1 s, then a full sweep of unknown addresses plus unicast refresh of known IPv4 devices every 60 s (each sweep also sends an IPv6 all-nodes echo unless priority mode is active). Target entries expire after 600 s without passive traffic or sweep refresh, except pinned single-mode targets.
- **Clean shutdown:** handles `SIGINT`, `SIGTERM`, and `SIGHUP` gracefully, recovers poisoned mutexes, restores IPv4 ARP in each direction that was poisoned, restores IPv6 RA/gateway NA even when no IPv6 targets were recorded, removes the priority-mode `tc` qdisc and restores any pre-existing HTB qdisc configuration that was snapshotted, and restores only forwarding sysctls that it actually changed. Worker/main-runtime panics stop the run and still go through cleanup; normal return runs destructors (no `panic = "abort"`).
- **Safety and observability:** datalink writes have a 100 ms timeout, non-verbose runs stay quiet on stderr except warnings, `--verbose`/`ARP_SPOOF_DEBUG=1` adds timestamped debug logs, and live status shows target counts, packet attempts, instant replies, scan cycles, forwarding state, learned IPv6 addresses, and active bandwidth mode/limit.
- Unit tests cover packet construction/validation (including unicast ARP requests and IPv4 source parsing), CLI parsing, route and `/proc/net/arp` parser for gateway lookup, scan probe-order prioritization, subnet/prefix math, scan quiet/cancel timing, target TTLs, mode filtering, and `tc`/HTB command-plan parsing (without running `tc`); CI runs formatting, clippy, tests, and a release build in an Arch Linux container.

## Requirements

- Linux (developed and tested on CachyOS/Arch; reads `/proc/net/route`, `/proc/net/arp`, `/proc/self/status`, `/proc/sys/net/ipv4/ip_forward`, `/proc/sys/net/ipv6/conf/all/forwarding`, and `/sys/class/net/*`).
- Rust 1.88 or newer and a system linker compatible with `Cargo.lock`.
- An Ethernet-compatible IPv4 lab network with a reachable gateway. IPv6 coverage additionally requires a link-local IPv6 address on the interface and a reachable IPv6 router.
- `CAP_NET_RAW` (or root) to open the raw datalink channel. For full cut mode, also `CAP_NET_ADMIN` (or root) if IPv4/IPv6 forwarding is enabled and must be disabled/restored.
- For bandwidth priority mode (4): `CAP_NET_ADMIN` (or root) is always required, plus `tc` from iproute2 (and kernel `sch_htb`/`cls_u32` support, standard on Arch/CachyOS). No `ip` command is needed for discovery.
- An interactive terminal for the picker (modes 1, 3, and 4 via `--mode` or the startup prompt). `--discover` and `--mode 2` with `--iface`/`--gateway` as needed run without input.

Dependencies are `pnet` (interfaces, packet building), `ctrlc` with the `termination` feature (SIGINT/SIGTERM/SIGHUP), and `libc` (capability check, raw terminal mode, `ioctl`/`poll`).

## Build and install

```sh
git clone https://github.com/Widnees/arp_spoof.git
cd arp_spoof
cargo build --release --locked
```

The executable is created at `target/release/arp_spoof`. `Cargo.lock` is committed for reproducible dependency resolution.

On CachyOS/Arch, the required toolchain is in the `rust` package:

```sh
sudo pacman -S --needed rust git
```

For a local native build (optional, CachyOS x86-64-v3/v4 machines):

```sh
RUSTFLAGS="-C target-cpu=native" cargo build --release --locked
```

A VCS `PKGBUILD` is included at the repository root; `makepkg -si` builds `arp_spoof-git` from the git source (baseline x86-64 by default, with a comment for `-C target-cpu=x86-64-v3`).

Capabilities: root works directly, or grant capabilities to the built binary:

```sh
sudo setcap cap_net_raw,cap_net_admin+ep target/release/arp_spoof
getcap target/release/arp_spoof
```

`CAP_NET_RAW` alone is enough for `--discover` and for running cut modes when forwarding is already off, but writing `/proc/sys/net/*/.../forwarding` needs `CAP_NET_ADMIN`; without it the program warns if forwarding is enabled (traffic would be forwarded as a MITM path instead of cut). Bandwidth priority mode (4) always requires `CAP_NET_ADMIN` and `tc`; it refuses to start before the picker if the capability is missing. `setcap` is cleared on rebuild, and running via `sudo` avoids that.

## Usage

```sh
./target/release/arp_spoof --help

# Fast discovery report only (no spoofing, no sysctl changes)
sudo ./target/release/arp_spoof --discover
sudo ./target/release/arp_spoof --discover --iface wlan1 --quiet-ms 300

# Everyone mode without prompts
sudo ./target/release/arp_spoof --mode 2

# Targeted mode with picker, narrower scan, verbose logs
sudo ./target/release/arp_spoof --mode 1 --scan-prefix 24 --verbose

# Lab/container veth setup with explicit interface and gateway
sudo ./target/release/arp_spoof --iface veth0 --gateway 192.168.50.1 --mode 3

# Bandwidth priority: selected devices full speed, others limited to 256 kbit/s IPv4
sudo ./target/release/arp_spoof --mode 4 --limit-kbit 256
```

### Options

| Option | Description |
| --- | --- |
| `--iface <name>` | Use this interface explicitly. Bypasses virtual-interface and carrier filters (still requires UP and an IPv4 address). |
| `--gateway <ipv4>` | Use this gateway instead of the default route. It must be inside the selected interface's IPv4 subnet. |
| `--scan-prefix <1-32>` | Narrow the ARP scan prefix. Effective prefix is `max(interface prefix, 22, value)`, so it can never widen beyond the interface or `/22`. |
| `--quiet-ms <0-60000>` | Quiet window after an initial/background/`--discover` sweep (default 600 ms). Returns early once no new device/MAC appears for this long; per-scan maximums still apply (6 s initial/discover, 2 s background). Picker sweeps do not wait for quiet because the reader records replies asynchronously. |
| `--mode <1\|2\|3\|4>` | Pick the mode without the startup prompt: `1`/`single`, `2`/`everyone`/`all`, `3`/`except`/`except-one`, `4`/`priority`/`qos`/`bandwidth`/`band` (case-insensitive). |
| `--limit-kbit <8-1000000>` | Priority-mode per-device IPv4 rate/ceil limit in kbit/s (default 256). Applies to each non-priority MAC's class. The interactive prompt (when this flag is omitted) asks in KB/s and converts to kbit/s. |
| `--hide-id` | Wi-Fi identity hiding (Linux/NetworkManager): reconnect with a random locally administered MAC (so DHCP gives a new IPv4), disable IPv6 on the interface for the run, and restore the original MAC, IPv6 setting, and connection on exit. Without this flag, the app asks at startup whether to enable hiding. |
| `--qos-force` | Priority mode only: replace a custom root qdisc that cannot be backed up automatically (for example non-HTB or HTB features beyond standard classes and simple `u32` filters). For such unbackupable configurations the prior configuration is discarded and the new HTB qdisc is removed on exit; standard existing HTB configs are always backed up and restored automatically. |
| `--discover` | Run two discovery sweep passes (100 ms apart, then the quiet window) and print the device report; no spoofing, no forwarding sysctl changes, no `tc` changes, no picker. |
| `-v`, `--verbose` | Enable timestamped `[DEBUG]` logs on stderr. `ARP_SPOOF_DEBUG=1` has the same effect. |
| `-h`, `--help` | Print usage and exit. |

Exit codes: `0` on success/help/cancel, `1` on capability, network, channel, or runtime errors, `2` on invalid command-line usage.

### Attack modes

1. **Single (1):** only the selected devices are cut. Each victim is told the gateway is at this machine's MAC; the gateway is not poisoned, so inbound traffic to victims keeps its real MAC. Background scanning is disabled; pinned targets are exempt from the 600 s TTL, and missing IPv6 targets are discovered with targeted echo requests.
2. **Everyone (2):** every discovered device and the gateway are poisoned in both directions; forged RA/NA cover IPv6 hosts. Runs immediately without a picker (after the initial scan).
3. **Except one (3):** everyone except the selected protected devices is cut in both directions. Protected MACs are removed from target maps and ignored by ongoing discovery and immediate replies.
4. **Bandwidth priority (4):** the picker includes this machine at the top (marked as the local device and selected by default), and the selected devices are excluded from poisoning and keep their direct full-speed path. All other discovered devices are poisoned in both directions (ARP for IPv4, unicast NA/NDP for IPv6); IPv4 and IPv6 forwarding are kept enabled and an HTB qdisc limits each non-priority MAC to `--limit-kbit` for both IPv4 and IPv6 upload and download. If `--limit-kbit` was not given on the command line, the tool asks for the per-device download limit in KB/s right after the device selection (e.g. `250` means 250 KB/s = 2000 kbit/s; empty input uses the default 32 KB/s). If `--hide-id` is active, IPv6 is disabled on the interface, so IPv6 devices cannot be spoofed or limited in that run.

### Bandwidth priority (mode 4) notes

- The qdisc is an `htb` root (`handle 1:`, `default 999`, `r2q 10`), a 1 Gbit root class `1:1`, a high-priority default class `1:999` for unclassified traffic (the attacker's own packets, ARP, packets to the gateway, and any IP not matching a victim), and one low class per non-priority MAC (`1:10` onward, `rate` = `ceil` = `--limit-kbit`, `prio 3`). Two `u32` IPv4 filters per victim address (source and destination `/32`) and two `u32` IPv6 filters per victim address (source and destination `/128`, protocol `ipv6`, `match ip6`) classify forwarded traffic into that MAC's class. IPv4/IPv6 filters do not match ARP, NDP, or other non-IP traffic. Global/ULA IPv6 source addresses of victims are learned passively from forwarded IPv6 packets and added to the QoS filters on the next 1-second cycle.
- Before touching the root qdisc, the tool inspects `tc qdisc/class/filter show dev <iface>`. Default root qdisc kinds (`fq_codel`, `noqueue`, `pfifo_fast`, `pfifo`, `mq`, `fq`, `sfq`, `codel`, `pie`, `hhf`) are replaced in place and restored on exit by deleting the tool's root qdisc (the kernel default returns). An existing HTB root qdisc whose classes use standard HTB options and whose filters are simple `u32` rules is snapshotted into a restore command plan; the tool deletes that old root qdisc, adds its own HTB qdisc, and on exit deletes its own root qdisc and recreates the prior HTB qdisc, its classes, and its filters in order (if adding its own qdisc fails after deletion, the snapshot is restored immediately). Other custom qdisc kinds, HTB configurations with child/leaf qdiscs, actions, or unsupported filter kinds, or unreadable qdisc state are refused unless `--qos-force` is given, which discards the previous configuration. On exit after the qdisc restore, the tool restores `net.ipv4.ip_forward` if it changed it.
- The gateway, the local IPv4 addresses, and excluded priority MACs are never given low classes. If a new non-priority device is discovered mid-run, the sender adds its class/filters at the start of the next 1-second cycle before sending spoof packets for it.
- If the process is killed without cleanup, remove the qdisc with `sudo tc qdisc del dev <iface> root` and restore `net.ipv4.ip_forward` if needed (`sudo sysctl -w net.ipv4.ip_forward=0`). The program's own restore removes its qdisc, recreates a snapshotted pre-run HTB configuration when there was one, and restores only the sysctl value it changed.
- Traffic only gets shaped if it is actually IPv4-routed through this host (forwarding enabled and permitted by the host firewall, compatible reverse-path filtering, and same-interface forwarding on Wi-Fi/WDS setups). Priority devices and IPv6 traffic bypass the shaper; endpoints still share the physical link's airtime/medium.

### Interactive picker

In the picker, the filter field is always active: type directly to filter by IP, MAC, or device name (Backspace edits, Esc clears it; Esc with an empty filter cancels). Space still toggles the highlighted device even while filtering, ↑/↓ move the cursor, Enter confirms, and Ctrl+X clears all selections. Press `Tab` on a highlighted device to edit its name (Enter saves, Enter on an empty field removes the saved name, Esc cancels). Names are stored by MAC in `$XDG_CONFIG_HOME/arp_spoof/device-names.tsv` (or `~/.config/arp_spoof/device-names.tsv`; override with `ARP_SPOOF_NAMES`) and are shown whenever that MAC is discovered again, including `--discover` reports and the live display. The list refreshes automatically every ~100 ms while scanning continues; IPv4 and IPv6 entries for the same MAC are merged (IPv4 preferred) and devices stay in discovery order, so newly found devices are appended to the bottom. In priority mode the local machine is listed first as `(bu cihaz)` and pre-selected. The picker does not wait for a post-sweep quiet window: each unresolved sweep starts after only a 150 ms gap, and replies are shown as soon as the reader records them. On cancel or confirmation the picker stops its scan thread and restores terminal settings before returning.

## How it works

1. Parse CLI options and check for root or effective `CAP_NET_RAW`.
2. Read `/proc/net/route` and interface information. With `--iface`, use that interface and the matching `/proc/net/route` gateway or `--gateway`; otherwise try default routes by metric and keep the first active, non-virtual, carrier-up interface whose IPv4 subnet contains that route's gateway. Reject a gateway that is not in the selected interface's IPv4 subnet.
3. Open the datalink channel with 50 ms read and 100 ms write timeouts and promiscuous mode. Resolve the gateway MAC from a complete `/proc/net/arp` entry or with up to three ARP requests.
4. Start the reader thread (passively records ARP traffic, in-subnet IPv4 packet sources, and link-local IPv6 packet sources from the current run—no OS neighbor-cache seeding), and start asynchronous Router Solicitation attempts (up to three, 600 ms apart). RA parsing learns the gateway's link-local IPv6 address without blocking.
5. Scan sweeps have two forms: `scan_pass` probes unknown IPv4 addresses in priority order (local `/24`, gateway `/24` if different, then remaining blocks), begins with an IPv6 all-nodes echo request unless priority mode is active, and ends with unicast ARP refreshes for known IPv4 targets. `scan_full_subnet` adds the `--quiet-ms` quiet window after a pass. Picker threads loop `scan_pass` with a 150 ms gap and no quiet wait; `--discover` runs two `scan_pass` passes with a 100 ms gap and then one quiet wait. Unless this is `--discover` or a picker mode from `--mode`, run one initial `scan_full_subnet` in a background thread while the mode prompt (or initial scan wait in everyone mode) proceeds. With `--mode 1`/`3`/`4`, the pre-scan is skipped and the picker starts scanning immediately.
6. For single/except/priority modes, open the interactive picker; after selection or in everyone mode, apply the mode filter (`retain_allowed`). Then either disable forwarding if it was enabled (`ForwardGuard::enforce`, cut modes), or in priority mode enable IPv4 forwarding if needed (`ForwardGuard::enable_for_priority`) and install/validate the HTB qdisc (`QosGuard`). Mark the attack active only after qdisc/filter setup succeeds.
7. Run the spoof sender loop every 1000 ms with 500 µs pacing between frames:
   - **IPv4:** for each allowed target, send a forged ARP reply claiming the gateway IP is at the local MAC. In everyone/except/priority modes, also send the reverse reply to the gateway claiming each target IP is at the local MAC. Single mode omits the gateway-side reply.
   - **Priority qdisc sync:** at the start of each cycle, add missing low classes and IPv4 filters for newly discovered non-priority targets so shaping is in place before or alongside poisoning.
   - **IPv6 everyone mode:** send a forged RA every 3rd cycle, a gateway NA to all nodes each cycle, per-target NAs to all nodes for recorded IPv6 targets, and an `ff02::1` echo request every 30 cycles to discover new IPv6 hosts.
   - **IPv6 targeted modes (not priority):** send unicast NAs claiming the gateway's link-local address only to allowed victims, plus an echo request every 4th cycle while IPv6 discovery is still needed. Priority mode skips all IPv6/NDP spoofing.
8. Run the background scanner in everyone/except/priority modes: first follow-up at 1 s, then a full sweep of unknown addresses plus unicast refresh of known IPv4 devices every 60 s. Each sweep sends an IPv6 all-nodes echo first unless priority mode is active. The reader and sweeps record devices from ARP traffic, any in-subnet IPv4 source traffic, and link-local IPv6 packets; entries not refreshed for 600 s are pruned (pinned single targets are exempt).
9. Respond immediately to in-scope ARP requests for the gateway, and NS for the gateway's link-local address, only while the attack is active; requests for the local IP get a normal reply. Priority mode disables the NDP replies and keeps the ARP replies for non-priority victims.
10. On Ctrl+C/SIGTERM/SIGHUP (or a caught runtime panic), stop workers and wait up to 3 s, then restore: IPv4 corrective ARP replies in each poisoned direction; everyone-mode IPv6 RA and gateway NA with the real gateway MAC (even if no IPv6 targets were recorded) plus per-target NAs with each target's real MAC; targeted non-priority modes get unicast corrective NAs per allowed IPv6 target. In priority mode, delete the HTB qdisc, recreate the snapshotted pre-run HTB qdisc/classes/filters if there was one, then restore `net.ipv4.ip_forward` if this run changed it. Mutex poisoning is recovered so cleanup runs.

Timing constants live near the top of their modules (`src/scan.rs`, `src/spoof.rs`, `src/shared.rs`, `src/ui.rs`).

## CachyOS / Linux notes

- **Wi-Fi power saving:** sleeping phones and other power-save clients may ignore broadcast ARP requests, so the tool repeats sweeps (local `/24` first, 150 ms picker gap) and, once a host is known in the current run, sends unicast ARP requests that APs buffer for power-save delivery. Turning off interface power saving can still help during spoofing: `sudo iw dev wlan1 set power_save off` (package `iw`); NetworkManager users can set `wifi.powersave = 2` in the connection/profile config. Re-enable/verify afterward.
- **AP/client isolation:** many Wi-Fi APs block client-to-client frames; discover/ARP/NDP may look empty or poisoned traffic never arrives. Use an isolated test AP with isolation disabled, or a wired/veth lab.
- **IPv6 discovery:** listens passively for link-local IPv6 traffic and sends repeated `ff02::1` echo requests each sweep. The kernel IPv6 neighbor table is not imported; `ip -6 neigh show dev <iface>` is only useful for manual troubleshooting.
- **Permissions:** `CAP_NET_RAW` opens the channel; `CAP_NET_ADMIN` is needed to write forwarding sysctls and, in priority mode, to change qdiscs via `tc`. Check with `getcap` or run under `sudo`. The program warns explicitly if forwarding is on and cannot be changed; priority mode refuses to start without `CAP_NET_ADMIN` or available `tc`.
- **Policy routing/VPNs:** `/proc/net/route` shows the main table only. Policy rules, VRFs, or VPN routes can make the effective path differ; use `--iface`/`--gateway` to pin the lab pair. Auto selection already requires the gateway to be inside the interface's IPv4 subnet, and `--iface` bypasses the virtual-interface/carrier checks for veth-like labs.
- **Forwarding behavior:** in cut modes, `ForwardGuard` disables IPv4 and IPv6 forwarding when they were enabled, so redirected traffic is dropped (cut) instead of silently forwarded (MITM). In priority mode, `ForwardGuard::enable_for_priority` ensures IPv4 forwarding is enabled (and restores the original value only if it changed it); IPv6 forwarding is not touched. Forwarding state verification warnings are reported separately from write success.
- **Traffic control (priority mode):** `tc` commands are invoked directly without a shell. Before installing its HTB qdisc, the tool inspects the existing root qdisc: default kinds are replaced in place and restored by deletion; standard HTB configurations are snapshotted (qdisc, classes, simple `u32` filters), the old root qdisc is deleted, the tool's qdisc is added, and on shutdown the tool deletes its own qdisc and recreates the snapshotted HTB configuration if there was one (restoring it immediately if adding the new qdisc fails); unsupported custom configurations are refused unless `--qos-force` discards them. Finally it restores `net.ipv4.ip_forward` if changed.
- **Local firewall:** nftables/iptables rules can still filter frames at the host; this tool does not modify firewall rules.

## Limitations

- **Scope depends on the mode and MAC addresses:** modes filter by MAC, so devices that share, spoof, or change MAC addresses can be mis-scoped. Single mode never poisons the gateway side.
- **Bandwidth priority limits:** mode 4 shapes IPv4 only and leaves IPv6/NDP untouched, so IPv6 traffic is not rate-limited. It requires `tc`/iproute2 with `htb` and `u32` support and `CAP_NET_ADMIN`. The limit applies to IPv4 packets matching a non-priority device's known IP as source or destination; non-IP/broadcast traffic and packets for a device discovered between sender cycles are briefly unshaped. All victims' classes share the 1 Gbit root class and the physical link. Priority devices bypass the attacker entirely, so they are never shaped; if forwarding is blocked by the host firewall, `rp_filter`, or interface setup, low-priority IPv4 connectivity can fail instead of being throttled. Standard existing HTB root configs are snapshotted and restored on exit (counters/statistics reset); unsupported custom qdiscs or configs are refused unless `--qos-force` discards them.
- **IPv6 coverage:** targeted modes need each victim's link-local IPv6 address. Discovery combines passive link-local traffic and repeated `ff02::1` echo requests (at the start of every scan sweep, unless priority mode is active; during attack, every 4 cycles in targeted modes or 30 cycles in everyone mode). Hosts that ignore multicast echo and send no observable link-local traffic can still be missed and keep IPv6 connectivity. Everyone mode advertises to the whole link. Mode 4 does not spoof IPv6 or send IPv6 discovery echoes.
- **Scan range and no stale-cache import:** discovery follows the interface prefix, capped at `/22`, and can only be narrowed with `--scan-prefix`. Passive ARP/IPv4/IPv6 traffic can still record hosts elsewhere in the interface's subnet (not just the capped scan range). Device lists are populated only from active probes and traffic observed during the current run; `/proc/net/arp` and kernel neighbor entries are not imported into device lists. Repeated picker sweeps and two `--discover` passes reduce the chance of losing a reply, but no scan can guarantee replies from sleeping clients that ignore broadcast/multicast probes and send no traffic until they wake—unlocking/waking the phone or disabling its Wi-Fi power save lets it answer immediately. Wired full-speed sweeps are much shorter because pacing is 400 µs versus 1.2 ms on Wi-Fi.
- **Target lifetime:** unpinned entries are pruned after 600 s without passive traffic or sweep refresh (picker sweeps and the 60 s background sweep send unicast ARP refreshes to known IPv4 hosts), so a long-silent device that was poisoned may not receive an explicit restoration (it relies on normal neighbor-cache expiry). Single-mode pinned targets stay until exit and are exempt from TTL pruning.
- **Gateway MAC cache:** a stale complete `/proc/net/arp` entry for the gateway is used without active verification; if the gateway's MAC changed, flush/update the ARP entry first.
- **Single interface/routing table:** only `/proc/net/route` is consulted; complex policy routing, VPNs, or multiple adapters may need explicit `--iface`/`--gateway`. An explicit gateway not in the interface's subnet is rejected.
- **Privileges and forwarding:** without permission to change forwarding sysctls, the program warns; if `ip_forward=1` remains active, the run is MITM-like rather than a clean cut.
- **Best-effort recovery:** shutdown sends corrective frames but gets no acknowledgment from remote hosts. Crashes, `SIGKILL`, power loss, or link loss can bypass cleanup; verify connectivity independently after stopping. Priority mode may leave its HTB qdisc or IPv4 forwarding enabled after a forced kill; remove them with `sudo tc qdisc del dev <iface> root` and `sudo sysctl -w net.ipv4.ip_forward=0`. Worker panics stop the run but waiting for thread exit flags can add up to the 3 s shutdown wait.
- **Counters:** packet counts measure send attempts, not confirmed delivery; most send errors are ignored.
- **No traffic analysis:** the application does not capture payloads, extract credentials, or inspect application-layer traffic.

## Development checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

Unit tests construct/parse packets (including unicast ARP requests and IPv4 source extraction), validate CLI arguments, parse sample `/proc/net/route` and `/proc/net/arp` content for gateway lookup, check scan probe ordering (local/gateway `/24` first), prefix/subnet math, scan quiet/cancel timing, TTL pruning, target mode filtering, IPv6 discovery-needed logic, and generate/parse `tc` HTB/u32 class, filter, and qdisc command plans plus HTB snapshot restoration plans. They do not open raw sockets, transmit packets, execute `tc`, or modify sysctls. Live network testing must be performed separately in an isolated, authorized lab.

## Project layout

```text
.
├── .github/workflows/ci.yml  # Arch Linux container: fmt, clippy, tests, release build
├── .gitignore                # Excludes Cargo build output and local .serena tooling
├── Cargo.lock                # Pinned dependency resolution
├── Cargo.toml                # Package metadata, dependencies, release profile
├── LICENSE-APACHE            # Apache-2.0 license text
├── LICENSE-MIT               # MIT license text
├── PKGBUILD                  # Arch/CachyOS VCS package (arp_spoof-git)
├── README.md                 # Documentation and disclaimer
└── src/
    ├── main.rs               # CLI entry, startup, signals/panics, discover and attack orchestration
    ├── cli.rs                # Argument parsing, usage text, CLI tests
    ├── names.rs              # MAC-keyed device names, sanitization, TSV persistence, tests
    ├── net.rs                # Route parsing, gateway ARP-cache lookup, probe ordering, interface selection, ForwardGuard, async RS
    ├── packet.rs             # ARP/NDP builders, IPv4/IPv6/ARP parsers, checksum and validation tests
    ├── qos.rs                # Priority-mode HTB/u32 planning, qdisc snapshot/restore, cleanup, tests
    ├── scan.rs               # Ordered subnet sweeps, unicast refresh, IPv6 echo, quiet wait, pacing, interruptible sleep/tests
    ├── shared.rs             # Shared state, discovery order, MAC/mode filters, target TTLs, unit tests
    ├── spoof.rs              # Reader, sender, background scanner, IPv4/IPv6 restore
    └── ui.rs                 # Mode prompt, raw terminal picker (search/name/local device), live status display
```

## License

Dual-licensed under either of MIT (`LICENSE-MIT`) or Apache-2.0 (`LICENSE-APACHE`), at your option.

## Disclaimer and responsible use

This project is provided for education, research, and explicitly authorized security testing. Publication of the source code is not permission to access, manipulate, intercept, or disrupt any network or device.

**Authorization and scope.** Use the software only on systems you own or for which you have explicit prior permission from the responsible owner or administrator. Permission for one device does not imply permission for the gateway, other connected devices, other users' traffic, or shared infrastructure. Agree on the testing scope, timing, affected systems, and recovery procedures before execution. Because device discovery is automatic even when targets are selected interactively, an isolated test network is essential to keeping activity within scope. Even `--discover` transmits ARP/ICMPv6 probes on the link.

**Operational risks.** ARP/NDP spoofing can cause traffic redirection, outages, unstable connections, interrupted sessions, loss of in-flight data, and exposure of private communications. Effects may extend beyond the intended test device. Do not use this software on public, workplace, school, production, emergency, healthcare, or other sensitive networks without explicit authorization covering the activity and all potentially affected systems.

**Privacy and compliance.** You are responsible for protecting other people's information and for complying with applicable laws, contracts, network policies, and authorization requirements. Do not use this project for unauthorized interception, surveillance, credential theft, service disruption, or evasion of access restrictions. An educational purpose does not itself establish authorization or make prohibited conduct permissible.

**No warranty.** The software and documentation are provided “as is” and “as available,” without warranties of any kind, express or implied, including accuracy, fitness for a particular purpose, merchantability, non-infringement, reliability, or uninterrupted operation. Network detection, packet transmission, displayed status, and cleanup may be incomplete or incorrect. No claim is made that stopping the application will restore connectivity or reverse every effect.

**Responsibility and liability.** You are responsible for evaluating the code, obtaining authorization, isolating the environment, monitoring effects, protecting data, and restoring affected systems. To the extent permitted by applicable law, the authors and contributors disclaim liability for losses or damages arising from use, misuse, inability to use, or reliance on this software or its documentation, including network downtime, data loss, privacy breaches, and third-party claims. This disclaimer does not override rights or liabilities that applicable law does not allow to be excluded.

**Recovery and advice.** Maintain an independent recovery path and verify the state of affected hosts and the gateway after testing. This document is a statement of intended use and risk, not legal advice or a guarantee of safety. If authorization or scope is uncertain, obtain clarification from the responsible owner before running the program.
