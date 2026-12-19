use std::net::{Ipv4Addr, Ipv6Addr};

use pnet::packet::arp::{
    ArpHardwareTypes, ArpOperation, ArpOperations, ArpPacket, MutableArpPacket,
};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet::packet::{MutablePacket, Packet};
use pnet::util::MacAddr;

pub const BROADCAST_MAC: MacAddr = MacAddr(0xff, 0xff, 0xff, 0xff, 0xff, 0xff);
pub const ALL_NODES_MAC: MacAddr = MacAddr(0x33, 0x33, 0x00, 0x00, 0x00, 0x01);
pub const ALL_ROUTERS_MAC: MacAddr = MacAddr(0x33, 0x33, 0x00, 0x00, 0x00, 0x02);

pub const PACKET_SIZE: usize = 42;
pub const IPV6_PACKET_SIZE: usize = 256;

const ETHERTYPE_IPV6: u16 = 0x86DD;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const ICMPV6_RS: u8 = 133;
pub const ICMPV6_RA: u8 = 134;
pub const ICMPV6_NS: u8 = 135;
pub const ICMPV6_NA: u8 = 136;

pub const ALL_NODES_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub const ALL_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

pub fn is_valid_unicast_mac(mac: MacAddr) -> bool {
    !mac.is_zero() && !mac.is_multicast()
}

pub fn is_valid_host_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast()
}

pub fn is_link_local_v6(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

fn icmpv6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, icmp: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    for seg in src.segments() {
        sum += seg as u32;
    }
    for seg in dst.segments() {
        sum += seg as u32;
    }
    sum += icmp.len() as u32;
    sum += IPPROTO_ICMPV6 as u32;

    let (chunks, remainder) = icmp.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_be_bytes(*c) as u32;
    }
    if let Some(&b) = remainder.first() {
        sum += (b as u32) << 8;
    }

    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    !(sum as u16)
}

fn checksum_valid(src: &Ipv6Addr, dst: &Ipv6Addr, icmp: &[u8]) -> bool {
    icmpv6_checksum(src, dst, icmp) == 0
}

fn build_arp_request_frame(
    buf: &mut [u8],
    eth_dst: MacAddr,
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    target_mac: MacAddr,
    target_ip: Ipv4Addr,
) {
    let mut eth = MutableEthernetPacket::new(buf).expect("ARP tamponu Ethernet başlığı için küçük");
    eth.set_destination(eth_dst);
    eth.set_source(src_mac);
    eth.set_ethertype(EtherTypes::Arp);

    let mut arp =
        MutableArpPacket::new(eth.payload_mut()).expect("ARP tamponu ARP paketi için küçük");
    arp.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp.set_protocol_type(EtherTypes::Ipv4);
    arp.set_hw_addr_len(6);
    arp.set_proto_addr_len(4);
    arp.set_operation(ArpOperations::Request);
    arp.set_sender_hw_addr(src_mac);
    arp.set_sender_proto_addr(src_ip);
    arp.set_target_hw_addr(target_mac);
    arp.set_target_proto_addr(target_ip);
}

pub fn build_arp_request(buf: &mut [u8], src_mac: MacAddr, src_ip: Ipv4Addr, target_ip: Ipv4Addr) {
    build_arp_request_frame(
        buf,
        BROADCAST_MAC,
        src_mac,
        src_ip,
        MacAddr::zero(),
        target_ip,
    );
}

/// Bilinen bir cihaza Ethernet/ARP hedefi o cihaz olacak sekilde tekil ARP
/// istegi uretir. Wi-Fi guc tasarrufunda broadcast istekler kacirilabilir;
/// tekil cerceve AP tarafindan tamponlanip cihaz uyandiginda iletilir.
pub fn build_arp_request_unicast(
    buf: &mut [u8],
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    target_mac: MacAddr,
    target_ip: Ipv4Addr,
) {
    build_arp_request_frame(buf, target_mac, src_mac, src_ip, target_mac, target_ip);
}

#[allow(clippy::too_many_arguments)]
pub fn build_arp_spoof(
    buf: &mut [u8],
    eth_src: MacAddr,
    eth_dst: MacAddr,
    spoofed_mac: MacAddr,
    spoofed_ip: Ipv4Addr,
    target_mac: MacAddr,
    target_ip: Ipv4Addr,
    op: ArpOperation,
) {
    let mut eth = MutableEthernetPacket::new(buf).expect("ARP tamponu Ethernet başlığı için küçük");
    eth.set_destination(eth_dst);
    eth.set_source(eth_src);
    eth.set_ethertype(EtherTypes::Arp);

    let mut arp =
        MutableArpPacket::new(eth.payload_mut()).expect("ARP tamponu ARP paketi için küçük");
    arp.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp.set_protocol_type(EtherTypes::Ipv4);
    arp.set_hw_addr_len(6);
    arp.set_proto_addr_len(4);
    arp.set_operation(op);
    arp.set_sender_hw_addr(spoofed_mac);
    arp.set_sender_proto_addr(spoofed_ip);
    arp.set_target_hw_addr(target_mac);
    arp.set_target_proto_addr(target_ip);
}

pub fn build_ndp_rs(buf: &mut [u8], eth_src: MacAddr, src_ipv6: Ipv6Addr) -> usize {
    let total = 14 + 40 + 16;
    let b = &mut buf[..total];

    b[0..6].copy_from_slice(&[
        ALL_ROUTERS_MAC.0,
        ALL_ROUTERS_MAC.1,
        ALL_ROUTERS_MAC.2,
        ALL_ROUTERS_MAC.3,
        ALL_ROUTERS_MAC.4,
        ALL_ROUTERS_MAC.5,
    ]);
    b[6..12].copy_from_slice(&[
        eth_src.0, eth_src.1, eth_src.2, eth_src.3, eth_src.4, eth_src.5,
    ]);
    b[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

    b[14..18].copy_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    b[18..20].copy_from_slice(&16u16.to_be_bytes());
    b[20] = IPPROTO_ICMPV6;
    b[21] = 255;
    b[22..38].copy_from_slice(&src_ipv6.octets());
    b[38..54].copy_from_slice(&ALL_ROUTERS_V6.octets());

    b[54] = ICMPV6_RS;
    b[55] = 0;
    b[56..58].copy_from_slice(&[0, 0]);
    b[58..62].copy_from_slice(&0u32.to_be_bytes());

    b[62] = 1;
    b[63] = 1;
    b[64..70].copy_from_slice(&[
        eth_src.0, eth_src.1, eth_src.2, eth_src.3, eth_src.4, eth_src.5,
    ]);

    let cksum = icmpv6_checksum(&src_ipv6, &ALL_ROUTERS_V6, &b[54..70]);
    b[56..58].copy_from_slice(&cksum.to_be_bytes());

    total
}

pub fn build_ndp_ra(
    buf: &mut [u8],
    eth_src: MacAddr,
    src_ipv6: Ipv6Addr,
    router_lifetime: u16,
) -> usize {
    let total = 14 + 40 + 24;
    let b = &mut buf[..total];

    b[0..6].copy_from_slice(&[
        ALL_NODES_MAC.0,
        ALL_NODES_MAC.1,
        ALL_NODES_MAC.2,
        ALL_NODES_MAC.3,
        ALL_NODES_MAC.4,
        ALL_NODES_MAC.5,
    ]);
    b[6..12].copy_from_slice(&[
        eth_src.0, eth_src.1, eth_src.2, eth_src.3, eth_src.4, eth_src.5,
    ]);
    b[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

    b[14..18].copy_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    b[18..20].copy_from_slice(&24u16.to_be_bytes());
    b[20] = IPPROTO_ICMPV6;
    b[21] = 255;
    b[22..38].copy_from_slice(&src_ipv6.octets());
    b[38..54].copy_from_slice(&ALL_NODES_V6.octets());

    b[54] = ICMPV6_RA;
    b[55] = 0;
    b[56..58].copy_from_slice(&[0, 0]);
    b[58] = 64;
    b[59] = 0;
    b[60..62].copy_from_slice(&router_lifetime.to_be_bytes());
    b[62..66].copy_from_slice(&0u32.to_be_bytes());
    b[66..70].copy_from_slice(&0u32.to_be_bytes());

    b[70] = 1;
    b[71] = 1;
    b[72..78].copy_from_slice(&[
        eth_src.0, eth_src.1, eth_src.2, eth_src.3, eth_src.4, eth_src.5,
    ]);

    let cksum = icmpv6_checksum(&src_ipv6, &ALL_NODES_V6, &b[54..78]);
    b[56..58].copy_from_slice(&cksum.to_be_bytes());

    total
}

/// NDP Neighbor Advertisement uretir.
///
/// `router` true ise NA'daki Router (R) bayragi set edilir. Gateway'in
/// link-local adresini zehirlerken/duzeltirken bu bayrak set edilmelidir.
/// `solicited` true ise Solicited (S) bayragi set edilir.
#[allow(clippy::too_many_arguments)]
pub fn build_ndp_na(
    buf: &mut [u8],
    eth_src: MacAddr,
    eth_dst: MacAddr,
    src_ipv6: Ipv6Addr,
    dst_ipv6: Ipv6Addr,
    target_ipv6: Ipv6Addr,
    lladdr: MacAddr,
    router: bool,
    solicited: bool,
) -> usize {
    let total = 14 + 40 + 32;
    let b = &mut buf[..total];

    b[0..6].copy_from_slice(&[
        eth_dst.0, eth_dst.1, eth_dst.2, eth_dst.3, eth_dst.4, eth_dst.5,
    ]);
    b[6..12].copy_from_slice(&[
        eth_src.0, eth_src.1, eth_src.2, eth_src.3, eth_src.4, eth_src.5,
    ]);
    b[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

    b[14..18].copy_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    b[18..20].copy_from_slice(&32u16.to_be_bytes());
    b[20] = IPPROTO_ICMPV6;
    b[21] = 255;
    b[22..38].copy_from_slice(&src_ipv6.octets());
    b[38..54].copy_from_slice(&dst_ipv6.octets());

    b[54] = ICMPV6_NA;
    b[55] = 0;
    b[56..58].copy_from_slice(&[0, 0]);
    // O=1 (override), R ve S istege bagli.
    let mut flags: u32 = 0x2000_0000;
    if router {
        flags |= 0x8000_0000;
    }
    if solicited {
        flags |= 0x4000_0000;
    }
    b[58..62].copy_from_slice(&flags.to_be_bytes());
    b[62..78].copy_from_slice(&target_ipv6.octets());

    b[78] = 2;
    b[79] = 1;
    b[80..86].copy_from_slice(&[lladdr.0, lladdr.1, lladdr.2, lladdr.3, lladdr.4, lladdr.5]);

    let cksum = icmpv6_checksum(&src_ipv6, &dst_ipv6, &b[54..86]);
    b[56..58].copy_from_slice(&cksum.to_be_bytes());

    total
}

/// ff02::1 (tum dugumler) adresine ICMPv6 Echo Request uretir.
pub fn build_icmpv6_echo_request(
    buf: &mut [u8],
    eth_src: MacAddr,
    src_ipv6: Ipv6Addr,
    dst_ipv6: Ipv6Addr,
    seq: u16,
) -> usize {
    let total = 14 + 40 + 12;
    let b = &mut buf[..total];

    b[0..6].copy_from_slice(&[
        ALL_NODES_MAC.0,
        ALL_NODES_MAC.1,
        ALL_NODES_MAC.2,
        ALL_NODES_MAC.3,
        ALL_NODES_MAC.4,
        ALL_NODES_MAC.5,
    ]);
    b[6..12].copy_from_slice(&[
        eth_src.0, eth_src.1, eth_src.2, eth_src.3, eth_src.4, eth_src.5,
    ]);
    b[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

    b[14..18].copy_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    b[18..20].copy_from_slice(&12u16.to_be_bytes());
    b[20] = IPPROTO_ICMPV6;
    b[21] = 255;
    b[22..38].copy_from_slice(&src_ipv6.octets());
    b[38..54].copy_from_slice(&dst_ipv6.octets());

    b[54] = 128; // Echo Request
    b[55] = 0;
    b[56..58].copy_from_slice(&[0, 0]);
    b[58..60].copy_from_slice(&0x4152u16.to_be_bytes());
    b[60..62].copy_from_slice(&seq.to_be_bytes());
    b[62..66].copy_from_slice(&0x4150_5300u32.to_be_bytes());

    let cksum = icmpv6_checksum(&src_ipv6, &dst_ipv6, &b[54..66]);
    b[56..58].copy_from_slice(&cksum.to_be_bytes());

    total
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpInfo {
    pub operation: ArpOperation,
    pub sender_ip: Ipv4Addr,
    pub sender_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

/// Ethernet + ARP basliklarini dogrular ve alanlari dondurur.
pub fn parse_arp(eth: &EthernetPacket) -> Option<ArpInfo> {
    if eth.get_ethertype() != EtherTypes::Arp {
        return None;
    }
    if !is_valid_unicast_mac(eth.get_source()) {
        return None;
    }
    let arp = ArpPacket::new(eth.payload())?;
    if arp.get_hardware_type() != ArpHardwareTypes::Ethernet
        || arp.get_protocol_type() != EtherTypes::Ipv4
        || arp.get_hw_addr_len() != 6
        || arp.get_proto_addr_len() != 4
    {
        return None;
    }
    let operation = arp.get_operation();
    if operation != ArpOperations::Request && operation != ArpOperations::Reply {
        return None;
    }
    let sender_mac = arp.get_sender_hw_addr();
    if !is_valid_unicast_mac(sender_mac) || sender_mac != eth.get_source() {
        return None;
    }
    Some(ArpInfo {
        operation,
        sender_ip: arp.get_sender_proto_addr(),
        sender_mac,
        target_ip: arp.get_target_proto_addr(),
    })
}

/// IPv4 basligini dogrular ve kaynak adresi dondurur. Pasif kesif icin
/// yalnizca baslik alanlari kontrol edilir; yuk/checksum denetlenmez.
pub fn parse_ipv4_source(payload: &[u8]) -> Option<Ipv4Addr> {
    if payload.len() < 20 || payload[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(payload[0] & 0x0f) * 4;
    if ihl < 20 || payload.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    if total_len < ihl || payload.len() < total_len {
        return None;
    }
    Some(Ipv4Addr::new(
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ))
}

pub fn extract_arp_reply(packet: &[u8], our_mac: MacAddr) -> Option<(Ipv4Addr, MacAddr)> {
    let eth = EthernetPacket::new(packet)?;
    if eth.get_source() == our_mac {
        return None;
    }
    let info = parse_arp(&eth)?;
    if info.operation != ArpOperations::Reply || !is_valid_host_ipv4(info.sender_ip) {
        return None;
    }
    Some((info.sender_ip, info.sender_mac))
}

#[derive(Debug)]
pub struct Ipv6Info<'a> {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub next_header: u8,
    pub hop_limit: u8,
    pub icmp: &'a [u8],
}

/// IPv6 basligini dogrular; ICMPv6 yuku (payload) dilimini dondurur.
pub fn parse_ipv6_payload(payload: &[u8]) -> Option<Ipv6Info<'_>> {
    if payload.len() < 40 || payload[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    if payload.len() < 40 + payload_len {
        return None;
    }
    let next_header = payload[6];
    let hop_limit = payload[7];
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&payload[8..24]);
    dst.copy_from_slice(&payload[24..40]);
    Some(Ipv6Info {
        src: Ipv6Addr::from(src),
        dst: Ipv6Addr::from(dst),
        next_header,
        hop_limit,
        icmp: &payload[40..40 + payload_len],
    })
}

/// Gecerli bir Router Advertisement ise kaynak link-local adresini dondurur.
pub fn parse_ra(info: &Ipv6Info) -> Option<Ipv6Addr> {
    if info.next_header != IPPROTO_ICMPV6 || info.hop_limit != 255 {
        return None;
    }
    let c = info.icmp;
    if c.len() < 16 || c[0] != ICMPV6_RA || c[1] != 0 {
        return None;
    }
    if !is_link_local_v6(info.src) || !checksum_valid(&info.src, &info.dst, c) {
        return None;
    }
    // Yonlendirici omru 0 ise bu bir geri cekme duyurusudur; gateway ogrenmeyiz.
    if u16::from_be_bytes([c[6], c[7]]) == 0 {
        return None;
    }
    Some(info.src)
}

/// Gecerli bir Neighbor Solicitation ise hedef IPv6 adresini dondurur.
pub fn parse_ns(info: &Ipv6Info) -> Option<Ipv6Addr> {
    if info.next_header != IPPROTO_ICMPV6 || info.hop_limit != 255 {
        return None;
    }
    let c = info.icmp;
    if c.len() < 24 || c[0] != ICMPV6_NS || c[1] != 0 {
        return None;
    }
    if info.src.is_unspecified() || info.src.is_multicast() {
        return None;
    }
    if !checksum_valid(&info.src, &info.dst, c) {
        return None;
    }
    let mut target = [0u8; 16];
    target.copy_from_slice(&c[8..24]);
    let target = Ipv6Addr::from(target);
    if target.is_unspecified() || target.is_multicast() {
        return None;
    }
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUR_MAC: MacAddr = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x01);
    const GW_MAC: MacAddr = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x02);
    const OUR_V6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    const GW_V6: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

    #[test]
    fn arp_request_fields_and_validation() {
        let mut buf = [0u8; PACKET_SIZE];
        build_arp_request(
            &mut buf,
            OUR_MAC,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 1),
        );
        let eth = EthernetPacket::new(&buf).unwrap();
        assert_eq!(eth.get_destination(), BROADCAST_MAC);
        assert_eq!(eth.get_source(), OUR_MAC);
        let info = parse_arp(&eth).unwrap();
        assert_eq!(info.operation, ArpOperations::Request);
        assert_eq!(info.sender_mac, OUR_MAC);
        assert_eq!(info.sender_ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(info.target_ip, Ipv4Addr::new(192, 168, 1, 1));

        // Ethernet kaynagi ile ARP sender MAC uyusmazligi reddedilir.
        let mut bad = buf;
        bad[22] ^= 0x01;
        let bad_eth = EthernetPacket::new(&bad).unwrap();
        assert!(parse_arp(&bad_eth).is_none());

        // Yanlis hardware type reddedilir.
        let mut bad2 = buf;
        bad2[14] = 0;
        bad2[15] = 6;
        let bad2_eth = EthernetPacket::new(&bad2).unwrap();
        assert!(parse_arp(&bad2_eth).is_none());
    }

    #[test]
    fn arp_unicast_request_targets_specific_mac() {
        let target_mac = MacAddr(0x90, 0xcb, 0x00, 0x00, 0x00, 0x42);
        let src_ip = Ipv4Addr::new(192, 168, 68, 153);
        let target_ip = Ipv4Addr::new(192, 168, 68, 200);
        let mut buf = [0u8; PACKET_SIZE];
        build_arp_request_unicast(&mut buf, OUR_MAC, src_ip, target_mac, target_ip);
        let eth = EthernetPacket::new(&buf).unwrap();
        assert_eq!(eth.get_destination(), target_mac);
        assert_eq!(eth.get_source(), OUR_MAC);
        let info = parse_arp(&eth).unwrap();
        assert_eq!(info.operation, ArpOperations::Request);
        assert_eq!(info.sender_mac, OUR_MAC);
        assert_eq!(info.sender_ip, src_ip);
        assert_eq!(info.target_ip, target_ip);
        let arp = ArpPacket::new(eth.payload()).unwrap();
        assert_eq!(arp.get_target_hw_addr(), target_mac);
    }

    #[test]
    fn parses_ipv4_source_and_rejects_malformed_headers() {
        let mut p = [0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&20u16.to_be_bytes());
        p[12..16].copy_from_slice(&[192, 168, 68, 90]);
        assert_eq!(parse_ipv4_source(&p), Some(Ipv4Addr::new(192, 168, 68, 90)));

        // IHL secenekli baslik (24 bayt).
        let mut opts = [0u8; 24];
        opts[0] = 0x46;
        opts[2..4].copy_from_slice(&24u16.to_be_bytes());
        opts[12..16].copy_from_slice(&[192, 168, 68, 91]);
        assert_eq!(
            parse_ipv4_source(&opts),
            Some(Ipv4Addr::new(192, 168, 68, 91))
        );

        let mut bad_version = p;
        bad_version[0] = 0x65;
        assert!(parse_ipv4_source(&bad_version).is_none());
        let mut bad_ihl = p;
        bad_ihl[0] = 0x44;
        assert!(parse_ipv4_source(&bad_ihl).is_none());
        let mut bad_len = p;
        bad_len[2..4].copy_from_slice(&60u16.to_be_bytes());
        assert!(parse_ipv4_source(&bad_len).is_none());
        assert!(parse_ipv4_source(&p[..19]).is_none());
    }

    #[test]
    fn arp_spoof_builds_reply() {
        let mut buf = [0u8; PACKET_SIZE];
        let target_mac = MacAddr(0x02, 0x00, 0x00, 0x00, 0x00, 0x09);
        let target_ip = Ipv4Addr::new(192, 168, 1, 9);
        let gw_ip = Ipv4Addr::new(192, 168, 1, 1);
        build_arp_spoof(
            &mut buf,
            OUR_MAC,
            target_mac,
            OUR_MAC,
            gw_ip,
            target_mac,
            target_ip,
            ArpOperations::Reply,
        );
        let eth = EthernetPacket::new(&buf).unwrap();
        assert_eq!(eth.get_destination(), target_mac);
        assert_eq!(eth.get_source(), OUR_MAC);
        let arp = ArpPacket::new(eth.payload()).unwrap();
        assert_eq!(arp.get_operation(), ArpOperations::Reply);
        assert_eq!(arp.get_sender_hw_addr(), OUR_MAC);
        assert_eq!(arp.get_sender_proto_addr(), gw_ip);
        assert_eq!(arp.get_target_hw_addr(), target_mac);
        assert_eq!(arp.get_target_proto_addr(), target_ip);
    }

    #[test]
    fn ndp_builders_have_valid_checksums() {
        let mut buf = [0u8; IPV6_PACKET_SIZE];

        let len = build_ndp_rs(&mut buf, OUR_MAC, OUR_V6);
        assert_eq!(len, 70);
        assert!(checksum_valid(&OUR_V6, &ALL_ROUTERS_V6, &buf[54..70]));
        let eth = EthernetPacket::new(&buf[..len]).unwrap();
        let info = parse_ipv6_payload(eth.payload()).unwrap();
        assert_eq!(info.next_header, IPPROTO_ICMPV6);
        assert_eq!(info.hop_limit, 255);
        assert_eq!(info.icmp[0], ICMPV6_RS);

        let len = build_ndp_ra(&mut buf, GW_MAC, GW_V6, 1800);
        assert_eq!(len, 78);
        let eth = EthernetPacket::new(&buf[..len]).unwrap();
        let info = parse_ipv6_payload(eth.payload()).unwrap();
        assert_eq!(parse_ra(&info), Some(GW_V6));
        // Hop limit 255 olmali.
        let mut bad = buf;
        bad[14 + 7] = 64;
        let eth = EthernetPacket::new(&bad[..len]).unwrap();
        let info = parse_ipv6_payload(eth.payload()).unwrap();
        assert!(parse_ra(&info).is_none());
        // Bozuk checksum reddedilmeli.
        let mut bad2 = buf;
        bad2[54 + 2] ^= 0xff;
        let eth = EthernetPacket::new(&bad2[..len]).unwrap();
        let info = parse_ipv6_payload(eth.payload()).unwrap();
        assert!(parse_ra(&info).is_none());
        // Omru 0 olan RA gateway olarak ogrenilmez.
        let len0 = build_ndp_ra(&mut buf, GW_MAC, GW_V6, 0);
        let eth = EthernetPacket::new(&buf[..len0]).unwrap();
        let info = parse_ipv6_payload(eth.payload()).unwrap();
        assert!(parse_ra(&info).is_none());

        let len = build_ndp_na(
            &mut buf, OUR_MAC, GW_MAC, GW_V6, OUR_V6, GW_V6, OUR_MAC, true, true,
        );
        assert_eq!(len, 86);
        assert!(checksum_valid(&GW_V6, &OUR_V6, &buf[54..86]));
        let flags = u32::from_be_bytes([buf[58], buf[59], buf[60], buf[61]]);
        assert_eq!(flags & 0xe000_0000, 0xe000_0000);

        let len = build_icmpv6_echo_request(&mut buf, OUR_MAC, OUR_V6, ALL_NODES_V6, 7);
        assert_eq!(len, 66);
        assert!(checksum_valid(&OUR_V6, &ALL_NODES_V6, &buf[54..66]));
        assert_eq!(buf[60..62], 7u16.to_be_bytes());
    }

    fn build_ns_frame(src: Ipv6Addr, target: Ipv6Addr, hop_limit: u8) -> Vec<u8> {
        let mut b = vec![0u8; 14 + 40 + 24];
        let dst_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x33];
        b[0..6].copy_from_slice(&dst_mac);
        b[6..12].copy_from_slice(&src_mac);
        b[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
        b[14..18].copy_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        b[18..20].copy_from_slice(&24u16.to_be_bytes());
        b[20] = IPPROTO_ICMPV6;
        b[21] = hop_limit;
        b[22..38].copy_from_slice(&src.octets());
        b[38..54].copy_from_slice(&GW_V6.octets());
        b[54] = ICMPV6_NS;
        b[55] = 0;
        b[62..78].copy_from_slice(&target.octets());
        let cksum = icmpv6_checksum(&src, &GW_V6, &b[54..78]);
        b[56..58].copy_from_slice(&cksum.to_be_bytes());
        b
    }

    #[test]
    fn ns_parser_validates_hop_limit_checksum_and_source() {
        let host = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x33);
        let target = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        let frame = build_ns_frame(host, target, 255);
        let eth = EthernetPacket::new(&frame).unwrap();
        let info = parse_ipv6_payload(eth.payload()).unwrap();
        assert_eq!(parse_ns(&info), Some(target));

        let bad_hop = build_ns_frame(host, target, 64);
        let eth = EthernetPacket::new(&bad_hop).unwrap();
        let info = parse_ipv6_payload(eth.payload()).unwrap();
        assert!(parse_ns(&info).is_none());

        let mut bad_ck = frame.clone();
        bad_ck[56] ^= 0xff;
        let eth = EthernetPacket::new(&bad_ck).unwrap();
        let info = parse_ipv6_payload(eth.payload()).unwrap();
        assert!(parse_ns(&info).is_none());

        let dad = build_ns_frame(Ipv6Addr::UNSPECIFIED, target, 255);
        let eth = EthernetPacket::new(&dad).unwrap();
        let info = parse_ipv6_payload(eth.payload()).unwrap();
        assert!(parse_ns(&info).is_none());
    }

    #[test]
    fn helper_checks() {
        assert!(is_valid_unicast_mac(OUR_MAC));
        assert!(!is_valid_unicast_mac(MacAddr::zero()));
        assert!(!is_valid_unicast_mac(BROADCAST_MAC));
        assert!(is_valid_host_ipv4(Ipv4Addr::new(192, 168, 1, 2)));
        assert!(!is_valid_host_ipv4(Ipv4Addr::UNSPECIFIED));
        assert!(is_link_local_v6(GW_V6));
        assert!(!is_link_local_v6(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, 1
        )));
    }
}
