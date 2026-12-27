// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::receiver::is_lan_ipv4;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

pub const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const MAX_MDNS_PACKET_BYTES: usize = 4096;
const MAX_COMPRESSION_HOPS: usize = 16;
const MAX_DNS_NAME_BYTES: usize = 255;

pub const SERVICE_AIRPLAY: &str = "_airplay._tcp.local";
pub const SERVICE_RAOP: &str = "_raop._tcp.local";
pub const SERVICE_GOOGLECAST: &str = "_googlecast._tcp.local";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastProtocol {
    AirPlay,
    RaopAudio,
    GoogleCast,
}

impl CastProtocol {
    pub fn label(self) -> &'static str {
        match self {
            CastProtocol::AirPlay => "AirPlay",
            CastProtocol::RaopAudio => "AirPlay Audio",
            CastProtocol::GoogleCast => "Google Cast",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub name: String,
    pub host: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub protocol: CastProtocol,
    pub model: String,
}

/// Encode a standard RFC 6762 mDNS PTR query packet for `service`.
pub fn encode_ptr_query(service: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    encode_dns_name(service, &mut buf)?;
    buf.extend_from_slice(&12u16.to_be_bytes());
    buf.extend_from_slice(&0x8001u16.to_be_bytes());
    Ok(buf)
}

/// Encode an mDNS A-record announcement packet for our local receiver.
pub fn encode_a_announcement(hostname: &str, ip: Ipv4Addr, ttl: u32) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
    encode_dns_name(hostname, &mut buf)?;
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0x8001u16.to_be_bytes());
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&4u16.to_be_bytes());
    buf.extend_from_slice(&ip.octets());
    Ok(buf)
}

pub fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let start_len = out.len();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label: {label:?}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len().saturating_sub(start_len) > MAX_DNS_NAME_BYTES {
        return Err("DNS name exceeds RFC 1035 255-byte limit".into());
    }
    Ok(())
}

/// Decode a DNS name from `packet` starting at `offset`, enforcing RFC 1035 255-byte
/// total length cap and strict compression-loop protection.
pub fn decode_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), String> {
    if packet.len() > MAX_MDNS_PACKET_BYTES {
        return Err("mDNS packet exceeds size limit".into());
    }
    let mut labels = Vec::new();
    let mut total_bytes = 0usize;
    let mut pos = start;
    let mut end_pos = None;
    let mut hops = 0usize;

    loop {
        if pos >= packet.len() {
            return Err("truncated DNS name".into());
        }
        let len = packet[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("truncated DNS compression pointer".into());
            }
            hops += 1;
            if hops > MAX_COMPRESSION_HOPS {
                return Err("DNS compression pointer loop detected".into());
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = (usize::from(len & 0x3F) << 8) | usize::from(packet[pos + 1]);
            if ptr >= packet.len() {
                return Err("out-of-bounds DNS compression pointer".into());
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err("unsupported DNS label flags".into());
        }
        let llen = usize::from(len);
        if pos + 1 + llen > packet.len() {
            return Err("truncated DNS label".into());
        }
        total_bytes = total_bytes.saturating_add(llen + 1);
        if total_bytes > MAX_DNS_NAME_BYTES {
            return Err("decoded DNS name exceeds 255-byte RFC 1035 limit".into());
        }
        let label = String::from_utf8_lossy(&packet[pos + 1..pos + 1 + llen]).into_owned();
        labels.push(label);
        pos += 1 + llen;
    }

    Ok((labels.join("."), end_pos.unwrap_or(pos)))
}

fn sanitize_display_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
        .take(64)
        .collect()
}

/// Perform a bounded non-blocking mDNS multicast discovery burst on `224.0.0.251:5353`
/// with a strict total deadline and LAN-only IPv4 filtering.
pub fn discover_lan_devices(total_budget: Duration) -> Vec<DiscoveredDevice> {
    let budget = total_budget.min(Duration::from_millis(600));
    let deadline = Instant::now() + budget;
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) else {
        return Vec::new();
    };
    let target = SocketAddrV4::new(MDNS_ADDR, MDNS_PORT);

    for svc in [SERVICE_AIRPLAY, SERVICE_RAOP, SERVICE_GOOGLECAST] {
        if let Ok(q) = encode_ptr_query(svc) {
            let _ = sock.send_to(&q, target);
        }
    }

    let mut found = Vec::new();
    let mut buf = [0u8; MAX_MDNS_PACKET_BYTES];
    for _ in 0..8 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let _ = sock.set_read_timeout(Some(remaining));
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let std::net::SocketAddr::V4(v4) = src
                    && is_lan_ipv4(*v4.ip())
                    && let Some(dev) = parse_mdns_response(&buf[..n], *v4.ip())
                    && !found
                        .iter()
                        .any(|d: &DiscoveredDevice| d.ip == dev.ip && d.protocol == dev.protocol)
                {
                    found.push(dev);
                }
            }
            Err(_) => break,
        }
    }
    found
}

fn parse_mdns_response(packet: &[u8], sender_ip: Ipv4Addr) -> Option<DiscoveredDevice> {
    if packet.len() < 12 || packet.len() > MAX_MDNS_PACKET_BYTES {
        return None;
    }
    // Require DNS Response (QR bit = 1)
    if (packet[2] & 0x80) == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if qdcount > 16 {
        return None;
    }
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    let total_rr = ancount
        .saturating_add(nscount)
        .saturating_add(arcount)
        .min(32);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(packet, pos).ok()?;
        pos = next.checked_add(4)?;
        if pos > packet.len() {
            return None;
        }
    }

    for _ in 0..total_rr {
        let (name, next) = decode_dns_name(packet, pos).ok()?;
        if next + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > packet.len() {
            break;
        }
        if rtype == 12
            && rdlen > 0
            && let Ok((target, ptr_end)) = decode_dns_name(packet, rdata_start)
            && ptr_end <= rdata_end
        {
            let protocol = if name.contains("_googlecast") {
                CastProtocol::GoogleCast
            } else if name.contains("_raop") {
                CastProtocol::RaopAudio
            } else if name.contains("_airplay") {
                CastProtocol::AirPlay
            } else {
                pos = rdata_end;
                continue;
            };
            let friendly = sanitize_display_name(
                target.split('.').next().unwrap_or("Cast Device"),
            );
            let host = sanitize_display_name(&target);
            let port = match protocol {
                CastProtocol::GoogleCast => 8009,
                CastProtocol::AirPlay | CastProtocol::RaopAudio => 7000,
            };
            return Some(DiscoveredDevice {
                name: if friendly.is_empty() {
                    "Cast Device".into()
                } else {
                    friendly
                },
                host,
                ip: sender_ip,
                port,
                protocol,
                model: protocol.label().to_string(),
            });
        }
        pos = rdata_end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_mdns_ptr_query() {
        let pkt = encode_ptr_query(SERVICE_AIRPLAY).unwrap();
        assert!(pkt.len() > 16);
        let (name, _) = decode_dns_name(&pkt, 12).unwrap();
        assert_eq!(name, SERVICE_AIRPLAY);
    }

    #[test]
    fn rejects_compression_pointer_loop() {
        let mut pkt = vec![0u8; 16];
        pkt[12] = 0xC0;
        pkt[13] = 0x0C;
        assert!(decode_dns_name(&pkt, 12).is_err());
    }

    #[test]
    fn encodes_a_announcement() {
        let pkt = encode_a_announcement("renkuos.local", Ipv4Addr::new(192, 168, 1, 50), 120).unwrap();
        assert_eq!(&pkt[pkt.len() - 4..], &[192, 168, 1, 50]);
    }
}
