// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::receiver::is_lan_ipv4;
use renku_mdns::cache::ResolvedService;
use renku_mdns::client::{MdnsClient, browse_direct};
use renku_mdns::wire::ServiceRegistration;
use std::net::Ipv4Addr;
use std::time::Duration;

pub const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const MAX_MDNS_PACKET_BYTES: usize = 4096;
const MAX_COMPRESSION_HOPS: usize = 16;
const MAX_DNS_NAME_BYTES: usize = 255;

pub const SERVICE_AIRPLAY: &str = "_airplay._tcp.local";
pub const SERVICE_RAOP: &str = "_raop._tcp.local";
pub const SERVICE_GOOGLECAST: &str = "_googlecast._tcp.local";
pub const SERVICE_DNSSD_ENUM: &str = "_services._dns-sd._udp.local";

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
    push_a_rr(&mut buf, hostname, ip, ttl)?;
    Ok(buf)
}

pub fn device_mac_hex(ip: Ipv4Addr) -> (String, String) {
    let [a, b, c, d] = ip.octets();
    let colon = format!("52:45:{a:02X}:{b:02X}:{c:02X}:{d:02X}");
    let compact = format!("5245{a:02X}{b:02X}{c:02X}{d:02X}");
    (colon, compact)
}

fn parse_valid_mac_override(raw: &str) -> Option<(String, String)> {
    let bytes = raw.as_bytes();
    if bytes.len() != 17 {
        return None;
    }
    let mut compact = String::with_capacity(12);
    for (i, &b) in bytes.iter().enumerate() {
        if i % 3 == 2 {
            if b != b':' {
                return None;
            }
        } else {
            if !b.is_ascii_hexdigit() {
                return None;
            }
            compact.push((b as char).to_ascii_uppercase());
        }
    }
    let colon = format!(
        "{}:{}:{}:{}:{}:{}",
        &compact[0..2],
        &compact[2..4],
        &compact[4..6],
        &compact[6..8],
        &compact[8..10],
        &compact[10..12]
    );
    Some((colon, compact))
}

fn valid_pk_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_features_str(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 22
        && (s.starts_with("0x") || s.starts_with("0X"))
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'x' || b == b'X' || b == b',')
}

fn push_rr_header(
    out: &mut Vec<u8>,
    name: &str,
    rtype: u16,
    cache_flush: bool,
    ttl: u32,
    rdata: &[u8],
) -> Result<(), String> {
    if rdata.len() > usize::from(u16::MAX) {
        return Err("DNS RDATA exceeds u16::MAX".into());
    }
    encode_dns_name(name, out)?;
    out.extend_from_slice(&rtype.to_be_bytes());
    let class: u16 = if cache_flush { 0x8001 } else { 0x0001 };
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    Ok(())
}

fn push_ptr_rr(
    out: &mut Vec<u8>,
    service: &str,
    instance: &str,
    ttl: u32,
) -> Result<(), String> {
    let mut rdata = Vec::with_capacity(64);
    encode_dns_name(instance, &mut rdata)?;
    push_rr_header(out, service, 12, false, ttl, &rdata)
}

fn push_srv_rr(
    out: &mut Vec<u8>,
    instance: &str,
    port: u16,
    target_host: &str,
    ttl: u32,
) -> Result<(), String> {
    let mut rdata = Vec::with_capacity(64);
    rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
    rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
    rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(target_host, &mut rdata)?;
    push_rr_header(out, instance, 33, true, ttl, &rdata)
}

fn push_txt_rr(
    out: &mut Vec<u8>,
    instance: &str,
    entries: &[&str],
    ttl: u32,
) -> Result<(), String> {
    let mut rdata = Vec::with_capacity(256);
    for entry in entries {
        if entry.len() > 255 {
            return Err("TXT entry exceeds 255 bytes".into());
        }
        rdata.push(entry.len() as u8);
        rdata.extend_from_slice(entry.as_bytes());
    }
    push_rr_header(out, instance, 16, true, ttl, &rdata)
}

fn push_a_rr(out: &mut Vec<u8>, hostname: &str, ip: Ipv4Addr, ttl: u32) -> Result<(), String> {
    push_rr_header(out, hostname, 1, true, ttl, &ip.octets())
}

fn sanitize_mdns_label(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control() || matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') {
            continue;
        }
        let mapped = if ch == '.' { ' ' } else { ch };
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out.trim().to_string()
}

const DEFAULT_AIRPLAY_PK_HEX: &str =
    "b07727d6f6cd6e08b58ede525ec3cdeaa252ad9f683feb212ef8a205246554e7";
const AIRPLAY_FEATURES: &str = "0x5A7FFEE6,0x0";
const AIRPLAY_PI_UUID: &str = "2e388006-13ba-4041-9a67-25dd4a43d536";

/// Encodes a complete Apple AirPlay Bonjour mDNS response (`PTR` + `SRV` + `TXT` + `A`)
/// so iOS Screen Mirroring and macOS AirPlay discover this receiver on LAN.
/// Pass `ttl = 0` to emit an RFC 6762 goodbye packet (omitting shared DNS-SD enum).
pub fn encode_airplay_announcement(
    device_name: &str,
    hostname: &str,
    ip: Ipv4Addr,
    port: u16,
    ttl: u32,
) -> Result<Vec<u8>, String> {
    encode_airplay_announcement_with_pk(device_name, hostname, ip, port, ttl, None)
}

/// Optional overrides for AirPlay / RAOP Bonjour TXT advertisement records.
#[derive(Debug, Clone, Copy, Default)]
pub struct AirPlayTxtOptions<'a> {
    pub pk_hex: Option<&'a str>,
    pub require_pin: bool,
    pub features_override: Option<&'a str>,
    pub device_mac_override: Option<&'a str>,
}

/// Same as [`encode_airplay_announcement`] with an optional 64-hex-char Ed25519
/// `pk` matching the live receiver's `GET /info` public key.
pub fn encode_airplay_announcement_with_pk(
    device_name: &str,
    hostname: &str,
    ip: Ipv4Addr,
    port: u16,
    ttl: u32,
    pk_hex: Option<&str>,
) -> Result<Vec<u8>, String> {
    encode_airplay_announcement_with_options(
        device_name,
        hostname,
        ip,
        port,
        ttl,
        AirPlayTxtOptions {
            pk_hex,
            ..Default::default()
        },
    )
}

/// Same as [`encode_airplay_announcement_with_pk`] with explicit TXT options
/// (`pw=true` when `require_pin` is set and optional live `features` bitmask).
pub fn encode_airplay_announcement_with_options(
    device_name: &str,
    hostname: &str,
    ip: Ipv4Addr,
    port: u16,
    ttl: u32,
    opts: AirPlayTxtOptions<'_>,
) -> Result<Vec<u8>, String> {
    let clean_name = sanitize_mdns_label(device_name, 63);
    let label = if clean_name.is_empty() {
        "RenkuOS"
    } else {
        clean_name.as_str()
    };
    let instance = format!("{label}.{SERVICE_AIRPLAY}");
    let (mac_colon, _) = opts
        .device_mac_override
        .and_then(parse_valid_mac_override)
        .unwrap_or_else(|| device_mac_hex(ip));
    let deviceid_kv = format!("deviceid={mac_colon}");
    let features = opts
        .features_override
        .filter(|s| valid_features_str(s))
        .unwrap_or(AIRPLAY_FEATURES);
    let features_kv = format!("features={features}");
    let pi_kv = format!("pi={AIRPLAY_PI_UUID}");
    let pk = opts
        .pk_hex
        .filter(|s| valid_pk_hex(s))
        .unwrap_or(DEFAULT_AIRPLAY_PK_HEX);
    let pk_kv = format!("pk={pk}");
    let pw_kv = if opts.require_pin { "pw=true" } else { "pw=false" };
    // Exact AirPlay Video/Screen-Mirroring/Audio TXT keys required by iOS
    let txt_entries = [
        deviceid_kv.as_str(),
        features_kv.as_str(),
        "flags=0x4",
        pw_kv,
        "model=AppleTV3,2",
        pk_kv.as_str(),
        pi_kv.as_str(),
        "srcvers=220.68",
        "vv=2",
    ];

    let include_enum = ttl > 0;
    let ancount: u8 = if include_enum { 5 } else { 4 };
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, ancount, 0, 0, 0, 0]);
    if include_enum {
        push_ptr_rr(&mut buf, SERVICE_DNSSD_ENUM, SERVICE_AIRPLAY, ttl)?;
    }
    push_ptr_rr(&mut buf, SERVICE_AIRPLAY, &instance, ttl)?;
    push_srv_rr(&mut buf, &instance, port, hostname, ttl)?;
    push_txt_rr(&mut buf, &instance, &txt_entries, ttl)?;
    push_a_rr(&mut buf, hostname, ip, ttl)?;
    Ok(buf)
}

/// Encodes a complete `_raop._tcp.local` (AirPlay Audio) Bonjour mDNS response
/// (`PTR` + `SRV` + `TXT` + `A`) so iOS Control Center audio picker also lists this receiver.
pub fn encode_raop_announcement(
    device_name: &str,
    hostname: &str,
    ip: Ipv4Addr,
    port: u16,
    ttl: u32,
) -> Result<Vec<u8>, String> {
    encode_raop_announcement_with_pk(device_name, hostname, ip, port, ttl, None)
}

/// Same as [`encode_raop_announcement`] with an optional 64-hex-char Ed25519 `pk`.
pub fn encode_raop_announcement_with_pk(
    device_name: &str,
    hostname: &str,
    ip: Ipv4Addr,
    port: u16,
    ttl: u32,
    pk_hex: Option<&str>,
) -> Result<Vec<u8>, String> {
    encode_raop_announcement_with_options(
        device_name,
        hostname,
        ip,
        port,
        ttl,
        AirPlayTxtOptions {
            pk_hex,
            ..Default::default()
        },
    )
}

/// Same as [`encode_raop_announcement_with_pk`] with explicit TXT options
/// (`pw=true` + `sf=0x84` when `require_pin` is set and optional live `features`).
pub fn encode_raop_announcement_with_options(
    device_name: &str,
    hostname: &str,
    ip: Ipv4Addr,
    port: u16,
    ttl: u32,
    opts: AirPlayTxtOptions<'_>,
) -> Result<Vec<u8>, String> {
    // 13-byte `<12-hex>@` prefix leaves 50 UTF-8 bytes for the RFC 1035 63-byte label cap.
    let clean_name = sanitize_mdns_label(device_name, 50);
    let label = if clean_name.is_empty() {
        "RenkuOS"
    } else {
        clean_name.as_str()
    };
    let (_, mac_compact) = opts
        .device_mac_override
        .and_then(parse_valid_mac_override)
        .unwrap_or_else(|| device_mac_hex(ip));
    let instance = format!("{mac_compact}@{label}.{SERVICE_RAOP}");
    let features = opts
        .features_override
        .filter(|s| valid_features_str(s))
        .unwrap_or(AIRPLAY_FEATURES);
    let ft_kv = format!("ft={features}");
    let pk = opts
        .pk_hex
        .filter(|s| valid_pk_hex(s))
        .unwrap_or(DEFAULT_AIRPLAY_PK_HEX);
    let pk_kv = format!("pk={pk}");
    let pw_kv = if opts.require_pin { "pw=true" } else { "pw=false" };
    let sf_kv = if opts.require_pin { "sf=0x84" } else { "sf=0x4" };
    let txt_entries = [
        "ch=2",
        "cn=0,1,2,3",
        "da=true",
        "et=0,3,5",
        "vv=2",
        ft_kv.as_str(),
        "am=AppleTV3,2",
        "md=0,1,2",
        "rhd=5.6.0.0",
        pw_kv,
        "sr=44100",
        "ss=16",
        "sv=false",
        "tp=UDP",
        "txtvers=1",
        sf_kv,
        "vs=220.68",
        "vn=65537",
        pk_kv.as_str(),
    ];

    let include_enum = ttl > 0;
    let ancount: u8 = if include_enum { 5 } else { 4 };
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, ancount, 0, 0, 0, 0]);
    if include_enum {
        push_ptr_rr(&mut buf, SERVICE_DNSSD_ENUM, SERVICE_RAOP, ttl)?;
    }
    push_ptr_rr(&mut buf, SERVICE_RAOP, &instance, ttl)?;
    push_srv_rr(&mut buf, &instance, port, hostname, ttl)?;
    push_txt_rr(&mut buf, &instance, &txt_entries, ttl)?;
    push_a_rr(&mut buf, hostname, ip, ttl)?;
    Ok(buf)
}

/// Returns `true` if `packet` is an mDNS query asking for AirPlay, RAOP,
/// DNS-SD service enumeration, or our local `hostname`.
pub fn query_matches_airplay(packet: &[u8], hostname: &str) -> bool {
    if packet.len() < 12 || packet.len() > MAX_MDNS_PACKET_BYTES {
        return false;
    }
    // Must be a Query (QR bit == 0)
    if (packet[2] & 0x80) != 0 {
        return false;
    }
    let host_lower = hostname.trim_end_matches('.').to_ascii_lowercase();
    let qdcount = (u16::from_be_bytes([packet[4], packet[5]]) as usize).min(16);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Ok((qname, next)) = decode_dns_name(packet, pos) else {
            return false;
        };
        let Some(after) = next.checked_add(4) else {
            return false;
        };
        if after > packet.len() {
            return false;
        }
        let lower = qname.trim_end_matches('.').to_ascii_lowercase();
        let matches_svc = |svc: &str| {
            lower == svc
                || lower
                    .strip_suffix(svc)
                    .is_some_and(|p| p.ends_with('.'))
        };
        if matches_svc(SERVICE_AIRPLAY)
            || matches_svc(SERVICE_RAOP)
            || lower == SERVICE_DNSSD_ENUM
            || lower == host_lower
        {
            return true;
        }
        pos = after;
    }
    false
}

pub fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let start_len = out.len();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            out.truncate(start_len);
            return Err(format!("invalid DNS label: {label:?}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len().saturating_sub(start_len) > MAX_DNS_NAME_BYTES {
        out.truncate(start_len);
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
        if total_bytes.saturating_add(1) > MAX_DNS_NAME_BYTES {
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

/// Converts raw mDNS instance names into clean human-readable labels:
/// - Strips AirPlay RAOP MAC prefixes (`56E1045EA282@Bureau` -> `Bureau`)
/// - Strips trailing 16–32 char hex UUID suffixes (`Google-Nest-Hub-662d4d71...` -> `Google Nest Hub`)
/// - Replaces hyphens with spaces when a UUID suffix was stripped.
pub fn clean_instance_name(raw: &str) -> String {
    // Strip RAOP `<HEX_MAC>@<Name>` prefix before truncating
    let without_mac = match raw.trim().split_once('@') {
        Some((prefix, rest))
            if !rest.is_empty()
                && prefix.len() >= 8
                && prefix.len() <= 16
                && prefix.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            rest.trim()
        }
        _ => raw.trim(),
    };
    // Strip trailing `-<16..36 hex chars>` (e.g. Google Cast UUIDs) before truncating
    let stripped = if let Some((head, tail)) = without_mac.rsplit_once('-')
        && tail.len() >= 16
        && tail.len() <= 36
        && tail.bytes().all(|b| b.is_ascii_hexdigit())
        && !head.is_empty()
    {
        head.replace('-', " ")
    } else {
        without_mac.to_string()
    };
    sanitize_display_name(stripped.trim())
}

/// Parses DNS TXT record rdata (`<len><key=value>...`) and extracts `fn` (friendly name)
/// and `md` (model) when present.
#[cfg(test)]
fn parse_txt_friendly_and_model(rdata: &[u8]) -> (Option<String>, Option<String>) {
    let mut friendly = None;
    let mut model = None;
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = usize::from(rdata[pos]);
        pos += 1;
        if pos + len > rdata.len() {
            break;
        }
        if let Ok(entry) = std::str::from_utf8(&rdata[pos..pos + len]) {
            if let Some(v) = entry.strip_prefix("fn=") {
                let s = sanitize_display_name(v.trim());
                if !s.is_empty() {
                    friendly = Some(s);
                }
            } else if let Some(v) = entry.strip_prefix("md=") {
                let s = sanitize_display_name(v.trim());
                if !s.is_empty() {
                    model = Some(s);
                }
            }
        }
        pos += len;
    }
    (friendly, model)
}

/// Deduplicates discovered devices sharing the same LAN IPv4 address and
/// protocol family (`AirPlay`/`RaopAudio` merge into `AirPlay`, while
/// `GoogleCast` stays distinct on dual-protocol TVs).
pub fn deduplicate_devices(devices: Vec<DiscoveredDevice>) -> Vec<DiscoveredDevice> {
    let family = |p: CastProtocol| match p {
        CastProtocol::AirPlay | CastProtocol::RaopAudio => 0u8,
        CastProtocol::GoogleCast => 1u8,
    };
    let mut out: Vec<DiscoveredDevice> = Vec::with_capacity(devices.len());
    for dev in devices {
        if let Some(existing) = out
            .iter_mut()
            .find(|d| d.ip == dev.ip && family(d.protocol) == family(dev.protocol))
        {
            if existing.protocol == CastProtocol::RaopAudio && dev.protocol == CastProtocol::AirPlay
            {
                *existing = dev;
            }
        } else {
            out.push(dev);
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

/// Builds a `renku_mdns::wire::ServiceRegistration` for `_airplay._tcp.local` so
/// `renku-cast` can advertise via the shared `renku-mdnsd` daemon without competing
/// for UDP port 5353.
pub fn build_airplay_registration(
    device_name: &str,
    hostname: &str,
    ip: Ipv4Addr,
    port: u16,
    ttl: u32,
    opts: AirPlayTxtOptions<'_>,
) -> ServiceRegistration {
    let clean_name = sanitize_mdns_label(device_name, 63);
    let label = if clean_name.is_empty() {
        "RenkuOS".to_string()
    } else {
        clean_name
    };
    let (mac_colon, _) = opts
        .device_mac_override
        .and_then(parse_valid_mac_override)
        .unwrap_or_else(|| device_mac_hex(ip));
    let features = opts
        .features_override
        .filter(|s| valid_features_str(s))
        .unwrap_or(AIRPLAY_FEATURES);
    let pk = opts
        .pk_hex
        .filter(|s| valid_pk_hex(s))
        .unwrap_or(DEFAULT_AIRPLAY_PK_HEX);
    let pw = if opts.require_pin { "pw=true" } else { "pw=false" };
    ServiceRegistration {
        instance_label: label,
        service_type: SERVICE_AIRPLAY.into(),
        subtypes: Vec::new(),
        hostname: hostname.to_string(),
        ip,
        port,
        txt: vec![
            format!("deviceid={mac_colon}"),
            format!("features={features}"),
            "flags=0x4".into(),
            pw.into(),
            "model=AppleTV3,2".into(),
            format!("pk={pk}"),
            format!("pi={AIRPLAY_PI_UUID}"),
            "srcvers=220.68".into(),
            "vv=2".into(),
        ],
        ttl,
    }
}

/// Builds a `renku_mdns::wire::ServiceRegistration` for `_raop._tcp.local`.
pub fn build_raop_registration(
    device_name: &str,
    hostname: &str,
    ip: Ipv4Addr,
    port: u16,
    ttl: u32,
    opts: AirPlayTxtOptions<'_>,
) -> ServiceRegistration {
    let clean_name = sanitize_mdns_label(device_name, 50);
    let label = if clean_name.is_empty() {
        "RenkuOS"
    } else {
        clean_name.as_str()
    };
    let (_, mac_compact) = opts
        .device_mac_override
        .and_then(parse_valid_mac_override)
        .unwrap_or_else(|| device_mac_hex(ip));
    let features = opts
        .features_override
        .filter(|s| valid_features_str(s))
        .unwrap_or(AIRPLAY_FEATURES);
    let pk = opts
        .pk_hex
        .filter(|s| valid_pk_hex(s))
        .unwrap_or(DEFAULT_AIRPLAY_PK_HEX);
    let pw = if opts.require_pin { "pw=true" } else { "pw=false" };
    let sf = if opts.require_pin { "sf=0x84" } else { "sf=0x4" };
    ServiceRegistration {
        instance_label: format!("{mac_compact}@{label}"),
        service_type: SERVICE_RAOP.into(),
        subtypes: Vec::new(),
        hostname: hostname.to_string(),
        ip,
        port,
        txt: vec![
            "ch=2".into(),
            "cn=0,1,2,3".into(),
            "da=true".into(),
            "et=0,3,5".into(),
            "vv=2".into(),
            format!("ft={features}"),
            "am=AppleTV3,2".into(),
            "md=0,1,2".into(),
            "rhd=5.6.0.0".into(),
            pw.into(),
            "sr=44100".into(),
            "ss=16".into(),
            "sv=false".into(),
            "tp=UDP".into(),
            "txtvers=1".into(),
            sf.into(),
            "vs=220.68".into(),
            "vn=65537".into(),
            format!("pk={pk}"),
        ],
        ttl,
    }
}

/// Converts a shared `renku_mdns::cache::ResolvedService` into a Cast `DiscoveredDevice`.
pub fn resolved_service_to_cast_device(svc: &ResolvedService) -> Option<DiscoveredDevice> {
    let ip = svc.ip?;
    if !is_lan_ipv4(ip) {
        return None;
    }
    let protocol = if svc.service_type.contains("_googlecast") {
        CastProtocol::GoogleCast
    } else if svc.service_type.contains("_raop") {
        CastProtocol::RaopAudio
    } else if svc.service_type.contains("_airplay") {
        CastProtocol::AirPlay
    } else {
        return None;
    };
    let raw_label = svc
        .instance_name
        .split('.')
        .next()
        .unwrap_or("Cast Device");
    let cleaned = clean_instance_name(raw_label);
    let txt_fn = svc
        .txt
        .get("fn")
        .and_then(|v| v.as_deref())
        .map(sanitize_display_name)
        .filter(|s| !s.is_empty());
    let txt_md = svc
        .txt
        .get("md")
        .and_then(|v| v.as_deref())
        .map(sanitize_display_name)
        .filter(|s| !s.is_empty());
    let name = txt_fn
        .or_else(|| (!cleaned.is_empty()).then_some(cleaned))
        .unwrap_or_else(|| "Cast Device".into());
    let model = txt_md.unwrap_or_else(|| protocol.label().to_string());
    let port = if svc.port != 0 {
        svc.port
    } else {
        match protocol {
            CastProtocol::GoogleCast => 8009,
            CastProtocol::AirPlay | CastProtocol::RaopAudio => 7000,
        }
    };
    Some(DiscoveredDevice {
        name,
        host: sanitize_display_name(&svc.instance_name),
        ip,
        port,
        protocol,
        model,
    })
}

/// Perform a bounded mDNS discovery burst via the shared `renku-mdnsd` daemon,
/// falling back to a direct ephemeral UDP browse when `renku-mdnsd` is not running.
pub fn discover_lan_devices(total_budget: Duration) -> Vec<DiscoveredDevice> {
    let budget = total_budget.min(Duration::from_millis(600));
    let services = [SERVICE_AIRPLAY, SERVICE_RAOP, SERVICE_GOOGLECAST];
    let client = MdnsClient::default();

    let resolved: Vec<ResolvedService> = if client.ping().is_ok() {
        let per_svc = (budget / 3).max(Duration::from_millis(40));
        let mut all = Vec::new();
        for svc in services {
            if let Ok(mut list) = client.browse(svc, per_svc) {
                all.append(&mut list);
            }
        }
        all
    } else {
        browse_direct(&services, budget)
    };

    let found: Vec<DiscoveredDevice> = resolved
        .iter()
        .filter_map(resolved_service_to_cast_device)
        .collect();
    deduplicate_devices(found)
}

#[cfg(test)]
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

    let mut found_ptr: Option<(CastProtocol, String, String)> = None;
    let mut txt_friendly: Option<String> = None;
    let mut txt_model: Option<String> = None;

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
            && found_ptr.is_none()
            && let Ok((target, ptr_end)) = decode_dns_name(packet, rdata_start)
            && ptr_end <= rdata_end
        {
            let protocol = if name.contains("_googlecast") {
                Some(CastProtocol::GoogleCast)
            } else if name.contains("_raop") {
                Some(CastProtocol::RaopAudio)
            } else if name.contains("_airplay") {
                Some(CastProtocol::AirPlay)
            } else {
                None
            };
            if let Some(proto) = protocol {
                let raw_name = target.split('.').next().unwrap_or("Cast Device");
                let cleaned = clean_instance_name(raw_name);
                let host = sanitize_display_name(&target);
                found_ptr = Some((proto, cleaned, host));
            }
        } else if rtype == 16 && rdlen > 0 {
            let matches_target = found_ptr
                .as_ref()
                .is_none_or(|(_, _, host)| host.eq_ignore_ascii_case(&name));
            if matches_target {
                let (fn_name, md_name) =
                    parse_txt_friendly_and_model(&packet[rdata_start..rdata_end]);
                if fn_name.is_some() {
                    txt_friendly = fn_name;
                }
                if md_name.is_some() {
                    txt_model = md_name;
                }
            }
        }
        pos = rdata_end;
    }

    let (protocol, cleaned, host) = found_ptr?;
    let port = match protocol {
        CastProtocol::GoogleCast => 8009,
        CastProtocol::AirPlay | CastProtocol::RaopAudio => 7000,
    };
    let display_name = txt_friendly
        .or_else(|| (!cleaned.is_empty()).then_some(cleaned))
        .unwrap_or_else(|| "Cast Device".into());
    let model = txt_model.unwrap_or_else(|| protocol.label().to_string());
    Some(DiscoveredDevice {
        name: display_name,
        host,
        ip: sender_ip,
        port,
        protocol,
        model,
    })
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

    #[test]
    fn cleans_raw_mdns_instance_names_and_txt_records() {
        assert_eq!(
            clean_instance_name("Google-Nest-Hub-662d4d7123fb7cc320b49a520bf66fdd"),
            "Google Nest Hub"
        );
        assert_eq!(clean_instance_name("56E1045EA282@Bureau"), "Bureau");
        assert_eq!(clean_instance_name("ltouati-mac"), "ltouati-mac");

        // TXT record: fn=Kitchen Display, md=Google Nest Hub Max
        let mut rdata = Vec::new();
        for s in ["fn=Kitchen Display", "md=Google Nest Hub Max"] {
            rdata.push(s.len() as u8);
            rdata.extend_from_slice(s.as_bytes());
        }
        let (fn_name, md_name) = parse_txt_friendly_and_model(&rdata);
        assert_eq!(fn_name.as_deref(), Some("Kitchen Display"));
        assert_eq!(md_name.as_deref(), Some("Google Nest Hub Max"));
    }

    #[test]
    fn deduplicates_airplay_and_raop_on_same_ip() {
        let ip = Ipv4Addr::new(192, 168, 86, 47);
        let raop = DiscoveredDevice {
            name: "Bureau".into(),
            host: "56E1045EA282@Bureau._raop._tcp.local".into(),
            ip,
            port: 7000,
            protocol: CastProtocol::RaopAudio,
            model: "AirPlay Audio".into(),
        };
        let airplay = DiscoveredDevice {
            name: "Bureau".into(),
            host: "Bureau._airplay._tcp.local".into(),
            ip,
            port: 7000,
            protocol: CastProtocol::AirPlay,
            model: "AirPlay".into(),
        };
        let out = deduplicate_devices(vec![raop, airplay]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].protocol, CastProtocol::AirPlay);
        assert_eq!(out[0].name, "Bureau");
    }

    #[test]
    fn encodes_full_airplay_and_raop_bonjour_announcements_and_matches_queries() {
        let ip = Ipv4Addr::new(192, 168, 86, 33);
        let airplay_pkt = encode_airplay_announcement("RenkuOS", "renkuos.local", ip, 7000, 120)
            .unwrap();
        let parsed = parse_mdns_response(&airplay_pkt, ip).expect("parse airplay announcement");
        assert_eq!(parsed.protocol, CastProtocol::AirPlay);
        assert_eq!(parsed.name, "RenkuOS");
        assert_eq!(parsed.port, 7000);
        assert!(airplay_pkt.windows(9).any(|w| w == b"deviceid="));
        assert!(airplay_pkt.windows(9).any(|w| w == b"features="));
        assert!(airplay_pkt.windows(8).any(|w| w == b"srcvers="));

        let raop_pkt = encode_raop_announcement("RenkuOS", "renkuos.local", ip, 7000, 120).unwrap();
        let parsed_raop = parse_mdns_response(&raop_pkt, ip).expect("parse raop announcement");
        assert_eq!(parsed_raop.protocol, CastProtocol::RaopAudio);
        assert_eq!(parsed_raop.name, "RenkuOS");

        let q_airplay = encode_ptr_query(SERVICE_AIRPLAY).unwrap();
        assert!(query_matches_airplay(&q_airplay, "renkuos.local"));
        let q_other = encode_ptr_query("_ipp._tcp.local").unwrap();
        assert!(!query_matches_airplay(&q_other, "renkuos.local"));
        // Responses must never be treated as queries
        assert!(!query_matches_airplay(&airplay_pkt, "renkuos.local"));

        // AskFirst PIN mode advertises pw=true and sf=0x84
        let pin_opts = AirPlayTxtOptions {
            require_pin: true,
            ..Default::default()
        };
        let pin_ap = encode_airplay_announcement_with_options(
            "RenkuOS",
            "renkuos.local",
            ip,
            7000,
            120,
            pin_opts,
        )
        .unwrap();
        assert!(pin_ap.windows(7).any(|w| w == b"pw=true"));
        let pin_raop = encode_raop_announcement_with_options(
            "RenkuOS",
            "renkuos.local",
            ip,
            7000,
            120,
            pin_opts,
        )
        .unwrap();
        assert!(pin_raop.windows(7).any(|w| w == b"pw=true"));
        assert!(pin_raop.windows(7).any(|w| w == b"sf=0x84"));
    }

    #[test]
    fn validates_txt_overrides_and_rolls_back_encode_dns_name_on_error() {
        let ip = Ipv4Addr::new(192, 168, 86, 33);
        // Invalid pk_hex / features_override / mac_override fall back cleanly to safe defaults
        let bad_opts = AirPlayTxtOptions {
            pk_hex: Some("not-a-valid-hex-key\r\n"),
            require_pin: false,
            features_override: Some("0xBAD;injected=1"),
            device_mac_override: Some("ZZ:ZZ:ZZ:ZZ:ZZ:ZZ"),
        };
        let pkt = encode_airplay_announcement_with_options(
            "RenkuOS",
            "renkuos.local",
            ip,
            7000,
            120,
            bad_opts,
        )
        .unwrap();
        let expected_pk = format!("pk={DEFAULT_AIRPLAY_PK_HEX}");
        let expected_ft = format!("features={AIRPLAY_FEATURES}");
        assert!(pkt.windows(expected_pk.len()).any(|w| w == expected_pk.as_bytes()));
        assert!(pkt.windows(expected_ft.len()).any(|w| w == expected_ft.as_bytes()));
        assert!(pkt.windows(17).any(|w| w == b"52:45:C0:A8:56:21"));

        // Valid MAC override propagates to both _airplay and _raop
        let good_opts = AirPlayTxtOptions {
            device_mac_override: Some("aa:bb:cc:dd:ee:ff"),
            ..Default::default()
        };
        let ap_mac = encode_airplay_announcement_with_options(
            "RenkuOS",
            "renkuos.local",
            ip,
            7000,
            120,
            good_opts,
        )
        .unwrap();
        assert!(ap_mac.windows(17).any(|w| w == b"AA:BB:CC:DD:EE:FF"));
        let raop_mac = encode_raop_announcement_with_options(
            "RenkuOS",
            "renkuos.local",
            ip,
            7000,
            120,
            good_opts,
        )
        .unwrap();
        assert!(raop_mac.windows(13).any(|w| w == b"AABBCCDDEEFF@"));

        // encode_dns_name must roll back buffer on error
        let mut buf = vec![0xDE, 0xAD];
        assert!(encode_dns_name("ok..bad", &mut buf).is_err());
        assert_eq!(buf, vec![0xDE, 0xAD]);
    }

    #[test]
    fn converts_shared_renku_mdns_resolved_service_and_builds_registrations() {
        let ip = Ipv4Addr::new(192, 168, 86, 44);
        let reg = build_airplay_registration(
            "RenkuOS",
            "renkuos.local",
            ip,
            7000,
            120,
            AirPlayTxtOptions::default(),
        );
        assert_eq!(reg.full_instance_name(), "RenkuOS._airplay._tcp.local");
        assert_eq!(reg.port, 7000);

        let raop = build_raop_registration(
            "RenkuOS",
            "renkuos.local",
            ip,
            7000,
            120,
            AirPlayTxtOptions {
                require_pin: true,
                ..Default::default()
            },
        );
        assert!(raop.txt.iter().any(|t| t == "pw=true"));
        assert!(raop.txt.iter().any(|t| t == "sf=0x84"));

        let mut txt = std::collections::BTreeMap::new();
        txt.insert("fn".into(), Some("Living Room TV".into()));
        txt.insert("md".into(), Some("Chromecast".into()));
        let svc = ResolvedService {
            instance_name: "Chromecast-1234567890abcdef1234567890abcdef._googlecast._tcp.local"
                .into(),
            service_type: SERVICE_GOOGLECAST.into(),
            subtypes: vec![],
            hostname: "chromecast.local".into(),
            ip: Some(ip),
            ipv6: None,
            port: 8009,
            txt,
        };
        let dev = resolved_service_to_cast_device(&svc).expect("convert cast device");
        assert_eq!(dev.protocol, CastProtocol::GoogleCast);
        assert_eq!(dev.name, "Living Room TV");
        assert_eq!(dev.model, "Chromecast");
        assert_eq!(dev.port, 8009);
    }
}
