// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust AirPlay 2 RTSP client with HAP Transient Pairing (`X-Apple-HKP: 3`)
//! and encrypted ChaCha20-Poly1305 control channel.

#![forbid(unsafe_code)]

use crate::airplay::RtspRequest;
use crate::hap::{
    HAP_FLAG_TRANSIENT, HapCipher, TLV_ERROR, TLV_FLAGS, TLV_METHOD, TLV_PROOF, TLV_PUBLIC_KEY,
    TLV_RETRY_DELAY, TLV_SALT, TLV_STATE, csprng_bytes, srp_client_step, tlv8_decode, tlv8_encode,
    tlv8_find, verify_srp_server_proof,
};
use crate::receiver::is_lan_ipv4;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const PENDING_HAP_TTL: Duration = Duration::from_secs(90);
const MAX_RTSP_RESP_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct RtspResponse {
    pub status_code: u16,
    pub status_line: String,
    pub body: Vec<u8>,
}

pub struct AirPlayClient {
    stream: TcpStream,
    cseq: u32,
    cipher: Option<HapCipher>,
    read_buf: Vec<u8>,
    session_id: String,
    photo_seq: u32,
    pub peer_ip: Ipv4Addr,
    pub peer_port: u16,
}

fn generate_uuid_v4() -> String {
    let b: [u8; 16] = csprng_bytes().unwrap_or([0x52; 16]);
    let b6 = (b[6] & 0x0F) | 0x40;
    let b8 = (b[8] & 0x3F) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b6, b[7], b8, b[9], b[10], b[11], b[12], b[13], b[14],
        b[15]
    )
}

/// Open AirPlay 2 HAP Pair-Setup session after M1→M2, held alive while the user
/// reads the 4-digit PIN displayed on the Apple TV screen so M3 completes on the
/// exact same TCP session and SRP salt/key pair.
pub struct PendingHapPairing {
    client: AirPlayClient,
    salt: Vec<u8>,
    server_b: Vec<u8>,
    created_at: Instant,
}

impl PendingHapPairing {
    /// Completes HAP Pair-Setup M3→M4 using the user-entered 4-digit `pin` and
    /// upgrades the connection to an encrypted `HapCipher` RTSP channel.
    pub fn finish_with_pin(mut self, pin: &str) -> Result<AirPlayClient, String> {
        if self.created_at.elapsed() > PENDING_HAP_TTL {
            return Err("AirPlay PIN session expired".into());
        }
        let priv_a: [u8; 32] = csprng_bytes()?;
        let effective_pin = if pin.is_empty() { "3939" } else { pin };
        let srp = srp_client_step(
            &self.salt,
            &self.server_b,
            "Pair-Setup",
            effective_pin,
            &priv_a,
        )?;

        // M3: State=3, PublicKey=A, Proof=M1
        let m3_body = tlv8_encode(&[
            (TLV_STATE, &[0x03]),
            (TLV_PUBLIC_KEY, &srp.public_a),
            (TLV_PROOF, &srp.proof_m1),
        ]);
        let m4 = self.client.send_raw_rtsp(
            "POST",
            "/pair-setup",
            &[
                ("Content-Type", "application/octet-stream"),
                ("X-Apple-HKP", "3"),
            ],
            &m3_body,
        )?;
        if m4.status_code != 200 {
            return Err(format!("AirPlay /pair-setup M3 failed: {}", m4.status_line));
        }
        let m4_tlv = tlv8_decode(&m4.body)?;
        if let Some(err_msg) = format_hap_tlv_error("M4", &m4_tlv) {
            return Err(err_msg);
        }
        if tlv8_find(&m4_tlv, TLV_STATE) != Some(&[0x04][..]) {
            return Err("AirPlay M4 returned unexpected TLV state".into());
        }
        let server_m2 =
            tlv8_find(&m4_tlv, TLV_PROOF).ok_or("AirPlay M4 missing server proof M2")?;
        if !verify_srp_server_proof(&srp.expected_m2, server_m2) {
            return Err("AirPlay M4 server proof verification failed".into());
        }

        self.client.cipher = Some(HapCipher::from_srp_session_key(&srp.session_key)?);
        Ok(self.client)
    }
}

impl AirPlayClient {
    /// Returns `true` when AirPlay `GET /info` `statusFlags` advertises an
    /// on-screen PIN, password, or one-time pairing requirement:
    /// - `0x0008`: PINRequired
    /// - `0x0080`: PasswordRequired
    /// - `0x0200`: OneTimePairingRequired (modern Apple TV / tvOS)
    pub fn status_flags_require_pin(flags: u64) -> bool {
        (flags & (0x0008 | 0x0080 | 0x0200)) != 0
    }

    /// Probes `GET /info` and returns `true` if the target advertises PIN /
    /// one-time pairing so senders can open the PIN dialog cleanly on the first
    /// `M1→M2` exchange without triggering Apple TV's `HAP error [03]` backoff.
    pub fn info_requires_pin(ip: Ipv4Addr, port: u16) -> bool {
        let Ok(resp) = Self::probe_info(ip, port) else {
            return false;
        };
        if resp.status_code != 200 {
            return false;
        }
        let Ok(plist::Value::Dictionary(dict)) = plist::from_bytes(&resp.body) else {
            return false;
        };
        dict.get("statusFlags")
            .and_then(|v| v.as_unsigned_integer())
            .is_some_and(Self::status_flags_require_pin)
    }

    /// Probes `GET /info RTSP/1.0` on a LAN AirPlay receiver.
    pub fn probe_info(ip: Ipv4Addr, port: u16) -> Result<RtspResponse, String> {
        Self::probe_info_with_timeout(ip, port, CONNECT_TIMEOUT)
    }

    /// Probes `GET /info RTSP/1.0` on a LAN AirPlay receiver with an explicit
    /// connect and I/O timeout budget (e.g. fast loopback probing).
    pub fn probe_info_with_timeout(
        ip: Ipv4Addr,
        port: u16,
        timeout: Duration,
    ) -> Result<RtspResponse, String> {
        if !is_lan_ipv4(ip) {
            return Err("refused: target IP is not on a private LAN".into());
        }
        let mut stream = connect_tcp_with_timeout(ip, port, timeout)?;
        let req = "GET /info RTSP/1.0\r\nCSeq: 1\r\nX-Apple-ProtocolVersion: 1\r\nUser-Agent: AirPlay/320.20\r\n\r\n";
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("RTSP /info write failed: {e}"))?;
        let mut buf = Vec::with_capacity(1024);
        read_rtsp_response_with_timeout(&mut stream, &mut buf, timeout)
    }

    /// Starts HAP Transient Pairing (M1→M2) and holds the TCP session open so an
    /// Apple TV displaying a 4-digit on-screen PIN keeps that exact PIN active
    /// until [`PendingHapPairing::finish_with_pin`] sends M3.
    pub fn begin_hap_pin_pairing(ip: Ipv4Addr, port: u16) -> Result<PendingHapPairing, String> {
        if !is_lan_ipv4(ip) {
            return Err("refused: target IP is not on a private LAN".into());
        }
        let mut client = Self {
            stream: connect_tcp(ip, port)?,
            cseq: 0,
            cipher: None,
            read_buf: Vec::with_capacity(1024),
            session_id: generate_uuid_v4(),
            photo_seq: 0,
            peer_ip: ip,
            peer_port: port,
        };

        // M1: Method=0 (Pair-Setup), State=1, Flags=Transient (0x10)
        let flags_le = HAP_FLAG_TRANSIENT.to_le_bytes();
        let m1_body = tlv8_encode(&[
            (TLV_METHOD, &[0x00]),
            (TLV_STATE, &[0x01]),
            (TLV_FLAGS, &flags_le),
        ]);
        let m2 = client.send_raw_rtsp(
            "POST",
            "/pair-setup",
            &[
                ("Content-Type", "application/octet-stream"),
                ("X-Apple-HKP", "3"),
            ],
            &m1_body,
        )?;
        if m2.status_code == 403 {
            return Err(
                "Receiver refused AirPlay pairing (403 Forbidden). On macOS, set System Settings → AirDrop & Handoff → AirPlay Receiver → Allow AirPlay for: Anyone on the Same Network."
                    .into(),
            );
        }
        if m2.status_code != 200 {
            return Err(format!("AirPlay /pair-setup M1 failed: {}", m2.status_line));
        }

        let m2_tlv = tlv8_decode(&m2.body)?;
        if let Some(err_msg) = format_hap_tlv_error("M2", &m2_tlv) {
            return Err(err_msg);
        }
        if tlv8_find(&m2_tlv, TLV_STATE) != Some(&[0x02][..]) {
            return Err("AirPlay M2 returned unexpected TLV state".into());
        }
        let salt = tlv8_find(&m2_tlv, TLV_SALT)
            .ok_or("AirPlay M2 missing SRP salt")?
            .to_vec();
        let server_b = tlv8_find(&m2_tlv, TLV_PUBLIC_KEY)
            .ok_or("AirPlay M2 missing SRP public key")?
            .to_vec();

        Ok(PendingHapPairing {
            client,
            salt,
            server_b,
            created_at: Instant::now(),
        })
    }

    /// Connects to an AirPlay 2 receiver and performs HAP Transient Pairing
    /// (`X-Apple-HKP: 3`, M1–M4 SRP-6a with PIN `"3939"` or user-supplied PIN),
    /// upgrading the TCP connection to an encrypted `HapCipher` RTSP channel.
    pub fn connect_hap_transient(
        ip: Ipv4Addr,
        port: u16,
        pin: Option<&str>,
    ) -> Result<Self, String> {
        let pending = Self::begin_hap_pin_pairing(ip, port)?;
        let effective_pin = pin.filter(|p| !p.is_empty()).unwrap_or("3939");
        pending.finish_with_pin(effective_pin)
    }

    /// Sends a plain HTTP/1.1 `POST /play` for legacy AirPlay 1 / RenkuCast Receiver targets.
    pub fn send_legacy_play(ip: Ipv4Addr, port: u16, url: &str) -> Result<RtspResponse, String> {
        if !is_lan_ipv4(ip) {
            return Err("refused: target IP is not on a private LAN".into());
        }
        let req = RtspRequest::build_play_request(url, 0.0)?;
        let mut stream = connect_tcp(ip, port)?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("AirPlay /play write failed: {e}"))?;
        let mut buf = Vec::with_capacity(512);
        read_rtsp_response(&mut stream, &mut buf)
    }

    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    pub fn send_options(&mut self) -> Result<RtspResponse, String> {
        self.send_rtsp("OPTIONS", "*", &[], &[])
    }

    pub fn send_play(&mut self, url: &str, start_pos: f32) -> Result<RtspResponse, String> {
        // Validate URL safety via RtspRequest::build_play_request
        let _ = RtspRequest::build_play_request(url, start_pos)?;
        let body = format!("Content-Location: {url}\nStart-Position: {start_pos:.3}\n");
        let sid = self.session_id.clone();
        self.send_http(
            "POST",
            "/play",
            &[
                ("Content-Type", "text/parameters"),
                ("X-Apple-Session-ID", sid.as_str()),
            ],
            body.as_bytes(),
        )
    }

    /// Pushes a raw JPEG frame to an AirPlay receiver (`PUT /photo`), enabling
    /// live desktop frame display without FairPlay/H.264 hardware encoding.
    pub fn send_photo(&mut self, jpeg: &[u8]) -> Result<RtspResponse, String> {
        if jpeg.len() < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 {
            return Err("invalid JPEG payload for AirPlay /photo".into());
        }
        self.photo_seq = self.photo_seq.wrapping_add(1);
        let sid = self.session_id.clone();
        let asset_key = format!("{}-{}", self.session_id, self.photo_seq);
        self.send_http(
            "PUT",
            "/photo",
            &[
                ("Content-Type", "image/jpeg"),
                ("X-Apple-Transition", "None"),
                ("X-Apple-AssetKey", asset_key.as_str()),
                ("X-Apple-Session-ID", sid.as_str()),
            ],
            jpeg,
        )
    }

    pub fn send_stop(&mut self) -> Result<RtspResponse, String> {
        let sid = self.session_id.clone();
        self.send_http(
            "POST",
            "/stop",
            &[("X-Apple-Session-ID", sid.as_str())],
            &[],
        )
    }

    pub fn send_rate(&mut self, playing: bool) -> Result<RtspResponse, String> {
        let uri = if playing {
            "/rate?value=1.000000"
        } else {
            "/rate?value=0.000000"
        };
        let sid = self.session_id.clone();
        self.send_http("POST", uri, &[("X-Apple-Session-ID", sid.as_str())], &[])
    }

    pub fn send_http(
        &mut self,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RtspResponse, String> {
        self.send_wire("HTTP/1.1", method, uri, headers, body)
    }

    pub fn send_rtsp(
        &mut self,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RtspResponse, String> {
        self.send_wire("RTSP/1.0", method, uri, headers, body)
    }

    fn send_wire(
        &mut self,
        protocol: &str,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RtspResponse, String> {
        if let Some(cipher) = self.cipher.as_mut() {
            self.cseq = self.cseq.wrapping_add(1);
            let raw = format_wire(protocol, method, uri, self.cseq, headers, body)?;
            let wire = cipher.encrypt_blocks(&raw)?;
            self.stream
                .write_all(&wire)
                .map_err(|e| format!("encrypted {protocol} write failed: {e}"))?;
            read_encrypted_rtsp_response(&mut self.stream, cipher, &mut self.read_buf)
        } else {
            self.send_raw_wire(protocol, method, uri, headers, body)
        }
    }

    fn send_raw_rtsp(
        &mut self,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RtspResponse, String> {
        self.send_raw_wire("RTSP/1.0", method, uri, headers, body)
    }

    fn send_raw_wire(
        &mut self,
        protocol: &str,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RtspResponse, String> {
        self.cseq = self.cseq.wrapping_add(1);
        let raw = format_wire(protocol, method, uri, self.cseq, headers, body)?;
        self.stream
            .write_all(&raw)
            .map_err(|e| format!("{protocol} write failed: {e}"))?;
        read_rtsp_response(&mut self.stream, &mut self.read_buf)
    }
}

fn format_hap_tlv_error(stage: &str, tlv: &[(u8, Vec<u8>)]) -> Option<String> {
    let err = tlv8_find(tlv, TLV_ERROR)?;
    if let Some(secs) = parse_retry_delay_secs(tlv) {
        Some(format!(
            "AirPlay {stage} returned HAP error {:02x?} (retry after {secs}s)",
            err
        ))
    } else {
        Some(format!("AirPlay {stage} returned HAP error {:02x?}", err))
    }
}

fn parse_retry_delay_secs(tlv: &[(u8, Vec<u8>)]) -> Option<u32> {
    let raw = tlv8_find(tlv, TLV_RETRY_DELAY)?;
    match raw.len() {
        1 => Some(u32::from(raw[0])),
        2 => Some(u32::from(u16::from_le_bytes([raw[0], raw[1]]))),
        4 => Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])),
        _ => None,
    }
}

fn connect_tcp(ip: Ipv4Addr, port: u16) -> Result<TcpStream, String> {
    connect_tcp_with_timeout(ip, port, CONNECT_TIMEOUT)
}

fn connect_tcp_with_timeout(
    ip: Ipv4Addr,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let addr = SocketAddrV4::new(ip, port);
    let stream = TcpStream::connect_timeout(&addr.into(), timeout)
        .map_err(|e| format!("TCP connect {addr} failed: {e}"))?;
    let io_timeout = timeout.max(Duration::from_millis(100));
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));
    Ok(stream)
}

fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn has_ctl_or_space(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7F)
}

fn valid_header_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn format_wire(
    protocol: &str,
    method: &str,
    uri: &str,
    cseq: u32,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Vec<u8>, String> {
    if method.is_empty() || uri.is_empty() || has_ctl_or_space(method) || has_ctl_or_space(uri) {
        return Err("illegal character in RTSP request line".into());
    }
    let mut out = if protocol == "HTTP/1.1" {
        format!("{method} {uri} HTTP/1.1\r\nUser-Agent: MediaControl/1.0\r\n")
    } else {
        format!("{method} {uri} {protocol}\r\nCSeq: {cseq}\r\nUser-Agent: AirPlay/320.20\r\n")
    };
    for (k, v) in headers {
        if !valid_header_name(k) || has_ctl(v) {
            return Err("illegal character in RTSP header".into());
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    Ok(bytes)
}

fn parse_rtsp_response(buf: &[u8]) -> Result<Option<(RtspResponse, usize)>, String> {
    let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let header_str = std::str::from_utf8(&buf[..hdr_end]).map_err(|_| "non-UTF-8 RTSP response")?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or_default().to_string();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed RTSP status line: {status_line}"))?;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("Content-Length")
        {
            let parsed = v
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length")?;
            if let Some(prev) = content_len
                && prev != parsed
            {
                return Err("conflicting duplicate Content-Length headers".into());
            }
            content_len = Some(parsed);
        }
    }
    let total = hdr_end
        .checked_add(4)
        .and_then(|v| v.checked_add(content_len.unwrap_or(0)))
        .ok_or("RTSP Content-Length overflow")?;
    if total > MAX_RTSP_RESP_BYTES {
        return Err("RTSP response exceeds 64 KiB cap".into());
    }
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((
        RtspResponse {
            status_code,
            status_line,
            body: buf[hdr_end + 4..total].to_vec(),
        },
        total,
    )))
}

fn read_exact_until(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    label: &str,
) -> Result<(), String> {
    let mut read_total = 0;
    while read_total < buf.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("{label} timed out"));
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut buf[read_total..]) {
            Ok(0) => return Err(format!("unexpected EOF during {label}")),
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("{label} failed: {e}")),
        }
    }
    Ok(())
}

fn read_rtsp_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<RtspResponse, String> {
    read_rtsp_response_with_timeout(stream, buf, IO_TIMEOUT)
}

fn read_rtsp_response_with_timeout(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<RtspResponse, String> {
    let deadline = Instant::now() + timeout;
    let mut tmp = [0u8; 2048];
    loop {
        if let Some((resp, consumed)) = parse_rtsp_response(buf)? {
            buf.drain(..consumed);
            return Ok(resp);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("RTSP response timed out".into());
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("RTSP read failed: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading RTSP response".into());
        }
        if buf.len().saturating_add(n) > MAX_RTSP_RESP_BYTES {
            return Err("RTSP response exceeds 64 KiB cap".into());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn read_encrypted_rtsp_response(
    stream: &mut TcpStream,
    cipher: &mut HapCipher,
    plain: &mut Vec<u8>,
) -> Result<RtspResponse, String> {
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        if let Some((resp, consumed)) = parse_rtsp_response(plain)? {
            plain.drain(..consumed);
            return Ok(resp);
        }
        if Instant::now() >= deadline {
            return Err("encrypted RTSP response timed out".into());
        }
        let mut len_buf = [0u8; 2];
        read_exact_until(stream, &mut len_buf, deadline, "encrypted RTSP length read")?;
        let block_len = u16::from_le_bytes(len_buf) as usize;
        if block_len == 0 || block_len > crate::hap::HAP_BLOCK_MAX {
            return Err("invalid encrypted RTSP block length".into());
        }
        let mut frame = vec![0u8; 2 + block_len + 16];
        frame[0..2].copy_from_slice(&len_buf);
        read_exact_until(stream, &mut frame[2..], deadline, "encrypted RTSP block read")?;
        let dec = cipher.decrypt_blocks(&frame)?;
        if plain.len().saturating_add(dec.len()) > MAX_RTSP_RESP_BYTES {
            return Err("encrypted RTSP response exceeds 64 KiB cap".into());
        }
        plain.extend_from_slice(&dec);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn rejects_non_lan_target() {
        let err = AirPlayClient::probe_info(Ipv4Addr::new(8, 8, 8, 8), 7000).unwrap_err();
        assert!(err.contains("private LAN"));
    }

    #[test]
    fn probes_mock_rtsp_info_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let resp = b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 4\r\n\r\nINFO";
            s.write_all(resp).unwrap();
        });
        let resp = AirPlayClient::probe_info(Ipv4Addr::LOCALHOST, port).unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body, b"INFO");
        handle.join().unwrap();
    }

    #[test]
    fn two_step_hap_pin_pairing_completes_on_same_session() {
        let mut srv = crate::receiver_server::ReceiverServer::start(
            0,
            crate::receiver::ReceiverMode::AskFirst,
            "TestTV".into(),
        )
        .unwrap();
        srv.set_pin(Some("4829".into()));
        thread::sleep(Duration::from_millis(40));

        // First attempt with default PIN "3939" must fail with auth error [02]
        let err = AirPlayClient::connect_hap_transient(Ipv4Addr::LOCALHOST, srv.port, None)
            .err()
            .expect("expected auth rejection for wrong default PIN");
        assert!(err.contains("HAP error [02]") || err.contains("auth rejected"));

        // Two-step pairing holds M1->M2 open while user reads TV PIN, then finishes M3->M4
        let pending = AirPlayClient::begin_hap_pin_pairing(Ipv4Addr::LOCALHOST, srv.port).unwrap();
        let mut client = pending.finish_with_pin("4829").unwrap();
        let opt = client.send_options().unwrap();
        assert_eq!(opt.status_code, 200);
        srv.shutdown();
    }

    #[test]
    fn detects_airplay_pin_requirement_from_status_flags() {
        // Apple TV Bureau (OneTimePairingRequired = 0x200 in 0x644)
        assert!(AirPlayClient::status_flags_require_pin(0x644));
        // PINRequired (0x08) and PasswordRequired (0x80)
        assert!(AirPlayClient::status_flags_require_pin(0x00C));
        assert!(AirPlayClient::status_flags_require_pin(0x084));
        // Standard open receivers without PIN flags
        assert!(!AirPlayClient::status_flags_require_pin(0x004));
        assert!(!AirPlayClient::status_flags_require_pin(0x044));

        // Parse tvOS kTLVType_RetryDelay (0x08, 2-byte LE 0x032f = 815s)
        let tlv = tlv8_decode(&[0x07, 0x01, 0x03, 0x08, 0x02, 0x2f, 0x03, 0x06, 0x01, 0x02])
            .unwrap();
        assert_eq!(parse_retry_delay_secs(&tlv), Some(815));
        assert_eq!(
            format_hap_tlv_error("M4", &tlv).as_deref(),
            Some("AirPlay M4 returned HAP error [03] (retry after 815s)")
        );
    }

    #[test]
    fn format_wire_rejects_spaces_and_bad_header_names() {
        assert!(format_wire("RTSP/1.0", "GET /evil", "/info", 1, &[], &[]).is_err());
        assert!(format_wire("RTSP/1.0", "GET", "/info HTTP/1.1", 1, &[], &[]).is_err());
        assert!(format_wire("RTSP/1.0", "GET", "/info", 1, &[("Bad:Name", "1")], &[]).is_err());
        assert!(format_wire("RTSP/1.0", "GET", "/info", 1, &[("Bad Name", "1")], &[]).is_err());
        assert!(format_wire("RTSP/1.0", "GET", "/info", 1, &[("X-Test", "ok")], &[]).is_ok());
    }

    #[test]
    fn expired_pending_hap_pairing_fails_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).unwrap();
        let pending = PendingHapPairing {
            client: AirPlayClient {
                stream,
                cseq: 1,
                cipher: None,
                read_buf: Vec::new(),
                session_id: "test".into(),
                photo_seq: 0,
                peer_ip: Ipv4Addr::LOCALHOST,
                peer_port: port,
            },
            salt: vec![1u8; 16],
            server_b: vec![2u8; 384],
            created_at: Instant::now() - Duration::from_secs(120),
        };
        let err = pending.finish_with_pin("1234").err().unwrap();
        assert!(err.contains("expired"));
    }
}
