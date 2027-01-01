// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust AirPlay 2 RTSP/HTTP client with:
//! - Full interactive HAP Pair-Setup (`POST /pair-pin-start` + `X-Apple-Client-Name`
//!   + M1–M6 SRP-6a/Ed25519) for Apple TV / tvOS 27 PIN pairing
//! - HAP Pair-Verify (`POST /pair-verify` M1–M4 X25519/Ed25519) for zero-PIN reconnects
//! - HAP Transient Pairing (`Flags=0x10`, M1–M4) for open PIN-less receivers
//! - Encrypted ChaCha20-Poly1305 control channel

#![forbid(unsafe_code)]

use crate::airplay::RtspRequest;
use crate::hap::{
    HAP_FLAG_TRANSIENT, HapCipher, HapCredentials, PairSetupM5State, PairVerifyClient,
    TLV_ENCRYPTED_DATA, TLV_ERROR, TLV_FLAGS, TLV_METHOD, TLV_PROOF, TLV_PUBLIC_KEY,
    TLV_RETRY_DELAY, TLV_SALT, TLV_STATE, csprng_bytes, srp_client_step, tlv8_decode, tlv8_encode,
    tlv8_find, verify_srp_server_proof,
};
use crate::receiver::is_lan_ipv4;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const PENDING_HAP_TTL: Duration = Duration::from_secs(90);
const MAX_RTSP_RESP_BYTES: usize = 64 * 1024;
const AIRPLAY2_UA: &str = "AirPlay/870.14.1";
pub const DEFAULT_CLIENT_NAME: &str = "RenkuOS";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AirPlayDeviceInfo {
    pub device_id: Option<String>,
    pub status_flags: u64,
}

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
    pair_verify_secret: Option<[u8; 32]>,
    read_buf: Vec<u8>,
    session_id: String,
    photo_seq: u32,
    pub peer_ip: Ipv4Addr,
    pub peer_port: u16,
}

/// Active AirPlay 2 VideoV2 (`type: 130` + `POST /command`) streaming session
/// holding the UDP NTP timing socket and encrypted `EventChannel` responder.
pub struct AirPlay2VideoSession {
    rtsp_uri: String,
    session_uuid: String,
    dacp_id: String,
    active_remote: String,
    stream_id: u64,
    item_uuid: String,
    _timing_sock: UdpSocket,
    event_stop: Arc<AtomicBool>,
    event_ended: Arc<AtomicBool>,
    event_thread: Option<JoinHandle<()>>,
}

impl AirPlay2VideoSession {
    pub fn is_ended(&self) -> bool {
        self.event_ended.load(Ordering::Acquire)
    }

    pub fn shutdown(&mut self) {
        self.event_stop.store(true, Ordering::Release);
        if let Some(h) = self.event_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for AirPlay2VideoSession {
    fn drop(&mut self) {
        self.shutdown();
    }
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

/// Open AirPlay 2 HAP Pair-Setup session after `/pair-pin-start` + M1→M2, held
/// alive while the user reads the 4-digit PIN displayed on the Apple TV screen
/// so M3→M4 and M5→M6 complete on the exact same TCP session and SRP salt/key pair.
pub struct PendingHapPairing {
    client: AirPlayClient,
    salt: Vec<u8>,
    server_b: Vec<u8>,
    client_name: String,
    created_at: Instant,
}

fn hap_pairing_headers(client_name: &str) -> [(&'static str, &str); 5] {
    [
        ("User-Agent", "AirPlay/320.20"),
        ("Connection", "keep-alive"),
        ("Content-Type", "application/octet-stream"),
        ("X-Apple-HKP", "3"),
        ("X-Apple-Client-Name", client_name),
    ]
}

impl PendingHapPairing {
    /// Completes full non-transient HAP Pair-Setup (M3→M4 + M5→M6 Ed25519
    /// identity exchange) using the user-entered 4-digit `pin`, then establishes
    /// an encrypted RTSP/HTTP channel via `POST /pair-verify` (M1–M4) and returns
    /// both the ready [`AirPlayClient`] and persistable [`HapCredentials`].
    pub fn finish_with_pin_and_creds(
        mut self,
        pin: &str,
    ) -> Result<(AirPlayClient, HapCredentials), String> {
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
        let hdrs = hap_pairing_headers(&self.client_name);

        // M3: State=3, PublicKey=A, Proof=M1
        let m3_body = tlv8_encode(&[
            (TLV_STATE, &[0x03]),
            (TLV_PUBLIC_KEY, &srp.public_a),
            (TLV_PROOF, &srp.proof_m1),
        ]);
        let m4 = self
            .client
            .send_raw_wire("HTTP/1.1", "POST", "/pair-setup", &hdrs, &m3_body)?;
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

        // M5: State=5, EncryptedData=PS-Msg05 (controller Ed25519 identity + OPACK name)
        let client_id = generate_uuid_v4().into_bytes();
        let client_ltsk: [u8; 32] = csprng_bytes()?;
        let (m5_state, m5_body) =
            PairSetupM5State::build(&srp.session_key, &client_id, &client_ltsk, &self.client_name)?;
        let m6 = self
            .client
            .send_raw_wire("HTTP/1.1", "POST", "/pair-setup", &hdrs, &m5_body)?;
        if m6.status_code != 200 {
            return Err(format!("AirPlay /pair-setup M5 failed: {}", m6.status_line));
        }
        let m6_tlv = tlv8_decode(&m6.body)?;
        if let Some(err_msg) = format_hap_tlv_error("M6", &m6_tlv) {
            return Err(err_msg);
        }
        if tlv8_find(&m6_tlv, TLV_STATE) != Some(&[0x06][..]) {
            return Err("AirPlay M6 returned unexpected TLV state".into());
        }
        let m6_enc = tlv8_find(&m6_tlv, TLV_ENCRYPTED_DATA)
            .ok_or("AirPlay M6 missing encrypted identity payload")?;
        let creds = m5_state.verify_m6(m6_enc)?;

        // Close the Pair-Setup connection and open an authenticated encrypted
        // session via POST /pair-verify (M1-M4).
        let peer_ip = self.client.peer_ip;
        let peer_port = self.client.peer_port;
        drop(self.client);
        let verified = AirPlayClient::connect_hap_verify(peer_ip, peer_port, &creds)?;
        Ok((verified, creds))
    }

    /// Completes interactive HAP PIN pairing (M3→M6 + `/pair-verify`) and
    /// returns the encrypted [`AirPlayClient`].
    pub fn finish_with_pin(self, pin: &str) -> Result<AirPlayClient, String> {
        self.finish_with_pin_and_creds(pin).map(|(client, _)| client)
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

    /// Probes `GET /info` and extracts the receiver's `deviceid`/`deviceID`
    /// and `statusFlags` from its Apple binary plist.
    pub fn probe_device_info(ip: Ipv4Addr, port: u16) -> Option<AirPlayDeviceInfo> {
        let resp = Self::probe_info(ip, port).ok()?;
        if resp.status_code != 200 {
            return None;
        }
        let plist::Value::Dictionary(dict) = plist::from_bytes(&resp.body).ok()? else {
            return None;
        };
        let device_id = dict
            .get("deviceid")
            .or_else(|| dict.get("deviceID"))
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let status_flags = dict
            .get("statusFlags")
            .and_then(|v| v.as_unsigned_integer())
            .unwrap_or(0);
        Some(AirPlayDeviceInfo {
            device_id,
            status_flags,
        })
    }

    /// Probes `GET /info` and returns `true` if the target advertises PIN /
    /// one-time pairing so senders can open the PIN dialog cleanly on the first
    /// `M1→M2` exchange without triggering Apple TV's `HAP error [03]` backoff.
    pub fn info_requires_pin(ip: Ipv4Addr, port: u16) -> bool {
        Self::probe_device_info(ip, port)
            .is_some_and(|info| Self::status_flags_require_pin(info.status_flags))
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

    /// Starts full non-transient AirPlay 2 interactive PIN pairing:
    /// 1. Sends `POST /pair-pin-start HTTP/1.1` with `X-Apple-Client-Name: RenkuOS`
    ///    so tvOS 27+ displays the 4-digit on-screen PIN modal (without this
    ///    header, tvOS 27 suppresses the PIN UI).
    /// 2. Sends `POST /pair-setup HTTP/1.1` M1 (`Method=0x00, State=0x01`, without
    ///    `HAP_FLAG_TRANSIENT`) and holds the TCP session open until
    ///    [`PendingHapPairing::finish_with_pin_and_creds`] completes M3–M6.
    pub fn begin_hap_pin_pairing(ip: Ipv4Addr, port: u16) -> Result<PendingHapPairing, String> {
        if !is_lan_ipv4(ip) {
            return Err("refused: target IP is not on a private LAN".into());
        }
        let mut client = Self {
            stream: connect_tcp(ip, port)?,
            cseq: 0,
            cipher: None,
            pair_verify_secret: None,
            read_buf: Vec::with_capacity(1024),
            session_id: generate_uuid_v4(),
            photo_seq: 0,
            peer_ip: ip,
            peer_port: port,
        };
        let hdrs = hap_pairing_headers(DEFAULT_CLIENT_NAME);

        // Trigger on-screen PIN presentation on Apple TV / tvOS 27+.
        let pin_start =
            client.send_raw_wire("HTTP/1.1", "POST", "/pair-pin-start", &hdrs, &[])?;
        if pin_start.status_code == 403 {
            return Err(
                "Receiver refused AirPlay pairing (403 Forbidden). On macOS, set System Settings → AirDrop & Handoff → AirPlay Receiver → Allow AirPlay for: Anyone on the Same Network."
                    .into(),
            );
        }

        // M1: Method=0 (Pair-Setup), State=1 (non-transient: NO HAP_FLAG_TRANSIENT)
        let m1_body = tlv8_encode(&[(TLV_METHOD, &[0x00]), (TLV_STATE, &[0x01])]);
        let m2 = client.send_raw_wire("HTTP/1.1", "POST", "/pair-setup", &hdrs, &m1_body)?;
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
            client_name: DEFAULT_CLIENT_NAME.to_string(),
            created_at: Instant::now(),
        })
    }

    /// Connects to a previously paired AirPlay 2 receiver via `POST /pair-verify`
    /// (M1–M4 X25519 + Ed25519 mutual authentication), upgrading the connection
    /// directly to an encrypted `HapCipher` channel with zero PIN prompt.
    pub fn connect_hap_verify(
        ip: Ipv4Addr,
        port: u16,
        creds: &HapCredentials,
    ) -> Result<Self, String> {
        if !is_lan_ipv4(ip) {
            return Err("refused: target IP is not on a private LAN".into());
        }
        let mut client = Self {
            stream: connect_tcp(ip, port)?,
            cseq: 0,
            cipher: None,
            pair_verify_secret: None,
            read_buf: Vec::with_capacity(1024),
            session_id: generate_uuid_v4(),
            photo_seq: 0,
            peer_ip: ip,
            peer_port: port,
        };
        let hdrs = hap_pairing_headers(DEFAULT_CLIENT_NAME);

        let (pv_cli, m1_body) = PairVerifyClient::start_m1()?;
        let m2 = client.send_raw_wire("HTTP/1.1", "POST", "/pair-verify", &hdrs, &m1_body)?;
        if m2.status_code != 200 {
            return Err(format!("AirPlay /pair-verify M1 failed: {}", m2.status_line));
        }
        let m2_tlv = tlv8_decode(&m2.body)?;
        if let Some(err_msg) = format_hap_tlv_error("PV-M2", &m2_tlv) {
            return Err(err_msg);
        }
        if tlv8_find(&m2_tlv, TLV_STATE) != Some(&[0x02][..]) {
            return Err("AirPlay Pair-Verify M2 returned unexpected TLV state".into());
        }
        let server_pub = tlv8_find(&m2_tlv, TLV_PUBLIC_KEY)
            .ok_or("AirPlay Pair-Verify M2 missing server public key")?;
        let enc_m2 = tlv8_find(&m2_tlv, TLV_ENCRYPTED_DATA)
            .ok_or("AirPlay Pair-Verify M2 missing encrypted data")?;

        let (shared_secret, m3_body) = pv_cli.process_m2_build_m3(creds, server_pub, enc_m2)?;
        let m4 = client.send_raw_wire("HTTP/1.1", "POST", "/pair-verify", &hdrs, &m3_body)?;
        if m4.status_code != 200 {
            return Err(format!("AirPlay /pair-verify M3 failed: {}", m4.status_line));
        }
        let m4_tlv = tlv8_decode(&m4.body)?;
        if let Some(err_msg) = format_hap_tlv_error("PV-M4", &m4_tlv) {
            return Err(err_msg);
        }
        if tlv8_find(&m4_tlv, TLV_STATE) != Some(&[0x04][..]) {
            return Err("AirPlay Pair-Verify M4 returned unexpected TLV state".into());
        }

        client.cipher = Some(HapCipher::from_pair_verify_secret(&shared_secret)?);
        client.pair_verify_secret = Some(shared_secret);
        Ok(client)
    }

    /// Connects to an open / PIN-less AirPlay 2 receiver via HAP Transient
    /// Pairing (`Flags=0x10`, `X-Apple-HKP: 3`, M1–M4 SRP-6a with PIN `"3939"`
    /// or caller-supplied PIN), immediately upgrading the TCP connection to an
    /// encrypted `HapCipher` RTSP/HTTP channel at M4.
    pub fn connect_hap_transient(
        ip: Ipv4Addr,
        port: u16,
        pin: Option<&str>,
    ) -> Result<Self, String> {
        if !is_lan_ipv4(ip) {
            return Err("refused: target IP is not on a private LAN".into());
        }
        let mut client = Self {
            stream: connect_tcp(ip, port)?,
            cseq: 0,
            cipher: None,
            pair_verify_secret: None,
            read_buf: Vec::with_capacity(1024),
            session_id: generate_uuid_v4(),
            photo_seq: 0,
            peer_ip: ip,
            peer_port: port,
        };
        let hdrs = [
            ("Content-Type", "application/octet-stream"),
            ("X-Apple-HKP", "3"),
            ("X-Apple-Client-Name", DEFAULT_CLIENT_NAME),
        ];

        // M1: Method=0 (Pair-Setup), State=1, Flags=Transient (0x10)
        let flags_le = HAP_FLAG_TRANSIENT.to_le_bytes();
        let m1_body = tlv8_encode(&[
            (TLV_METHOD, &[0x00]),
            (TLV_STATE, &[0x01]),
            (TLV_FLAGS, &flags_le),
        ]);
        let m2 = client.send_raw_rtsp("POST", "/pair-setup", &hdrs, &m1_body)?;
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
        let salt = tlv8_find(&m2_tlv, TLV_SALT).ok_or("AirPlay M2 missing SRP salt")?;
        let server_b = tlv8_find(&m2_tlv, TLV_PUBLIC_KEY)
            .ok_or("AirPlay M2 missing SRP public key")?;

        let priv_a: [u8; 32] = csprng_bytes()?;
        let effective_pin = pin.filter(|p| !p.is_empty()).unwrap_or("3939");
        let srp = srp_client_step(salt, server_b, "Pair-Setup", effective_pin, &priv_a)?;

        // M3: State=3, PublicKey=A, Proof=M1
        let m3_body = tlv8_encode(&[
            (TLV_STATE, &[0x03]),
            (TLV_PUBLIC_KEY, &srp.public_a),
            (TLV_PROOF, &srp.proof_m1),
        ]);
        let m4 = client.send_raw_rtsp("POST", "/pair-setup", &hdrs, &m3_body)?;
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

        client.cipher = Some(HapCipher::from_srp_session_key(&srp.session_key)?);
        Ok(client)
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

    pub fn has_pair_verify_secret(&self) -> bool {
        self.pair_verify_secret.is_some()
    }

    /// Starts an AirPlay 2 VideoV2 (`type: 130` + `POST /command`) streaming
    /// session for `url` (e.g. our live HLS `.m3u8` URL), required by modern
    /// tvOS 18–27 Apple TVs where `PUT /photo` returns `501 Not Implemented`
    /// and legacy `POST /play` is rejected with `400 Bad Request`.
    pub fn start_airplay2_video_url(
        &mut self,
        local_ip: Ipv4Addr,
        url: &str,
    ) -> Result<AirPlay2VideoSession, String> {
        let _ = RtspRequest::build_play_request(url, 0.0)?;
        let shared_secret = self
            .pair_verify_secret
            .ok_or("AirPlay 2 VideoV2 requires a Pair-Verify session")?;
        let timing_sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
            .map_err(|e| format!("AirPlay 2 timing UDP bind failed: {e}"))?;
        let timing_port = timing_sock
            .local_addr()
            .map_err(|e| format!("timing local_addr failed: {e}"))?
            .port();

        let rnd: [u8; 16] = csprng_bytes()?;
        let rtsp_sid = u32::from_be_bytes([rnd[0], rnd[1], rnd[2], rnd[3]]);
        let active_remote = u32::from_be_bytes([rnd[4], rnd[5], rnd[6], rnd[7]]).to_string();
        let dacp_id = format!(
            "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            rnd[8], rnd[9], rnd[10], rnd[11], rnd[12], rnd[13], rnd[14], rnd[15]
        );
        let session_uuid = generate_uuid_v4().to_ascii_uppercase();
        let corr_uuid = generate_uuid_v4().to_ascii_uppercase();
        let rtsp_uri = format!("rtsp://{local_ip}/{rtsp_sid}");
        let [a, b, c, d] = local_ip.octets();
        let mac_id = format!("52:45:{a:02X}:{b:02X}:{c:02X}:{d:02X}");

        let mut setup1_dict = plist::Dictionary::new();
        setup1_dict.insert("deviceID".into(), plist::Value::String(mac_id.clone()));
        setup1_dict.insert(
            "sessionUUID".into(),
            plist::Value::String(session_uuid.clone()),
        );
        setup1_dict.insert(
            "sessionCorrelationUUID".into(),
            plist::Value::String(corr_uuid),
        );
        setup1_dict.insert(
            "timingPort".into(),
            plist::Value::Integer(u64::from(timing_port).into()),
        );
        setup1_dict.insert("timingProtocol".into(), plist::Value::String("NTP".into()));
        setup1_dict.insert("isMultiSelectAirPlay".into(), plist::Value::Boolean(true));
        setup1_dict.insert(
            "groupContainsGroupLeader".into(),
            plist::Value::Boolean(false),
        );
        setup1_dict.insert("macAddress".into(), plist::Value::String(mac_id.clone()));
        setup1_dict.insert("model".into(), plist::Value::String("iPhone14,3".into()));
        setup1_dict.insert(
            "name".into(),
            plist::Value::String(DEFAULT_CLIENT_NAME.into()),
        );
        setup1_dict.insert(
            "osBuildVersion".into(),
            plist::Value::String("20F66".into()),
        );
        setup1_dict.insert("osName".into(), plist::Value::String("iPhone OS".into()));
        setup1_dict.insert("osVersion".into(), plist::Value::String("16.5".into()));
        setup1_dict.insert("senderSupportsRelay".into(), plist::Value::Boolean(false));
        setup1_dict.insert(
            "sourceVersion".into(),
            plist::Value::String("690.7.1".into()),
        );
        setup1_dict.insert(
            "statsCollectionEnabled".into(),
            plist::Value::Boolean(false),
        );
        let setup1_body = encode_bplist(&plist::Value::Dictionary(setup1_dict))?;

        let rtsp_hdrs = [
            ("User-Agent", AIRPLAY2_UA),
            ("DACP-ID", dacp_id.as_str()),
            ("Active-Remote", active_remote.as_str()),
            ("Client-Instance", dacp_id.as_str()),
            ("Content-Type", "application/x-apple-binary-plist"),
            ("X-Apple-ProtocolVersion", "1"),
        ];
        let s1_resp = self.send_rtsp("SETUP", &rtsp_uri, &rtsp_hdrs, &setup1_body)?;
        if s1_resp.status_code != 200 {
            return Err(format!("AirPlay 2 SETUP #1 failed: {}", s1_resp.status_line));
        }
        let s1_plist = plist::from_bytes::<plist::Value>(&s1_resp.body)
            .map_err(|e| format!("AirPlay 2 SETUP #1 plist parse failed: {e}"))?;
        let event_port = s1_plist
            .as_dictionary()
            .and_then(|d| d.get("eventPort"))
            .and_then(|v| v.as_unsigned_integer())
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .ok_or("AirPlay 2 SETUP #1 missing valid eventPort")?;

        // Open encrypted EventChannel (retry briefly in case receiver binds asynchronously)
        let mut ev_stream = None;
        let mut last_ev_err = String::new();
        for attempt in 0..4 {
            match connect_tcp(self.peer_ip, event_port) {
                Ok(s) => {
                    ev_stream = Some(s);
                    break;
                }
                Err(e) => {
                    last_ev_err = e;
                    if attempt < 3 {
                        thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        }
        let ev_stream =
            ev_stream.ok_or_else(|| format!("AirPlay 2 EventChannel connect failed: {last_ev_err}"))?;
        let ev_cipher = HapCipher::from_events_secret(&shared_secret)?;
        let event_stop = Arc::new(AtomicBool::new(false));
        let event_ended = Arc::new(AtomicBool::new(false));
        let ev_stop_bg = Arc::clone(&event_stop);
        let ev_ended_bg = Arc::clone(&event_ended);
        let event_thread = thread::spawn(move || {
            run_event_channel_loop(ev_stream, ev_cipher, &ev_stop_bg, &ev_ended_bg);
        });

        let base_rtsp_hdrs = [
            ("User-Agent", AIRPLAY2_UA),
            ("DACP-ID", dacp_id.as_str()),
            ("Active-Remote", active_remote.as_str()),
            ("Client-Instance", dacp_id.as_str()),
        ];
        let _ = self.send_rtsp("GET", "/info", &base_rtsp_hdrs, &[]);
        let _ = self.send_rtsp("RECORD", &rtsp_uri, &base_rtsp_hdrs, &[]);

        // SETUP #2: URL Video stream (type: 130)
        let mut stream_dict = plist::Dictionary::new();
        stream_dict.insert(
            "clientUUID".into(),
            plist::Value::String(generate_uuid_v4().to_ascii_uppercase()),
        );
        stream_dict.insert(
            "clientTypeUUID".into(),
            plist::Value::String("A6B27562-B43A-4F2D-B75F-82391E250194".into()),
        );
        stream_dict.insert(
            "channelID".into(),
            plist::Value::String(format!("{mac_id}-RCS-1")),
        );
        stream_dict.insert("controlType".into(), plist::Value::Integer(1.into()));
        stream_dict.insert("type".into(), plist::Value::Integer(130.into()));
        let mut setup2_dict = plist::Dictionary::new();
        setup2_dict.insert(
            "streams".into(),
            plist::Value::Array(vec![plist::Value::Dictionary(stream_dict)]),
        );
        let setup2_body = encode_bplist(&plist::Value::Dictionary(setup2_dict))?;
        let s2_resp = self.send_rtsp("SETUP", &rtsp_uri, &rtsp_hdrs, &setup2_body)?;
        if s2_resp.status_code != 200 {
            event_stop.store(true, Ordering::Release);
            let _ = event_thread.join();
            return Err(format!(
                "AirPlay 2 SETUP #2 (type 130) failed: {}",
                s2_resp.status_line
            ));
        }
        let stream_id = plist::from_bytes::<plist::Value>(&s2_resp.body)
            .ok()
            .and_then(|v| {
                v.as_dictionary()?
                    .get("streams")?
                    .as_array()?
                    .first()?
                    .as_dictionary()?
                    .get("streamID")?
                    .as_unsigned_integer()
            })
            .unwrap_or(1);

        let item_uuid = generate_uuid_v4().to_ascii_uppercase();
        let mut session = AirPlay2VideoSession {
            rtsp_uri,
            session_uuid,
            dacp_id,
            active_remote,
            stream_id,
            item_uuid: item_uuid.clone(),
            _timing_sock: timing_sock,
            event_stop,
            event_ended,
            event_thread: Some(event_thread),
        };

        // insertPlayQueueItem -> setProperty -> setRate(1.0)
        let mut item_dict = plist::Dictionary::new();
        item_dict.insert("uuid".into(), plist::Value::String(item_uuid.clone()));
        item_dict.insert("mediaType".into(), plist::Value::String("file".into()));
        item_dict.insert(
            "Content-Location".into(),
            plist::Value::String(url.to_string()),
        );
        let mut insert_cmd = plist::Dictionary::new();
        insert_cmd.insert(
            "type".into(),
            plist::Value::String("insertPlayQueueItem".into()),
        );
        insert_cmd.insert("item".into(), plist::Value::Dictionary(item_dict));
        let r_ins = self.send_airplay2_command(&session, &plist::Value::Dictionary(insert_cmd))?;
        if r_ins.status_code >= 400 {
            session.shutdown();
            return Err(format!(
                "AirPlay 2 insertPlayQueueItem failed: {}",
                r_ins.status_line
            ));
        }

        let mut item_ref = plist::Dictionary::new();
        item_ref.insert("uuid".into(), plist::Value::String(item_uuid));
        let mut prop1 = plist::Dictionary::new();
        prop1.insert("type".into(), plist::Value::String("setProperty".into()));
        prop1.insert("value".into(), plist::Value::Boolean(true));
        prop1.insert(
            "property".into(),
            plist::Value::String("isInterestedInDateRange".into()),
        );
        prop1.insert("item".into(), plist::Value::Dictionary(item_ref));
        let _ = self.send_airplay2_command(&session, &plist::Value::Dictionary(prop1));

        let mut prop2 = plist::Dictionary::new();
        prop2.insert("type".into(), plist::Value::String("setProperty".into()));
        prop2.insert("value".into(), plist::Value::Integer(1.into()));
        prop2.insert(
            "property".into(),
            plist::Value::String("actionAtItemEnd".into()),
        );
        let _ = self.send_airplay2_command(&session, &plist::Value::Dictionary(prop2));

        let mut rate_cmd = plist::Dictionary::new();
        rate_cmd.insert("type".into(), plist::Value::String("setRate".into()));
        rate_cmd.insert("rate".into(), plist::Value::Real(1.0));
        let r_rate = self.send_airplay2_command(&session, &plist::Value::Dictionary(rate_cmd))?;
        if r_rate.status_code >= 400 {
            session.shutdown();
            return Err(format!("AirPlay 2 setRate failed: {}", r_rate.status_line));
        }

        Ok(session)
    }

    fn send_airplay2_command(
        &mut self,
        session: &AirPlay2VideoSession,
        cmd: &plist::Value,
    ) -> Result<RtspResponse, String> {
        let inner = encode_bplist(cmd)?;
        let mut params = plist::Dictionary::new();
        params.insert("data".into(), plist::Value::Data(inner));
        let mut outer = plist::Dictionary::new();
        outer.insert("params".into(), plist::Value::Dictionary(params));
        let body = encode_bplist(&plist::Value::Dictionary(outer))?;
        let stream_id_str = session.stream_id.to_string();
        self.send_http(
            "POST",
            "/command",
            &[
                ("User-Agent", AIRPLAY2_UA),
                ("Content-Type", "application/x-apple-binary-plist"),
                ("X-Apple-ProtocolVersion", "1"),
                ("X-Apple-Session-ID", session.session_uuid.as_str()),
                ("X-Apple-StreamID", stream_id_str.as_str()),
                ("CSeq", "1"),
            ],
            &body,
        )
    }

    pub fn send_feedback(&mut self, session: &AirPlay2VideoSession) -> Result<RtspResponse, String> {
        self.send_rtsp(
            "POST",
            "/feedback",
            &[
                ("User-Agent", AIRPLAY2_UA),
                ("DACP-ID", session.dacp_id.as_str()),
                ("Active-Remote", session.active_remote.as_str()),
                ("Client-Instance", session.dacp_id.as_str()),
            ],
            &[],
        )
    }

    pub fn stop_airplay2_video(&mut self, mut session: AirPlay2VideoSession) {
        let mut item_ref = plist::Dictionary::new();
        item_ref.insert("uuid".into(), plist::Value::String(session.item_uuid.clone()));
        let mut rem_cmd = plist::Dictionary::new();
        rem_cmd.insert(
            "type".into(),
            plist::Value::String("removePlayQueueItem".into()),
        );
        rem_cmd.insert("item".into(), plist::Value::Dictionary(item_ref));
        let _ = self.send_airplay2_command(&session, &plist::Value::Dictionary(rem_cmd));
        let _ = self.send_rtsp(
            "TEARDOWN",
            &session.rtsp_uri,
            &[
                ("User-Agent", AIRPLAY2_UA),
                ("DACP-ID", session.dacp_id.as_str()),
                ("Active-Remote", session.active_remote.as_str()),
                ("Client-Instance", session.dacp_id.as_str()),
            ],
            &[],
        );
        session.shutdown();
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

fn encode_bplist(val: &plist::Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(256);
    val.to_writer_binary(&mut out)
        .map_err(|e| format!("binary plist encode failed: {e}"))?;
    Ok(out)
}

fn run_event_channel_loop(
    mut stream: TcpStream,
    mut cipher: HapCipher,
    stop: &AtomicBool,
    ended: &AtomicBool,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut plain: Vec<u8> = Vec::with_capacity(2048);
    let mut enc_buf: Vec<u8> = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];

    while !stop.load(Ordering::Acquire) {
        while let Some(hdr_end) = plain.windows(4).position(|w| w == b"\r\n\r\n") {
            let Ok(hdr_str) = std::str::from_utf8(&plain[..hdr_end]) else {
                return;
            };
            let first_line = hdr_str.lines().next().unwrap_or("");
            let proto = first_line
                .split_whitespace()
                .nth(2)
                .filter(|p| p.starts_with("RTSP/") || p.starts_with("HTTP/"))
                .unwrap_or("RTSP/1.0")
                .to_string();
            let mut content_len = 0usize;
            let mut cseq: Option<String> = None;
            for line in hdr_str.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("Content-Length") {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("CSeq") {
                        cseq = Some(v.trim().to_string());
                    }
                }
            }
            let total = hdr_end.saturating_add(4).saturating_add(content_len);
            if total > MAX_RTSP_RESP_BYTES {
                return;
            }
            if plain.len() < total {
                break;
            }
            let body = plain[hdr_end + 4..total].to_vec();
            plain.drain(..total);

            if std::env::var_os("RENKU_CAST_TRACE_HLS").is_some()
                && let Some(summary) = summarize_event_body(&body)
            {
                eprintln!("[ap2-event] {summary}");
            }
            if event_body_signals_stopped(&body) {
                ended.store(true, Ordering::Release);
            }

            let mut resp = format!("{proto} 200 OK\r\n");
            if let Some(cs) = cseq {
                resp.push_str(&format!("CSeq: {cs}\r\n"));
            }
            resp.push_str("Audio-Latency: 0\r\nContent-Length: 0\r\n\r\n");
            let Ok(wire) = cipher.encrypt_blocks(resp.as_bytes()) else {
                return;
            };
            if stream.write_all(&wire).is_err() {
                return;
            }
        }

        match stream.read(&mut tmp) {
            Ok(0) => {
                ended.store(true, Ordering::Release);
                return;
            }
            Ok(n) => {
                enc_buf.extend_from_slice(&tmp[..n]);
                while enc_buf.len() >= 2 {
                    let blen = u16::from_le_bytes([enc_buf[0], enc_buf[1]]) as usize;
                    if blen == 0 || blen > crate::hap::HAP_BLOCK_MAX {
                        return;
                    }
                    let frame_len = 2 + blen + 16;
                    if enc_buf.len() < frame_len {
                        break;
                    }
                    let frame: Vec<u8> = enc_buf.drain(..frame_len).collect();
                    let Ok(pt) = cipher.decrypt_blocks(&frame) else {
                        return;
                    };
                    if plain.len().saturating_add(pt.len()) > MAX_RTSP_RESP_BYTES {
                        return;
                    }
                    plain.extend_from_slice(&pt);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => {
                ended.store(true, Ordering::Release);
                return;
            }
        }
    }
}

fn summarize_event_body(body: &[u8]) -> Option<String> {
    let outer = plist::from_bytes::<plist::Value>(body).ok()?;
    let inner_bytes = outer
        .as_dictionary()?
        .get("params")?
        .as_dictionary()?
        .get("data")?
        .as_data()?;
    let inner = plist::from_bytes::<plist::Value>(inner_bytes).ok()?;
    Some(format!("{inner:?}"))
}

fn event_body_signals_stopped(body: &[u8]) -> bool {
    let Ok(outer) = plist::from_bytes::<plist::Value>(body) else {
        return false;
    };
    let Some(inner_bytes) = outer
        .as_dictionary()
        .and_then(|d| d.get("params"))
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("data"))
        .and_then(|v| v.as_data())
    else {
        return false;
    };
    let Ok(inner) = plist::from_bytes::<plist::Value>(inner_bytes) else {
        return false;
    };
    let Some(dict) = inner.as_dictionary() else {
        return false;
    };
    dict.get("type").and_then(|v| v.as_string()) == Some("playbackState")
        && dict.get("name").and_then(|v| v.as_string()) == Some("stopped")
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
    let has_ua = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("User-Agent"));
    let mut out = if protocol == "HTTP/1.1" {
        if has_ua {
            format!("{method} {uri} HTTP/1.1\r\n")
        } else {
            format!("{method} {uri} HTTP/1.1\r\nUser-Agent: MediaControl/1.0\r\n")
        }
    } else if has_ua {
        format!("{method} {uri} {protocol}\r\nCSeq: {cseq}\r\n")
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
    fn two_step_hap_pin_pairing_completes_m1_m6_and_pair_verify_reconnect() {
        let mut srv = crate::receiver_server::ReceiverServer::start(
            0,
            crate::receiver::ReceiverMode::AskFirst,
            "TestTV".into(),
        )
        .unwrap();
        srv.set_pin(Some("4829".into()));
        thread::sleep(Duration::from_millis(40));

        // Probe /info detects device_id and PIN statusFlags in AskFirst mode
        let info = AirPlayClient::probe_device_info(Ipv4Addr::LOCALHOST, srv.port).unwrap();
        assert!(info.device_id.is_some());
        assert!(AirPlayClient::status_flags_require_pin(info.status_flags));

        // First attempt with default transient PIN "3939" must fail with auth error [02]
        let err = AirPlayClient::connect_hap_transient(Ipv4Addr::LOCALHOST, srv.port, None)
            .err()
            .expect("expected auth rejection for wrong default PIN");
        assert!(err.contains("HAP error [02]") || err.contains("auth rejected"));

        // Interactive PIN pairing sends /pair-pin-start + non-transient M1-M6 + /pair-verify
        let pending = AirPlayClient::begin_hap_pin_pairing(Ipv4Addr::LOCALHOST, srv.port).unwrap();
        let (mut client, creds) = pending.finish_with_pin_and_creds("4829").unwrap();
        assert!(client.is_encrypted());
        let opt = client.send_options().unwrap();
        assert_eq!(opt.status_code, 200);
        drop(client);

        // Receiver must have received PinPrompt from POST /pair-pin-start
        let mut saw_pin_prompt = false;
        for _ in 0..20 {
            if matches!(
                srv.try_recv_event(),
                Some(crate::receiver_server::ReceiverEvent::PinPrompt { .. })
            ) {
                saw_pin_prompt = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_pin_prompt, "expected /pair-pin-start to emit PinPrompt");

        // Zero-PIN reconnect using persisted HapCredentials via POST /pair-verify
        let mut reconnected =
            AirPlayClient::connect_hap_verify(Ipv4Addr::LOCALHOST, srv.port, &creds).unwrap();
        assert!(reconnected.is_encrypted());
        assert_eq!(reconnected.send_options().unwrap().status_code, 200);

        // Unpaired credentials must be rejected in AskFirst mode
        let mut bogus_creds = creds.clone();
        bogus_creds.client_id = b"unpaired-client".to_vec();
        assert!(
            AirPlayClient::connect_hap_verify(Ipv4Addr::LOCALHOST, srv.port, &bogus_creds).is_err()
        );

        srv.shutdown();
    }

    #[test]
    fn begin_hap_pin_pairing_sends_pair_pin_start_client_name_and_no_transient_flag() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 2048];

            // Expect 1: POST /pair-pin-start HTTP/1.1 with X-Apple-Client-Name: RenkuOS
            let n1 = s.read(&mut buf).unwrap();
            let req1 = String::from_utf8_lossy(&buf[..n1]).to_string();
            assert!(req1.starts_with("POST /pair-pin-start HTTP/1.1\r\n"), "got: {req1}");
            assert!(req1.contains("X-Apple-Client-Name: RenkuOS\r\n"), "missing client name: {req1}");
            assert!(req1.contains("User-Agent: AirPlay/320.20\r\n"), "missing AirPlay UA: {req1}");
            assert_eq!(req1.matches("User-Agent:").count(), 1, "duplicate User-Agent: {req1}");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();

            // Expect 2: POST /pair-setup HTTP/1.1 M1 WITHOUT TLV_FLAGS
            let n2 = s.read(&mut buf).unwrap();
            let raw2 = &buf[..n2];
            let sep = raw2.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let hdr2 = std::str::from_utf8(&raw2[..sep]).unwrap();
            assert!(hdr2.starts_with("POST /pair-setup HTTP/1.1\r\n"), "got: {hdr2}");
            assert!(hdr2.contains("X-Apple-Client-Name: RenkuOS\r\n"));
            let m1_tlvs = tlv8_decode(&raw2[sep + 4..]).unwrap();
            assert_eq!(tlv8_find(&m1_tlvs, TLV_METHOD), Some(&[0x00][..]));
            assert_eq!(tlv8_find(&m1_tlvs, TLV_STATE), Some(&[0x01][..]));
            assert_eq!(
                tlv8_find(&m1_tlvs, TLV_FLAGS),
                None,
                "interactive PIN M1 must NOT set HAP_FLAG_TRANSIENT"
            );

            // Respond with backoff error [03] + retry delay 120s to test propagation
            let err_tlv = tlv8_encode(&[
                (TLV_STATE, &[0x02]),
                (TLV_ERROR, &[0x03]),
                (TLV_RETRY_DELAY, &120u16.to_le_bytes()),
            ]);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                err_tlv.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
            s.write_all(&err_tlv).unwrap();
        });

        let err = AirPlayClient::begin_hap_pin_pairing(Ipv4Addr::LOCALHOST, port)
            .err()
            .expect("expected backoff error");
        assert_eq!(err, "AirPlay M2 returned HAP error [03] (retry after 120s)");
        handle.join().unwrap();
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
                pair_verify_secret: None,
                read_buf: Vec::new(),
                session_id: "test".into(),
                photo_seq: 0,
                peer_ip: Ipv4Addr::LOCALHOST,
                peer_port: port,
            },
            salt: vec![1u8; 16],
            server_b: vec![2u8; 384],
            client_name: DEFAULT_CLIENT_NAME.to_string(),
            created_at: Instant::now() - Duration::from_secs(120),
        };
        let err = pending.finish_with_pin("1234").err().unwrap();
        assert!(err.contains("expired"));
    }

    #[test]
    fn detects_airplay2_event_channel_stopped_state() {
        let mut inner = plist::Dictionary::new();
        inner.insert("type".into(), plist::Value::String("playbackState".into()));
        inner.insert("name".into(), plist::Value::String("stopped".into()));
        let inner_bytes = encode_bplist(&plist::Value::Dictionary(inner)).unwrap();
        let mut params = plist::Dictionary::new();
        params.insert("data".into(), plist::Value::Data(inner_bytes));
        let mut outer = plist::Dictionary::new();
        outer.insert("params".into(), plist::Value::Dictionary(params));
        let stopped_body = encode_bplist(&plist::Value::Dictionary(outer)).unwrap();
        assert!(event_body_signals_stopped(&stopped_body));

        let mut playing = plist::Dictionary::new();
        playing.insert("type".into(), plist::Value::String("playbackState".into()));
        playing.insert("name".into(), plist::Value::String("playing".into()));
        let playing_bytes = encode_bplist(&plist::Value::Dictionary(playing)).unwrap();
        let mut params2 = plist::Dictionary::new();
        params2.insert("data".into(), plist::Value::Data(playing_bytes));
        let mut outer2 = plist::Dictionary::new();
        outer2.insert("params".into(), plist::Value::Dictionary(params2));
        let playing_body = encode_bplist(&plist::Value::Dictionary(outer2)).unwrap();
        assert!(!event_body_signals_stopped(&playing_body));
    }
}
