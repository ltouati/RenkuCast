// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust AirPlay 2 & RenkuCast Receiver network service:
//! - Persistent HTTP/RTSP receiver supporting Apple plist `GET /info`,
//!   `GET /playback-info`, `OPTIONS *`, server-side HAP `/pair-pin-start` +
//!   `/pair-setup` (M1–M4 SRP-6a + ChaCha20-Poly1305 encrypted channel),
//!   `PUT /photo` (live JPEG/PNG display), `POST /play`, `POST /stop`/`TEARDOWN`,
//!   and explicit `501` notice on FairPlay `/fp-setup`.
//! - Full RFC 6762 / Apple AirPlay & RAOP Bonjour mDNS responder on UDP 5353.
//! - Zero `Arc<Mutex>`, `#![forbid(unsafe_code)]`, strict LAN-only enforcement.

#![forbid(unsafe_code)]

use crate::airplay::{MAX_RTSP_HEADER_BYTES, RtspRequest, constant_time_eq};
use crate::hap::{
    HAP_BLOCK_MAX, HAP_FLAG_TRANSIENT, HapCipher, PairVerifyServer, SrpServerSession,
    TLV_ENCRYPTED_DATA, TLV_ERROR, TLV_FLAGS, TLV_PROOF, TLV_PUBLIC_KEY, TLV_SALT, TLV_STATE,
    csprng_bytes, ed25519_public_key, handle_pair_setup_m5_server, tlv8_decode, tlv8_encode,
    tlv8_find,
};
use crate::mdns::{
    MAX_MDNS_PACKET_BYTES, MDNS_ADDR, MDNS_PORT, encode_airplay_announcement,
    encode_raop_announcement, query_matches_airplay,
};
use crate::receiver::{ReceiverMode, is_lan_ipv4};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_CONTROL_BODY_BYTES: usize = 64 * 1024;
const MAX_PHOTO_BODY_BYTES: usize = 8 * 1024 * 1024;
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
const IDLE_CONN_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONCURRENT_CONNS: usize = 4;
const EVENT_QUEUE_CAPACITY: usize = 16;
const MAX_FAILED_PIN_ATTEMPTS: u32 = 5;
const PIN_LOCKOUT_SECS: u64 = 60;
const MAX_PAIRED_CLIENTS: usize = 64;

#[derive(Clone)]
struct PairedClient {
    client_id: Vec<u8>,
    client_ltpk: [u8; 32],
}

struct PairRegister {
    client_id: Vec<u8>,
    client_ltpk: [u8; 32],
    ack: SyncSender<()>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverEvent {
    Listening { port: u16 },
    PinPrompt { peer_ip: Ipv4Addr },
    PhotoReceived { peer_ip: Ipv4Addr, image_bytes: Vec<u8> },
    PlayRequested { peer_ip: Ipv4Addr, url: String },
    Stopped { peer_ip: Ipv4Addr },
    FairPlayUnsupported { peer_ip: Ipv4Addr },
    Rejected { peer_ip: Ipv4Addr, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverControl {
    SetMode(ReceiverMode),
    SetPin(Option<String>),
    DisconnectPeer(Ipv4Addr),
}

#[derive(Clone)]
struct PinLockout {
    started_at: Instant,
    failures: Arc<AtomicU32>,
    locked_until_sec: Arc<AtomicU64>,
}

impl PinLockout {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            failures: Arc::new(AtomicU32::new(0)),
            locked_until_sec: Arc::new(AtomicU64::new(0)),
        }
    }

    fn is_locked(&self) -> bool {
        let now = self.started_at.elapsed().as_secs();
        now < self.locked_until_sec.load(Ordering::Acquire)
    }

    fn record_failure(&self) -> bool {
        let count = self.failures.fetch_add(1, Ordering::AcqRel) + 1;
        if count >= MAX_FAILED_PIN_ATTEMPTS {
            let until = self.started_at.elapsed().as_secs() + PIN_LOCKOUT_SECS;
            self.locked_until_sec.store(until, Ordering::Release);
            self.failures.store(0, Ordering::Release);
            true
        } else {
            false
        }
    }

    fn record_success(&self) {
        self.failures.store(0, Ordering::Release);
    }
}

#[derive(Clone)]
struct SharedConfig {
    mode: ReceiverMode,
    required_pin: Option<String>,
    device_name: String,
    lan_ip: Ipv4Addr,
    ed25519_seed: [u8; 32],
    lockout: PinLockout,
    paired_clients: Vec<PairedClient>,
    pair_tx: mpsc::Sender<PairRegister>,
}

pub struct ReceiverServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    ctrl_tx: mpsc::Sender<ReceiverControl>,
    event_rx: Receiver<ReceiverEvent>,
    worker: Option<JoinHandle<()>>,
}

impl ReceiverServer {
    /// Starts the AirPlay / RenkuCast Receiver listener on `0.0.0.0:<port>` (`0`
    /// for ephemeral) and runs the Bonjour mDNS responder when enabled.
    pub fn start(port: u16, initial_mode: ReceiverMode, device_name: String) -> Result<Self, String> {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
            .map_err(|e| format!("failed to bind receiver on port {port}: {e}"))?;
        let actual_port = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking failed: {e}"))?;

        let ed25519_seed = csprng_bytes::<32>()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let (ctrl_tx, ctrl_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::sync_channel(EVENT_QUEUE_CAPACITY);
        let _ = event_tx.try_send(ReceiverEvent::Listening { port: actual_port });

        let worker = thread::spawn(move || {
            let mut mode = initial_mode;
            let mut required_pin: Option<String> = None;
            let active_conns = Arc::new(AtomicUsize::new(0));
            let mut active_peers: Vec<(Ipv4Addr, Arc<AtomicBool>)> = Vec::new();
            let mut paired_clients: Vec<PairedClient> = Vec::new();
            let (pair_tx, pair_rx) = mpsc::channel::<PairRegister>();
            let lockout = PinLockout::new();
            let mut mdns_responder = MdnsResponder::new(&device_name, actual_port);
            if mode != ReceiverMode::Off {
                mdns_responder.announce(120);
            }
            let mut last_announce = Instant::now();

            while !stop_bg.load(Ordering::Acquire) {
                while let Ok(reg) = pair_rx.try_recv() {
                    paired_clients.retain(|c| c.client_id != reg.client_id);
                    paired_clients.push(PairedClient {
                        client_id: reg.client_id,
                        client_ltpk: reg.client_ltpk,
                    });
                    if paired_clients.len() > MAX_PAIRED_CLIENTS {
                        let excess = paired_clients.len() - MAX_PAIRED_CLIENTS;
                        paired_clients.drain(0..excess);
                    }
                    let _ = reg.ack.try_send(());
                }
                while let Ok(cmd) = ctrl_rx.try_recv() {
                    match cmd {
                        ReceiverControl::SetMode(next) => {
                            let turned_on = mode == ReceiverMode::Off && next != ReceiverMode::Off;
                            let turned_off = mode != ReceiverMode::Off && next == ReceiverMode::Off;
                            mode = next;
                            if turned_off {
                                for (_, flag) in &active_peers {
                                    flag.store(true, Ordering::Release);
                                }
                                active_peers.clear();
                                paired_clients.clear();
                                mdns_responder.stop_advertising();
                            } else if turned_on {
                                mdns_responder.announce(120);
                                last_announce = Instant::now();
                            }
                        }
                        ReceiverControl::SetPin(pin) => {
                            required_pin = pin;
                            paired_clients.clear();
                        }
                        ReceiverControl::DisconnectPeer(target_ip) => {
                            for (ip, flag) in &active_peers {
                                if *ip == target_ip {
                                    flag.store(true, Ordering::Release);
                                }
                            }
                            active_peers
                                .retain(|(ip, flag)| *ip != target_ip && Arc::strong_count(flag) > 1);
                        }
                    }
                }
                if mode != ReceiverMode::Off {
                    mdns_responder.poll_and_respond();
                    if last_announce.elapsed() >= Duration::from_secs(15) {
                        mdns_responder.announce(120);
                        last_announce = Instant::now();
                    }
                }
                match listener.accept() {
                    Ok((mut stream, addr)) => {
                        let IpAddr::V4(peer_ip) = addr.ip() else {
                            continue;
                        };
                        if !is_lan_ipv4(peer_ip) || mode == ReceiverMode::Off {
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                            let _ = stream
                                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
                            let _ = event_tx.try_send(ReceiverEvent::Rejected {
                                peer_ip,
                                reason: if mode == ReceiverMode::Off {
                                    "Receiver is Off".into()
                                } else {
                                    "Non-LAN peer refused".into()
                                },
                            });
                            continue;
                        }
                        let Some(guard) =
                            ConnGuard::try_enter(Arc::clone(&active_conns), MAX_CONCURRENT_CONNS)
                        else {
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                            let _ = stream.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                            );
                            continue;
                        };
                        active_peers.retain(|(_, flag)| Arc::strong_count(flag) > 1);
                        let peer_stop = Arc::new(AtomicBool::new(false));
                        active_peers.push((peer_ip, Arc::clone(&peer_stop)));
                        let cfg = SharedConfig {
                            mode,
                            required_pin: required_pin.clone(),
                            device_name: device_name.clone(),
                            lan_ip: detect_lan_ipv4().unwrap_or(Ipv4Addr::LOCALHOST),
                            ed25519_seed,
                            lockout: lockout.clone(),
                            paired_clients: paired_clients.clone(),
                            pair_tx: pair_tx.clone(),
                        };
                        let stop_c = Arc::clone(&stop_bg);
                        let tx_c = event_tx.clone();
                        thread::spawn(move || {
                            let _guard = guard;
                            handle_connection(stream, peer_ip, cfg, &stop_c, &peer_stop, &tx_c);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
            if mode != ReceiverMode::Off {
                mdns_responder.stop_advertising();
            }
        });

        Ok(Self {
            port: actual_port,
            stop,
            ctrl_tx,
            event_rx,
            worker: Some(worker),
        })
    }

    pub fn set_mode(&self, mode: ReceiverMode) {
        let _ = self.ctrl_tx.send(ReceiverControl::SetMode(mode));
    }

    pub fn set_pin(&self, pin: Option<String>) {
        let _ = self.ctrl_tx.send(ReceiverControl::SetPin(pin));
    }

    pub fn disconnect_peer(&self, peer_ip: Ipv4Addr) {
        let _ = self.ctrl_tx.send(ReceiverControl::DisconnectPeer(peer_ip));
    }

    pub fn try_recv_event(&self) -> Option<ReceiverEvent> {
        self.event_rx.try_recv().ok()
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ReceiverServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ConnGuard {
    counter: Arc<AtomicUsize>,
}

impl ConnGuard {
    fn try_enter(counter: Arc<AtomicUsize>, max: usize) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        Some(Self { counter })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn check_pin_auth(
    req: &RtspRequest,
    cfg: &SharedConfig,
    cipher_active: bool,
) -> Result<(), (&'static str, &'static str)> {
    if cipher_active {
        return Ok(());
    }
    let Some(expected_pin) = &cfg.required_pin else {
        return Ok(());
    };
    if cfg.lockout.is_locked() {
        return Err(("429 Too Many Requests", "Too many failed PIN attempts"));
    }
    let supplied = req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Renku-PIN"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    if !constant_time_eq(expected_pin.as_bytes(), supplied.as_bytes()) {
        cfg.lockout.record_failure();
        return Err(("401 Unauthorized", "Invalid PIN"));
    }
    cfg.lockout.record_success();
    Ok(())
}

fn is_stopped(stop: &AtomicBool, peer_stop: &AtomicBool) -> bool {
    stop.load(Ordering::Acquire) || peer_stop.load(Ordering::Acquire)
}

fn handle_connection(
    mut stream: TcpStream,
    peer_ip: Ipv4Addr,
    cfg: SharedConfig,
    stop: &AtomicBool,
    peer_stop: &AtomicBool,
    event_tx: &SyncSender<ReceiverEvent>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let mut plain_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut enc_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut cipher: Option<HapCipher> = None;
    let mut pending_srp: Option<PendingPairSetup> = None;
    let mut pending_pv: Option<PairVerifyServer> = None;
    let mut last_activity = Instant::now();

    while !is_stopped(stop, peer_stop) && last_activity.elapsed() < IDLE_CONN_TIMEOUT {
        let req_res = match read_next_request(
            &mut stream,
            &mut cipher,
            &mut plain_buf,
            &mut enc_buf,
            stop,
            peer_stop,
        ) {
            Ok(Some(r)) => r,
            Ok(None) => break, // clean EOF or idle timeout
            Err(_) => {
                let _ = write_response(
                    &mut stream,
                    &mut cipher,
                    "RTSP/1.0 400 Bad Request",
                    None,
                    &[],
                    &[],
                );
                break;
            }
        };
        last_activity = Instant::now();
        let (req, body) = req_res;
        let cseq = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("CSeq"))
            .map(|(_, v)| v.as_str());
        let proto_ver = if req.version.starts_with("RTSP/") {
            "RTSP/1.0"
        } else {
            "HTTP/1.1"
        };

        let uri_path = req.uri.split('?').next().unwrap_or(req.uri.as_str());
        match (req.method.as_str(), uri_path) {
            ("GET", "/info") => {
                let pk = ed25519_public_key(&cfg.ed25519_seed);
                let flags = if cfg.mode == ReceiverMode::AskFirst && cfg.required_pin.is_some() {
                    0x204
                } else {
                    0x004
                };
                let plist_bytes =
                    build_airplay_info_bplist_with_flags(&cfg.device_name, cfg.lan_ip, &pk, flags);
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[("Content-Type", "application/x-apple-binary-plist")],
                    &plist_bytes,
                )
                .is_err()
                {
                    break;
                }
            }
            ("GET", "/playback-info") => {
                let plist_bytes = build_playback_info_bplist();
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[("Content-Type", "application/x-apple-binary-plist")],
                    &plist_bytes,
                )
                .is_err()
                {
                    break;
                }
            }
            ("OPTIONS", "*") => {
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[(
                        "Public",
                        "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, OPTIONS, GET_PARAMETER, SET_PARAMETER, POST, GET, PUT",
                    )],
                    &[],
                )
                .is_err()
                {
                    break;
                }
            }
            ("POST", "/pair-pin-start") => {
                let _ = event_tx.try_send(ReceiverEvent::PinPrompt { peer_ip });
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[],
                    &[],
                )
                .is_err()
                {
                    break;
                }
            }
            ("POST", "/pair-setup") => {
                if cipher.is_some() {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} 400 Bad Request"),
                        cseq,
                        &[],
                        &[],
                    );
                    break;
                }
                if cfg.lockout.is_locked() {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} 429 Too Many Requests"),
                        cseq,
                        &[],
                        &[],
                    );
                    break;
                }
                let Some((resp_body, new_cipher, auth_failed)) =
                    handle_pair_setup(&body, &cfg, &mut pending_srp)
                else {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} 400 Bad Request"),
                        cseq,
                        &[],
                        &[],
                    );
                    break;
                };
                // Send M2 or M4 in plaintext BEFORE upgrading the connection to HapCipher.
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[("Content-Type", "application/octet-stream")],
                    &resp_body,
                )
                .is_err()
                {
                    break;
                }
                if auth_failed {
                    cfg.lockout.record_failure();
                    let _ = event_tx.try_send(ReceiverEvent::Rejected {
                        peer_ip,
                        reason: "AirPlay pairing PIN mismatch".into(),
                    });
                    break;
                }
                if let Some(c) = new_cipher {
                    cfg.lockout.record_success();
                    cipher = Some(c);
                }
            }
            ("POST", "/pair-verify") => {
                // In AskFirst mode, /pair-verify requires a client whose Ed25519
                // public key was previously registered via PIN-authenticated
                // /pair-setup (M1-M6). Unpaired peers are rejected with HAP [02].
                if cipher.is_some() {
                    let err_m4 = tlv8_encode(&[(TLV_STATE, &[0x04]), (TLV_ERROR, &[0x02])]);
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} 200 OK"),
                        cseq,
                        &[("Content-Type", "application/octet-stream")],
                        &err_m4,
                    );
                    break;
                }
                if cfg.lockout.is_locked() {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} 429 Too Many Requests"),
                        cseq,
                        &[],
                        &[],
                    );
                    break;
                }
                let Some((resp_body, new_cipher, auth_failed)) =
                    handle_pair_verify(&body, &cfg, &mut pending_pv)
                else {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} 400 Bad Request"),
                        cseq,
                        &[],
                        &[],
                    );
                    break;
                };
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[("Content-Type", "application/octet-stream")],
                    &resp_body,
                )
                .is_err()
                {
                    break;
                }
                if auth_failed {
                    cfg.lockout.record_failure();
                    break;
                }
                if let Some(c) = new_cipher {
                    cfg.lockout.record_success();
                    cipher = Some(c);
                }
            }
            ("POST", "/fp-setup") => {
                let _ = event_tx.try_send(ReceiverEvent::FairPlayUnsupported { peer_ip });
                let _ = write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 501 Not Implemented"),
                    cseq,
                    &[],
                    &[],
                );
                break;
            }
            ("PUT", "/photo") => {
                if let Err((code, reason)) = check_pin_auth(&req, &cfg, cipher.is_some()) {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} {code}"),
                        cseq,
                        &[],
                        &[],
                    );
                    let _ = event_tx.try_send(ReceiverEvent::Rejected {
                        peer_ip,
                        reason: reason.into(),
                    });
                    break;
                }
                let is_jpeg = body.len() >= 4 && body[0] == 0xFF && body[1] == 0xD8;
                let is_png =
                    body.len() >= 8 && &body[0..8] == b"\x89PNG\r\n\x1a\n";
                if !is_jpeg && !is_png {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} 415 Unsupported Media Type"),
                        cseq,
                        &[],
                        &[],
                    );
                    continue;
                }
                let _ = event_tx.try_send(ReceiverEvent::PhotoReceived {
                    peer_ip,
                    image_bytes: body,
                });
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[],
                    &[],
                )
                .is_err()
                {
                    break;
                }
            }
            ("POST", "/play") => {
                if let Err((code, reason)) = check_pin_auth(&req, &cfg, cipher.is_some()) {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} {code}"),
                        cseq,
                        &[],
                        &[],
                    );
                    let _ = event_tx.try_send(ReceiverEvent::Rejected {
                        peer_ip,
                        reason: reason.into(),
                    });
                    break;
                }
                let text = String::from_utf8_lossy(&body);
                let url = text
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("Content-Location") {
                            Some(v.trim().to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default();
                if !(url.starts_with("http://") || url.starts_with("https://"))
                    || RtspRequest::build_play_request(&url, 0.0).is_err()
                {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} 400 Bad Request"),
                        cseq,
                        &[],
                        &[],
                    );
                    continue;
                }
                let _ = event_tx.try_send(ReceiverEvent::PlayRequested { peer_ip, url });
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[],
                    &[],
                )
                .is_err()
                {
                    break;
                }
            }
            ("POST", "/stop") | ("TEARDOWN", _) => {
                if let Err((code, reason)) = check_pin_auth(&req, &cfg, cipher.is_some()) {
                    let _ = write_response(
                        &mut stream,
                        &mut cipher,
                        &format!("{proto_ver} {code}"),
                        cseq,
                        &[],
                        &[],
                    );
                    let _ = event_tx.try_send(ReceiverEvent::Rejected {
                        peer_ip,
                        reason: reason.into(),
                    });
                    break;
                }
                let _ = event_tx.try_send(ReceiverEvent::Stopped { peer_ip });
                let _ = write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[],
                    &[],
                );
                break;
            }
            ("POST", "/rate") | ("POST", "/scrub") => {
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 200 OK"),
                    cseq,
                    &[],
                    &[],
                )
                .is_err()
                {
                    break;
                }
            }
            _ => {
                if write_response(
                    &mut stream,
                    &mut cipher,
                    &format!("{proto_ver} 404 Not Found"),
                    cseq,
                    &[],
                    &[],
                )
                .is_err()
                {
                    break;
                }
            }
        }
    }
}

fn parse_tlv_le_u32(bytes: &[u8]) -> u32 {
    let mut val = 0u32;
    for (i, &b) in bytes.iter().take(4).enumerate() {
        val |= u32::from(b) << (i * 8);
    }
    val
}

enum PendingPairSetup {
    AwaitingM3 {
        srp: SrpServerSession,
        transient: bool,
    },
    AwaitingM5 {
        session_key: [u8; 64],
    },
}

fn receiver_server_id(lan_ip: Ipv4Addr) -> String {
    let [a, b, c, d] = lan_ip.octets();
    format!("52:45:{a:02X}:{b:02X}:{c:02X}:{d:02X}")
}

fn handle_pair_setup(
    body: &[u8],
    cfg: &SharedConfig,
    pending_srp: &mut Option<PendingPairSetup>,
) -> Option<(Vec<u8>, Option<HapCipher>, bool)> {
    let tlvs = tlv8_decode(body).ok()?;
    let state = tlv8_find(&tlvs, TLV_STATE).and_then(|s| s.first().copied())?;
    match state {
        1 => {
            let flags = tlv8_find(&tlvs, TLV_FLAGS)
                .map(parse_tlv_le_u32)
                .unwrap_or(0);
            let is_transient = (flags & HAP_FLAG_TRANSIENT) != 0;
            let pin = if is_transient && cfg.mode == ReceiverMode::CurrentNetwork {
                "3939"
            } else {
                cfg.required_pin.as_deref().unwrap_or("3939")
            };
            let srp = SrpServerSession::start("Pair-Setup", pin).ok()?;
            let m2 = tlv8_encode(&[
                (TLV_STATE, &[0x02]),
                (TLV_SALT, srp.salt()),
                (TLV_PUBLIC_KEY, srp.public_b()),
            ]);
            *pending_srp = Some(PendingPairSetup::AwaitingM3 {
                srp,
                transient: is_transient,
            });
            Some((m2, None, false))
        }
        3 => {
            let PendingPairSetup::AwaitingM3 { srp, transient } = pending_srp.take()? else {
                return None;
            };
            let client_a = tlv8_find(&tlvs, TLV_PUBLIC_KEY)?;
            let client_m1 = tlv8_find(&tlvs, TLV_PROOF)?;
            match srp.verify_client(client_a, client_m1) {
                Ok((m2_proof, session_key)) => {
                    let m4 = tlv8_encode(&[(TLV_STATE, &[0x04]), (TLV_PROOF, &m2_proof)]);
                    if transient {
                        let cipher = HapCipher::from_srp_session_key_server(&session_key).ok()?;
                        Some((m4, Some(cipher), false))
                    } else {
                        *pending_srp = Some(PendingPairSetup::AwaitingM5 { session_key });
                        Some((m4, None, false))
                    }
                }
                Err(_) => {
                    // HAP Authentication error (0x02)
                    let err_m4 = tlv8_encode(&[(TLV_STATE, &[0x04]), (TLV_ERROR, &[0x02])]);
                    Some((err_m4, None, true))
                }
            }
        }
        5 => {
            let PendingPairSetup::AwaitingM5 { session_key } = pending_srp.take()? else {
                return None;
            };
            let enc_m5 = tlv8_find(&tlvs, TLV_ENCRYPTED_DATA)?;
            let server_id = receiver_server_id(cfg.lan_ip);
            match handle_pair_setup_m5_server(&session_key, &server_id, &cfg.ed25519_seed, enc_m5) {
                Ok(res) => {
                    let (ack_tx, ack_rx) = mpsc::sync_channel(1);
                    if cfg
                        .pair_tx
                        .send(PairRegister {
                            client_id: res.client_id,
                            client_ltpk: res.client_ltpk,
                            ack: ack_tx,
                        })
                        .is_ok()
                    {
                        let _ = ack_rx.recv_timeout(Duration::from_secs(2));
                    }
                    cfg.lockout.record_success();
                    Some((res.m6_tlv, None, false))
                }
                Err(_) => {
                    let err_m6 = tlv8_encode(&[(TLV_STATE, &[0x06]), (TLV_ERROR, &[0x02])]);
                    Some((err_m6, None, true))
                }
            }
        }
        _ => None,
    }
}

fn handle_pair_verify(
    body: &[u8],
    cfg: &SharedConfig,
    pending_pv: &mut Option<PairVerifyServer>,
) -> Option<(Vec<u8>, Option<HapCipher>, bool)> {
    let tlvs = tlv8_decode(body).ok()?;
    let state = tlv8_find(&tlvs, TLV_STATE).and_then(|s| s.first().copied())?;
    let server_id = receiver_server_id(cfg.lan_ip);
    match state {
        1 => {
            let client_pub = tlv8_find(&tlvs, TLV_PUBLIC_KEY)?;
            let (pv, m2) = PairVerifyServer::start(&server_id, &cfg.ed25519_seed, client_pub).ok()?;
            *pending_pv = Some(pv);
            Some((m2, None, false))
        }
        3 => {
            let pv = pending_pv.take()?;
            let enc = tlv8_find(&tlvs, TLV_ENCRYPTED_DATA)?;
            let require_paired = cfg.mode == ReceiverMode::AskFirst;
            match pv.finish_with_lookup(enc, require_paired, |client_id| {
                cfg.paired_clients
                    .iter()
                    .find(|c| c.client_id.as_slice() == client_id)
                    .map(|c| c.client_ltpk)
            }) {
                Ok((m4, cipher)) => Some((m4, Some(cipher), false)),
                Err(_) => {
                    let err_m4 = tlv8_encode(&[(TLV_STATE, &[0x04]), (TLV_ERROR, &[0x02])]);
                    Some((err_m4, None, true))
                }
            }
        }
        _ => None,
    }
}

fn write_response(
    stream: &mut TcpStream,
    cipher: &mut Option<HapCipher>,
    status_line: &str,
    cseq: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), String> {
    let mut raw = Vec::with_capacity(256 + body.len());
    raw.extend_from_slice(status_line.as_bytes());
    raw.extend_from_slice(b"\r\n");
    if let Some(c) = cseq {
        raw.extend_from_slice(format!("CSeq: {c}\r\n").as_bytes());
    }
    for (k, v) in headers {
        raw.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    raw.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    raw.extend_from_slice(body);

    if let Some(c) = cipher.as_mut() {
        let wire = c.encrypt_blocks(&raw)?;
        stream
            .write_all(&wire)
            .map_err(|e| format!("encrypted write failed: {e}"))?;
    } else {
        stream
            .write_all(&raw)
            .map_err(|e| format!("write failed: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush failed: {e}"))
}

fn fill_plaintext(
    stream: &mut TcpStream,
    cipher: &mut Option<HapCipher>,
    plain_buf: &mut Vec<u8>,
    enc_buf: &mut Vec<u8>,
) -> Result<usize, std::io::Error> {
    let mut tmp = [0u8; 4096];
    let n = stream.read(&mut tmp)?;
    if n == 0 {
        return Ok(0);
    }
    if let Some(c) = cipher.as_mut() {
        enc_buf.extend_from_slice(&tmp[..n]);
        let mut produced = 0usize;
        while enc_buf.len() >= 2 {
            let block_len = u16::from_le_bytes([enc_buf[0], enc_buf[1]]) as usize;
            if block_len == 0 || block_len > HAP_BLOCK_MAX {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid HAP block length",
                ));
            }
            let frame_len = 2 + block_len + 16;
            if enc_buf.len() < frame_len {
                break;
            }
            let frame: Vec<u8> = enc_buf.drain(..frame_len).collect();
            let pt = c
                .decrypt_blocks(&frame)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            produced += pt.len();
            plain_buf.extend_from_slice(&pt);
        }
        Ok(produced.max(1))
    } else {
        plain_buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }
}

fn read_next_request(
    stream: &mut TcpStream,
    cipher: &mut Option<HapCipher>,
    plain_buf: &mut Vec<u8>,
    enc_buf: &mut Vec<u8>,
    stop: &AtomicBool,
    peer_stop: &AtomicBool,
) -> Result<Option<(RtspRequest, Vec<u8>)>, String> {
    let idle_deadline = Instant::now() + IDLE_CONN_TIMEOUT;
    let mut req_deadline: Option<Instant> = None;

    let hdr_end = loop {
        if let Some(pos) = plain_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if is_stopped(stop, peer_stop) {
            return Ok(None);
        }
        if let Some(dl) = req_deadline
            && Instant::now() >= dl
        {
            return Err("request header timed out".into());
        }
        if plain_buf.is_empty() && enc_buf.is_empty() && Instant::now() >= idle_deadline {
            return Ok(None);
        }
        match fill_plaintext(stream, cipher, plain_buf, enc_buf) {
            Ok(0) => {
                if plain_buf.is_empty() && enc_buf.is_empty() {
                    return Ok(None);
                }
                return Err("EOF before header end".into());
            }
            Ok(_) => {
                if req_deadline.is_none() && (!plain_buf.is_empty() || !enc_buf.is_empty()) {
                    req_deadline = Some(Instant::now() + REQUEST_DEADLINE);
                }
                if plain_buf.len() > MAX_RTSP_HEADER_BYTES {
                    return Err("header too large".into());
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.to_string()),
        }
    };

    let hdr_bytes: Vec<u8> = plain_buf.drain(..hdr_end + 4).collect();
    let req = RtspRequest::parse(&hdr_bytes)?;
    let is_photo = req.method == "PUT" && req.uri.starts_with("/photo");
    let max_body = if is_photo {
        MAX_PHOTO_BODY_BYTES
    } else {
        MAX_CONTROL_BODY_BYTES
    };
    let mut content_len: Option<usize> = None;
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("Content-Length") {
            if content_len.is_some() {
                return Err("duplicate Content-Length header".into());
            }
            let parsed = v
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length".to_string())?;
            if parsed > max_body {
                return Err("request body exceeds limit".into());
            }
            content_len = Some(parsed);
        }
    }
    let content_len = content_len.unwrap_or(0);

    let body_deadline = Instant::now() + REQUEST_DEADLINE;
    while plain_buf.len() < content_len {
        if is_stopped(stop, peer_stop) || Instant::now() >= body_deadline {
            return Err("request body timed out".into());
        }
        match fill_plaintext(stream, cipher, plain_buf, enc_buf) {
            Ok(0) => return Err("premature EOF in request body".into()),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let body: Vec<u8> = plain_buf.drain(..content_len).collect();
    Ok(Some((req, body)))
}

pub fn build_airplay_info_bplist(device_name: &str, ip: Ipv4Addr, pk: &[u8; 32]) -> Vec<u8> {
    build_airplay_info_bplist_with_flags(device_name, ip, pk, 4)
}

fn build_airplay_info_bplist_with_flags(
    device_name: &str,
    ip: Ipv4Addr,
    pk: &[u8; 32],
    status_flags: u64,
) -> Vec<u8> {
    let server_id = receiver_server_id(ip);
    let mut display = plist::Dictionary::new();
    display.insert("height".into(), plist::Value::Integer(1080.into()));
    display.insert("width".into(), plist::Value::Integer(1920.into()));
    display.insert("refreshRate".into(), plist::Value::Real(60.0));
    display.insert("overscanned".into(), plist::Value::Boolean(false));

    let mut root = plist::Dictionary::new();
    root.insert("deviceID".into(), plist::Value::String(server_id));
    root.insert("features".into(), plist::Value::Integer(130_367_356_919u64.into()));
    root.insert("model".into(), plist::Value::String("MacBookPro18,1".into()));
    root.insert("name".into(), plist::Value::String(device_name.to_string()));
    root.insert("sourceVersion".into(), plist::Value::String("220.68".into()));
    root.insert("statusFlags".into(), plist::Value::Integer(status_flags.into()));
    root.insert("vv".into(), plist::Value::Integer(2.into()));
    root.insert("pk".into(), plist::Value::Data(pk.to_vec()));
    root.insert(
        "displays".into(),
        plist::Value::Array(vec![plist::Value::Dictionary(display)]),
    );

    let mut out = Vec::with_capacity(512);
    let _ = plist::Value::Dictionary(root).to_writer_binary(&mut out);
    out
}

fn build_playback_info_bplist() -> Vec<u8> {
    let mut root = plist::Dictionary::new();
    root.insert("readyToPlay".into(), plist::Value::Boolean(true));
    root.insert("rate".into(), plist::Value::Real(1.0));
    root.insert("duration".into(), plist::Value::Real(0.0));
    root.insert("position".into(), plist::Value::Real(0.0));
    let mut out = Vec::with_capacity(128);
    let _ = plist::Value::Dictionary(root).to_writer_binary(&mut out);
    out
}

pub(crate) fn detect_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 80))
        .ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if is_lan_ipv4(ip) && !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

struct MdnsResponder {
    device_name: String,
    hostname: String,
    port: u16,
    lan_ip: Option<Ipv4Addr>,
    sock: Option<UdpSocket>,
    last_reply: Option<Instant>,
}

impl MdnsResponder {
    fn new(device_name: &str, port: u16) -> Self {
        let safe_host: String = device_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(63)
            .collect();
        let trimmed = safe_host.trim_matches('-');
        let hostname = if trimmed.is_empty() {
            "renkuos.local".to_string()
        } else {
            format!("{}.local", trimmed.to_ascii_lowercase())
        };
        Self {
            device_name: device_name.to_string(),
            hostname,
            port,
            lan_ip: None,
            sock: None,
            last_reply: None,
        }
    }

    fn ensure_socket(&mut self) -> Option<Ipv4Addr> {
        let current_ip = detect_lan_ipv4()?;
        if self.lan_ip != Some(current_ip) || self.sock.is_none() {
            self.lan_ip = Some(current_ip);
            self.sock = open_mdns_socket(current_ip);
        }
        self.sock.is_some().then_some(current_ip)
    }

    fn announce(&mut self, ttl: u32) {
        let Some(ip) = self.ensure_socket() else {
            return;
        };
        let Some(ref sock) = self.sock else {
            return;
        };
        let target = SocketAddrV4::new(MDNS_ADDR, MDNS_PORT);
        if let Ok(pkt) =
            encode_airplay_announcement(&self.device_name, &self.hostname, ip, self.port, ttl)
        {
            let _ = sock.send_to(&pkt, target);
        }
        if let Ok(pkt) =
            encode_raop_announcement(&self.device_name, &self.hostname, ip, self.port, ttl)
        {
            let _ = sock.send_to(&pkt, target);
        }
    }

    fn stop_advertising(&mut self) {
        if self.sock.is_some() {
            self.announce(0);
            self.sock = None;
        }
    }

    fn poll_and_respond(&mut self) {
        let Some(ref sock) = self.sock else {
            return;
        };
        let mut buf = [0u8; MAX_MDNS_PACKET_BYTES];
        let mut should_reply = false;
        for _ in 0..8 {
            match sock.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if let std::net::SocketAddr::V4(v4) = src
                        && is_lan_ipv4(*v4.ip())
                        && query_matches_airplay(&buf[..n], &self.hostname)
                    {
                        should_reply = true;
                    }
                }
                Err(_) => break,
            }
        }
        if should_reply {
            let throttled = self
                .last_reply
                .is_some_and(|t| t.elapsed() < Duration::from_secs(1));
            if !throttled {
                self.last_reply = Some(Instant::now());
                self.announce(120);
            }
        }
    }
}

fn open_mdns_socket(lan_ip: Ipv4Addr) -> Option<UdpSocket> {
    let (sock, on_mdns_port) =
        match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT)) {
            Ok(s) => (s, true),
            Err(_) => (
                UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).ok()?,
                false,
            ),
        };
    let _ = sock.set_nonblocking(true);
    let _ = sock.set_multicast_ttl_v4(255);
    let _ = sock.set_multicast_loop_v4(false);
    if on_mdns_port {
        let _ = sock.join_multicast_v4(&MDNS_ADDR, &lan_ip);
    }
    Some(sock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airplay_client::AirPlayClient;

    #[test]
    fn receiver_accepts_play_when_enabled_and_rejects_when_off() {
        let mut srv =
            ReceiverServer::start(0, ReceiverMode::CurrentNetwork, "RenkuOS-Test".into()).unwrap();
        let port = srv.port;

        // 1. Play succeeds when CurrentNetwork mode is active
        let resp =
            AirPlayClient::send_legacy_play(Ipv4Addr::LOCALHOST, port, "http://192.168.1.5/v.mp4")
                .unwrap();
        assert_eq!(resp.status_code, 200);

        // 2. Non-http(s) URL is rejected with 400 Bad Request
        let bad_url =
            AirPlayClient::send_legacy_play(Ipv4Addr::LOCALHOST, port, "file:///etc/passwd")
                .unwrap();
        assert_eq!(bad_url.status_code, 400);

        let mut got_play = false;
        for _ in 0..20 {
            if let Some(ReceiverEvent::PlayRequested { url, .. }) = srv.try_recv_event() {
                assert_eq!(url, "http://192.168.1.5/v.mp4");
                got_play = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got_play, "expected ReceiverEvent::PlayRequested");

        // 3. Switching ReceiverMode::Off causes 403 Forbidden
        srv.set_mode(ReceiverMode::Off);
        thread::sleep(Duration::from_millis(40));
        let denied =
            AirPlayClient::send_legacy_play(Ipv4Addr::LOCALHOST, port, "http://192.168.1.5/v.mp4")
                .unwrap();
        assert_eq!(denied.status_code, 403);

        srv.shutdown();
    }

    #[test]
    fn airplay2_client_hap_pairs_and_pushes_encrypted_photo_to_receiver() {
        let mut srv =
            ReceiverServer::start(0, ReceiverMode::CurrentNetwork, "RenkuOS-AirPlay".into())
                .unwrap();
        let port = srv.port;

        // 1. GET /info returns valid Apple binary plist (bplist00) with MacBookPro18,1
        let info = AirPlayClient::probe_info(Ipv4Addr::LOCALHOST, port).unwrap();
        assert_eq!(info.status_code, 200);
        assert!(info.body.starts_with(b"bplist00"), "expected binary plist");
        let parsed: plist::Value = plist::from_bytes(&info.body).unwrap();
        let dict = parsed.as_dictionary().unwrap();
        assert_eq!(
            dict.get("model").and_then(|v| v.as_string()),
            Some("MacBookPro18,1")
        );

        // 2. Full HAP Transient Pairing (M1-M4 SRP-6a + ChaCha20-Poly1305)
        let mut client =
            AirPlayClient::connect_hap_transient(Ipv4Addr::LOCALHOST, port, None).unwrap();
        assert!(client.is_encrypted());

        // 3. Encrypted OPTIONS *
        let opt = client.send_options().unwrap();
        assert_eq!(opt.status_code, 200);

        // 4. Encrypted PUT /photo with a real JPEG
        let fake_jpg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];
        let photo_resp = client.send_photo(&fake_jpg).unwrap();
        assert_eq!(photo_resp.status_code, 200);

        // 5. Encrypted POST /stop
        let stop_resp = client.send_stop().unwrap();
        assert_eq!(stop_resp.status_code, 200);

        let mut got_photo = false;
        let mut got_stop = false;
        for _ in 0..30 {
            while let Some(ev) = srv.try_recv_event() {
                match ev {
                    ReceiverEvent::PhotoReceived { image_bytes, .. } => {
                        assert_eq!(image_bytes, fake_jpg);
                        got_photo = true;
                    }
                    ReceiverEvent::Stopped { .. } => got_stop = true,
                    _ => {}
                }
            }
            if got_photo && got_stop {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got_photo, "expected ReceiverEvent::PhotoReceived");
        assert!(got_stop, "expected ReceiverEvent::Stopped");

        srv.shutdown();
    }

    #[test]
    fn receiver_server_disconnect_peer_closes_active_session() {
        let mut srv =
            ReceiverServer::start(0, ReceiverMode::AskFirst, "RenkuOS-Decline".into()).unwrap();
        srv.set_pin(Some("4242".into()));
        let port = srv.port;
        // Let control loop process SetPin before pairing.
        thread::sleep(Duration::from_millis(40));

        let pending = AirPlayClient::begin_hap_pin_pairing(Ipv4Addr::LOCALHOST, port).unwrap();
        let mut client = pending.finish_with_pin("4242").unwrap();
        let fake_jpg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];
        assert_eq!(client.send_photo(&fake_jpg).unwrap().status_code, 200);

        // User declines peer -> server disconnects active keep-alive connection cleanly.
        srv.disconnect_peer(Ipv4Addr::LOCALHOST);
        let mut disconnected = false;
        for _ in 0..20 {
            thread::sleep(Duration::from_millis(35));
            if client.send_options().is_err() {
                disconnected = true;
                break;
            }
        }
        assert!(
            disconnected,
            "disconnect_peer must tear down the peer's active HAP session"
        );

        srv.shutdown();
    }
}
