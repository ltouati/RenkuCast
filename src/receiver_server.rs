// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust RenkuCast Receiver network service:
//! - TCP HTTP/RTSP receiver (`GET /info`, `OPTIONS *`, `POST /play`, `POST /stop`)
//! - Strict LAN-only access, URL validation, peer-owned session control, and
//!   total per-request deadlines (Slowloris-resistant, instant non-blocking shutdown)
//! - Channel-driven architecture (zero `Arc<Mutex>`, owned state inside worker)

#![forbid(unsafe_code)]

use crate::airplay::{MAX_RTSP_HEADER_BYTES, RtspRequest, constant_time_eq};
use crate::mdns::{
    CastProtocol, MDNS_ADDR, MDNS_PORT, encode_a_announcement,
};
use crate::receiver::{ReceiverMode, is_lan_ipv4};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_BODY_BYTES: usize = 64 * 1024;
const REQUEST_DEADLINE: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverEvent {
    Listening { port: u16 },
    PlayRequested { peer_ip: Ipv4Addr, url: String },
    Stopped { peer_ip: Ipv4Addr },
    Rejected { peer_ip: Ipv4Addr, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverControl {
    SetMode(ReceiverMode),
    SetPin(Option<String>),
}

struct WorkerState {
    mode: ReceiverMode,
    required_pin: Option<String>,
    active_peer: Option<Ipv4Addr>,
}

pub struct ReceiverServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    ctrl_tx: Sender<ReceiverControl>,
    event_rx: Receiver<ReceiverEvent>,
    worker: Option<JoinHandle<()>>,
}

impl ReceiverServer {
    /// Starts the RenkuCast Receiver listener on `0.0.0.0:<port>` (`0` for ephemeral)
    /// and announces our LAN IP via mDNS when enabled.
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

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let (ctrl_tx, ctrl_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let _ = event_tx.send(ReceiverEvent::Listening { port: actual_port });

        let worker = thread::spawn(move || {
            let mut state = WorkerState {
                mode: initial_mode,
                required_pin: None,
                active_peer: None,
            };
            if state.mode != ReceiverMode::Off {
                announce_mdns_once(&device_name);
            }
            while !stop_bg.load(Ordering::Acquire) {
                while let Ok(cmd) = ctrl_rx.try_recv() {
                    match cmd {
                        ReceiverControl::SetMode(next) => {
                            let turned_on =
                                state.mode == ReceiverMode::Off && next != ReceiverMode::Off;
                            state.mode = next;
                            if next == ReceiverMode::Off {
                                state.active_peer = None;
                            } else if turned_on {
                                announce_mdns_once(&device_name);
                            }
                        }
                        ReceiverControl::SetPin(pin) => {
                            state.required_pin = pin;
                        }
                    }
                }
                match listener.accept() {
                    Ok((stream, addr)) => {
                        let IpAddr::V4(peer_ip) = addr.ip() else {
                            continue;
                        };
                        handle_client(stream, peer_ip, &mut state, &device_name, &stop_bg, &event_tx);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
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

fn handle_client(
    mut stream: TcpStream,
    peer_ip: Ipv4Addr,
    state: &mut WorkerState,
    device_name: &str,
    stop: &AtomicBool,
    event_tx: &Sender<ReceiverEvent>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    if !is_lan_ipv4(peer_ip) || state.mode == ReceiverMode::Off {
        let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        let _ = event_tx.send(ReceiverEvent::Rejected {
            peer_ip,
            reason: if state.mode == ReceiverMode::Off {
                "Receiver is Off".into()
            } else {
                "Non-LAN peer refused".into()
            },
        });
        return;
    }

    let Ok((req, body)) = read_http_or_rtsp(&mut stream, stop) else {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        return;
    };

    match (req.method.as_str(), req.uri.as_str()) {
        ("GET", "/info") => {
            let json = serde_json::json!({
                "name": device_name,
                "model": "RenkuOS",
                "protocols": [CastProtocol::AirPlay.label(), CastProtocol::GoogleCast.label()],
                "mode": state.mode.label(),
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                json.len(),
                json
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        ("OPTIONS", "*") => {
            let resp = "RTSP/1.0 200 OK\r\nPublic: OPTIONS, GET, POST, TEARDOWN\r\nContent-Length: 0\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        }
        ("POST", "/play") => {
            if let Some(expected_pin) = &state.required_pin {
                let supplied = req
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("X-Renku-PIN"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                if !constant_time_eq(expected_pin.as_bytes(), supplied.as_bytes()) {
                    let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
                    let _ = event_tx.send(ReceiverEvent::Rejected {
                        peer_ip,
                        reason: "Invalid PIN".into(),
                    });
                    return;
                }
            }
            if let Some(owner) = state.active_peer
                && owner != peer_ip
            {
                let _ = stream.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n");
                return;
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
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                return;
            }
            state.active_peer = Some(peer_ip);
            let _ = event_tx.send(ReceiverEvent::PlayRequested { peer_ip, url });
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
        ("POST", "/stop") | ("TEARDOWN", _) => {
            if let Some(owner) = state.active_peer
                && owner != peer_ip
            {
                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
                return;
            }
            state.active_peer = None;
            let _ = event_tx.send(ReceiverEvent::Stopped { peer_ip });
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
        _ => {
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
    }
}

fn read_http_or_rtsp(stream: &mut TcpStream, stop: &AtomicBool) -> Result<(RtspRequest, Vec<u8>), String> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Err("request header timed out".into());
        }
        match stream.read(&mut tmp) {
            Ok(0) => return Err("EOF before header end".into()),
            Ok(n) => {
                if buf.len().saturating_add(n) > MAX_RTSP_HEADER_BYTES {
                    return Err("header too large".into());
                }
                buf.extend_from_slice(&tmp[..n]);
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
    let req = RtspRequest::parse(&buf[..hdr_end + 4])?;
    let mut content_len = 0usize;
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("Content-Length") {
            let parsed = v
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length".to_string())?;
            if parsed > MAX_BODY_BYTES {
                return Err("request body exceeds limit".into());
            }
            content_len = parsed;
        }
    }
    let mut body = buf[hdr_end + 4..].to_vec();
    if body.len() > content_len {
        body.truncate(content_len);
    }
    while body.len() < content_len {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Err("request body timed out".into());
        }
        match stream.read(&mut tmp) {
            Ok(0) => return Err("premature EOF in request body".into()),
            Ok(n) => {
                let need = (content_len - body.len()).min(n);
                body.extend_from_slice(&tmp[..need]);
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
    }
    Ok((req, body))
}

fn detect_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // Connect to an RFC 1918 LAN target without sending packets to query local route IP.
    sock.connect(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 80))
        .ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if is_lan_ipv4(ip) && !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

fn announce_mdns_once(device_name: &str) {
    let Some(lan_ip) = detect_lan_ipv4() else {
        return;
    };
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) else {
        return;
    };
    let target = SocketAddrV4::new(MDNS_ADDR, MDNS_PORT);
    let safe_host: String = device_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let host = if safe_host.is_empty() {
        "renkuos.local".to_string()
    } else {
        format!("{safe_host}.local")
    };
    if let Ok(pkt) = encode_a_announcement(&host, lan_ip, 120) {
        let _ = sock.send_to(&pkt, target);
    }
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
}
