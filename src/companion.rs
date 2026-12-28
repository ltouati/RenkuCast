// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Optional external AirPlay Screen Mirroring companion supervisor (`uxplay`).
//! Keeps `renku-cast` 100% MIT and `#![forbid(unsafe_code)]` while allowing
//! users who install a GPLv3 `uxplay` companion package to get full iPhone
//! FairPlay Screen Mirroring directly from the Cast Receive tab.
//!
//! Launches `uxplay` on fixed port 7000 and pairs it with our pure-Rust LAN
//! Bonjour mDNS announcer (matching MAC ID and live `GET /info` Ed25519 `pk`)
//! so iPhone/macOS discovery works reliably even when Haiku's `mdnsd` does not
//! send multicast out the Wi-Fi interface.

#![forbid(unsafe_code)]

use crate::airplay_client::AirPlayClient;
use crate::hap::csprng_bytes;
use crate::mdns::{
    AirPlayTxtOptions, MAX_MDNS_PACKET_BYTES, MDNS_ADDR, MDNS_PORT, build_airplay_registration,
    build_raop_registration, device_mac_hex, encode_airplay_announcement_with_options,
    encode_raop_announcement_with_options, query_matches_airplay,
};
use renku_mdns::client::MdnsClient;
use crate::receiver::{ReceiverMode, is_lan_ipv4};
use crate::receiver_server::detect_lan_ipv4;
use renku_kit::os_util::{create_private_new_file, open_private_file_trunc, user_home_dir};
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const COMPANION_PATHS: &[&str] = &[
    "/boot/system/bin/uxplay",
    "/boot/home/config/non-packaged/bin/uxplay",
];
const COMPANION_PORT: u16 = 7000;
const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 1024;
const MAX_HEADERS_PER_PART: usize = 16;
const FRAME_CHUNK_BYTES: usize = 64 * 1024;
const FRAME_CHANNEL_CAP: usize = 2;
const MAX_LOG_BYTES: usize = 256 * 1024;
const PART_DEADLINE: Duration = Duration::from_secs(3);
const IDLE_STREAM_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_TIMEOUT: Duration = Duration::from_millis(250);

/// Returns the user-private cache directory (`0o700`) used for ephemeral
/// companion register files and bounded diagnostic logs.
pub fn private_cache_dir() -> PathBuf {
    #[cfg(target_os = "haiku")]
    {
        user_home_dir("/boot/home").join("config/cache/renku-cast")
    }
    #[cfg(not(target_os = "haiku"))]
    {
        user_home_dir("/tmp").join(".cache/renku-cast")
    }
}

/// Private (`0o600`), symlink-safe (`O_NOFOLLOW | O_NONBLOCK`), size-capped
/// diagnostic log writer shared across background threads without locks.
pub struct BoundedLog {
    file: File,
    written: Arc<AtomicUsize>,
}

impl BoundedLog {
    pub fn open_private(filename: &str) -> Option<Self> {
        if filename.is_empty()
            || filename.contains('/')
            || filename.contains('\\')
            || filename.contains("..")
        {
            return None;
        }
        let path = private_cache_dir().join(filename);
        let file = open_private_file_trunc(&path).ok()?;
        Some(Self {
            file,
            written: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn try_clone(&self) -> Option<Self> {
        Some(Self {
            file: self.file.try_clone().ok()?,
            written: Arc::clone(&self.written),
        })
    }

    pub fn write_line(&mut self, tag: &str, msg: &str) {
        let line = format!("[{tag}] {msg}\n");
        let len = line.len();
        let prev = self.written.fetch_add(len, Ordering::Relaxed);
        if prev.saturating_add(len) > MAX_LOG_BYTES {
            return;
        }
        let _ = self.file.write_all(line.as_bytes());
        let _ = self.file.flush();
    }
}

fn log_line(log: &mut Option<BoundedLog>, msg: &str) {
    if let Some(l) = log.as_mut() {
        l.write_line("renku-cast", msg);
    }
}

struct RegFileGuard(Option<PathBuf>);

impl RegFileGuard {
    fn path(&self) -> Option<&Path> {
        self.0.as_deref()
    }

    fn disarm(&mut self) -> Option<PathBuf> {
        self.0.take()
    }
}

impl Drop for RegFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn generate_session_boundary() -> Result<String, String> {
    let rnd: [u8; 8] = csprng_bytes()?;
    Ok(format!("renku-{}", hex_encode(&rnd)))
}

/// Returns the path to an installed `uxplay` companion binary, if present.
pub fn find_companion_binary() -> Option<PathBuf> {
    COMPANION_PATHS
        .iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .map(PathBuf::from)
}

pub struct CompanionReceiver {
    child: Option<Child>,
    stop: Arc<AtomicBool>,
    stream_ended: Arc<AtomicBool>,
    announcer: Option<JoinHandle<()>>,
    frame_worker: Option<JoinHandle<()>>,
    frame_rx: Receiver<Vec<u8>>,
    reg_file: Option<PathBuf>,
}

impl CompanionReceiver {
    /// Starts the external `uxplay` companion process on port 7000 with
    /// `UXPLAY_NO_DNSSD=1` together with our pure-Rust LAN Bonjour mDNS responder.
    pub fn start(
        binary: &Path,
        device_name: &str,
        mode: ReceiverMode,
        pin: Option<&str>,
    ) -> Result<Self, String> {
        if mode == ReceiverMode::Off {
            return Err("companion receiver not started in Off mode".into());
        }

        let safe_name: String = device_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == ' ' || *c == '-')
            .take(48)
            .collect();
        let trimmed = safe_name.trim_matches(|c: char| c.is_whitespace() || c == '-');
        let name = if trimmed.is_empty() {
            "RenkuOS"
        } else {
            trimmed
        };

        let lan_ip = detect_lan_ipv4().unwrap_or(Ipv4Addr::LOCALHOST);
        let (mac, _) = device_mac_hex(lan_ip);

        // Prepare private register file and CSPRNG boundary BEFORE spawning worker threads
        // so early failures never leak threads or files.
        let mut reg_guard = if mode == ReceiverMode::AskFirst {
            RegFileGuard(Some(prepare_empty_register_file()?))
        } else {
            RegFileGuard(None)
        };
        let boundary = generate_session_boundary()?;

        let frame_listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("failed to bind companion frame listener: {e}"))?;
        let frame_port = frame_listener
            .local_addr()
            .map_err(|e| format!("failed to query companion frame port: {e}"))?
            .port();
        let _ = frame_listener.set_nonblocking(true);

        let mut log_file = BoundedLog::open_private("companion.log");
        log_line(
            &mut log_file,
            &format!(
                "starting uxplay binary={} name={name} lan_ip={lan_ip} mac={mac} port={COMPANION_PORT} mode={mode:?}",
                binary.display()
            ),
        );

        let stop = Arc::new(AtomicBool::new(false));
        let stream_ended = Arc::new(AtomicBool::new(false));
        let (frame_tx, frame_rx) = mpsc::sync_channel::<Vec<u8>>(FRAME_CHANNEL_CAP);
        let stop_frames = Arc::clone(&stop);
        let ended_frames = Arc::clone(&stream_ended);
        let mut frame_log = log_file.as_ref().and_then(|l| l.try_clone());
        let boundary_worker = boundary.clone();
        let frame_worker = thread::spawn(move || {
            let mut frame_count: u64 = 0;
            while !stop_frames.load(Ordering::Acquire) {
                match frame_listener.accept() {
                    Ok((mut stream, _peer)) => {
                        log_line(&mut frame_log, "frame stream connected");
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                        handle_frame_stream(
                            &mut stream,
                            &boundary_worker,
                            &stop_frames,
                            &frame_tx,
                            &ended_frames,
                            &mut frame_count,
                            &mut frame_log,
                        );
                        log_line(&mut frame_log, "frame stream closed");
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => break,
                }
            }
        });

        let video_sink = format!(
            "jpegenc quality=70 ! multipartmux boundary={boundary} ! tcpclientsink host=127.0.0.1 port={frame_port}"
        );

        let mut cmd = Command::new(binary);
        // `-p` with no argument selects standard AirPlay ports:
        // TCP 7000 (RTSP/AirPlay control), TCP 7100 (mirror video), UDP 6000/6001/7011.
        cmd.env("UXPLAY_NO_DNSSD", "1")
            .arg("-n")
            .arg(name)
            .arg("-nh")
            .arg("-p")
            .arg("-m")
            .arg(&mac)
            .arg("-vs")
            .arg(&video_sink)
            .arg("-vsync")
            .arg("no")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if mode == ReceiverMode::AskFirst {
            if let Some(p) = pin.filter(|s| s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()))
            {
                cmd.arg("-pin").arg(p);
            } else {
                cmd.arg("-pin");
            }
            if let Some(reg_path) = reg_guard.path() {
                cmd.arg("-reg").arg(reg_path);
            }
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                log_line(&mut log_file, &format!("spawn failed: {e}"));
                stop.store(true, Ordering::Release);
                let _ = frame_worker.join();
                return Err(format!("failed to launch companion receiver: {e}"));
            }
        };

        // Give uxplay a brief window to bind; if it exited immediately, fail cleanly
        // so Cast falls back to its built-in pure-Rust receiver.
        thread::sleep(Duration::from_millis(350));
        if let Ok(Some(status)) = child.try_wait() {
            log_line(&mut log_file, &format!("uxplay exited immediately: {status}"));
            stop.store(true, Ordering::Release);
            let _ = frame_worker.join();
            return Err(format!("companion receiver exited immediately ({status})"));
        }

        // Probe uxplay's live GET /info binary plist so our mDNS TXT `pk` and
        // `features` match uxplay byte-for-byte (required by iOS Screen Mirroring).
        let (live_pk_hex, live_features) = probe_companion_info(COMPANION_PORT);
        log_line(
            &mut log_file,
            &format!(
                "probed pk={} features={}",
                live_pk_hex.as_deref().unwrap_or("<NONE - probe failed>"),
                live_features.as_deref().unwrap_or("<default>")
            ),
        );

        let stop_bg = Arc::clone(&stop);
        let name_owned = name.to_string();
        let mac_owned = mac;
        let require_pin = mode == ReceiverMode::AskFirst;
        let mut mdns_log = log_file.as_ref().and_then(|l| l.try_clone());
        let announcer = thread::spawn(move || {
            let safe_host: String = name_owned
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-')
                .take(63)
                .collect();
            let host_trim = safe_host.trim_matches('-');
            let hostname = if host_trim.is_empty() {
                "renkuos.local".to_string()
            } else {
                format!("{}.local", host_trim.to_ascii_lowercase())
            };

            // Wait briefly for a LAN interface if Wi-Fi is still associating.
            let ip = loop {
                if stop_bg.load(Ordering::Acquire) {
                    return;
                }
                if let Some(found) = detect_lan_ipv4() {
                    break found;
                }
                log_line(&mut mdns_log, "waiting for LAN IPv4 before starting mDNS announcer");
                thread::sleep(Duration::from_millis(500));
            };

            // Prefer shared renku-mdnsd daemon when available to avoid UDP 5353 conflicts
            let mdns_client = MdnsClient::default();
            if mdns_client.ping().is_ok() {
                let opts = AirPlayTxtOptions {
                    pk_hex: live_pk_hex.as_deref(),
                    require_pin,
                    features_override: live_features.as_deref(),
                    device_mac_override: Some(mac_owned.as_str()),
                };
                let ap_reg = build_airplay_registration(
                    &name_owned,
                    &hostname,
                    ip,
                    COMPANION_PORT,
                    120,
                    opts,
                );
                let raop_reg = build_raop_registration(
                    &name_owned,
                    &hostname,
                    ip,
                    COMPANION_PORT,
                    120,
                    opts,
                );
                let ap_inst = ap_reg.full_instance_name();
                let raop_inst = raop_reg.full_instance_name();
                if mdns_client.register(ap_reg).is_ok() && mdns_client.register(raop_reg).is_ok() {
                    log_line(
                        &mut mdns_log,
                        &format!("registered AirPlay + RAOP via shared renku-mdnsd ip={ip}"),
                    );
                    while !stop_bg.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(250));
                    }
                    let _ = mdns_client.unregister(&ap_inst);
                    let _ = mdns_client.unregister(&raop_inst);
                    return;
                }
            }

            let (sock, on_mdns_port) =
                match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT)) {
                    Ok(s) => (s, true),
                    Err(_) => match UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) {
                        Ok(s) => (s, false),
                        Err(_) => {
                            log_line(&mut mdns_log, "mDNS bind failed completely");
                            return;
                        }
                    },
                };
            log_line(
                &mut mdns_log,
                &format!("mDNS announcer ready ip={ip} port={COMPANION_PORT} on_5353={on_mdns_port}"),
            );
            let _ = sock.set_nonblocking(true);
            let _ = sock.set_multicast_ttl_v4(255);
            let _ = sock.set_multicast_loop_v4(false);
            if on_mdns_port {
                let _ = sock.join_multicast_v4(&MDNS_ADDR, &ip);
            }
            let target = SocketAddrV4::new(MDNS_ADDR, MDNS_PORT);

            let send_bundle = |ttl: u32| {
                let Some(cur_ip) = detect_lan_ipv4() else {
                    return;
                };
                let opts = AirPlayTxtOptions {
                    pk_hex: live_pk_hex.as_deref(),
                    require_pin,
                    features_override: live_features.as_deref(),
                    device_mac_override: Some(mac_owned.as_str()),
                };
                if let Ok(pkt) = encode_airplay_announcement_with_options(
                    &name_owned,
                    &hostname,
                    cur_ip,
                    COMPANION_PORT,
                    ttl,
                    opts,
                ) {
                    let _ = sock.send_to(&pkt, target);
                }
                if let Ok(pkt) = encode_raop_announcement_with_options(
                    &name_owned,
                    &hostname,
                    cur_ip,
                    COMPANION_PORT,
                    ttl,
                    opts,
                ) {
                    let _ = sock.send_to(&pkt, target);
                }
            };

            send_bundle(120);
            let mut last_sent = Instant::now();
            let mut last_reply: Option<Instant> = None;
            let mut buf = [0u8; MAX_MDNS_PACKET_BYTES];
            while !stop_bg.load(Ordering::Acquire) {
                if on_mdns_port {
                    let mut matched_src: Option<Ipv4Addr> = None;
                    for _ in 0..8 {
                        match sock.recv_from(&mut buf) {
                            Ok((n, src)) => {
                                if let std::net::SocketAddr::V4(v4) = src
                                    && is_lan_ipv4(*v4.ip())
                                    && query_matches_airplay(&buf[..n], &hostname)
                                {
                                    matched_src = Some(*v4.ip());
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if let Some(q_ip) = matched_src
                        && last_reply.is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
                    {
                        log_line(&mut mdns_log, &format!("replied to mDNS query from {q_ip}"));
                        last_reply = Some(Instant::now());
                        send_bundle(120);
                        last_sent = Instant::now();
                    }
                }
                if last_sent.elapsed() >= Duration::from_secs(10) {
                    send_bundle(120);
                    last_sent = Instant::now();
                }
                thread::sleep(Duration::from_millis(50));
            }
            send_bundle(0); // RFC 6762 goodbye
        });

        Ok(Self {
            child: Some(child),
            stop,
            stream_ended,
            announcer: Some(announcer),
            frame_worker: Some(frame_worker),
            frame_rx,
            reg_file: reg_guard.disarm(),
        })
    }

    /// Drains queued companion video frames and returns the most recent JPEG.
    pub fn try_recv_latest_frame(&self) -> Option<Vec<u8>> {
        let mut latest = None;
        while let Ok(jpg) = self.frame_rx.try_recv() {
            latest = Some(jpg);
        }
        latest
    }

    /// Returns `true` once when the active companion video stream closes
    /// (e.g. when the iPhone or Mac turns AirPlay Screen Mirroring off),
    /// draining any stale frames buffered from the ended session.
    pub fn take_stream_ended(&self) -> bool {
        if self.stream_ended.swap(false, Ordering::AcqRel) {
            while self.frame_rx.try_recv().is_ok() {}
            true
        } else {
            false
        }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(h) = self.announcer.take() {
            let _ = h.join();
        }
        if let Some(h) = self.frame_worker.take() {
            let _ = h.join();
        }
        if let Some(reg) = self.reg_file.take() {
            let _ = std::fs::remove_file(reg);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineRead {
    Line,
    EofOrStop,
    TooLong,
}

/// Reads a single `\n`-terminated header line up to `MAX_HEADER_LINE_BYTES`,
/// returning `Ok(LineRead::Line)` when a complete line was read,
/// `Ok(LineRead::EofOrStop)` on EOF/stop/deadline expiry, or
/// `Ok(LineRead::TooLong)` if the line exceeded `MAX_HEADER_LINE_BYTES`
/// (in which case the caller should close the stream rather than splitting it).
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    stop: &AtomicBool,
    deadline: Instant,
    out: &mut Vec<u8>,
) -> std::io::Result<LineRead> {
    out.clear();
    loop {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Ok(LineRead::EofOrStop);
        }
        let buf = match reader.fill_buf() {
            Ok([]) => {
                return Ok(if out.is_empty() {
                    LineRead::EofOrStop
                } else {
                    LineRead::Line
                });
            }
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                continue;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(pos + 1) > MAX_HEADER_LINE_BYTES {
                reader.consume(pos + 1);
                out.clear();
                return Ok(LineRead::TooLong);
            }
            out.extend_from_slice(&buf[..=pos]);
            reader.consume(pos + 1);
            return Ok(LineRead::Line);
        }
        let avail = buf.len();
        if out.len().saturating_add(avail) > MAX_HEADER_LINE_BYTES {
            reader.consume(avail);
            out.clear();
            return Ok(LineRead::TooLong);
        }
        out.extend_from_slice(buf);
        reader.consume(avail);
    }
}

fn read_exact_stoppable<R: Read>(
    reader: &mut R,
    stop: &AtomicBool,
    deadline: Instant,
    buf: &mut [u8],
) -> std::io::Result<bool> {
    let mut read_total = 0;
    while read_total < buf.len() {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Ok(false);
        }
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => return Ok(false),
            Ok(n) => read_total += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                continue;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn read_jpeg_payload_incremental<R: Read>(
    reader: &mut R,
    stop: &AtomicBool,
    deadline: Instant,
    len: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut soi = [0u8; 2];
    if !read_exact_stoppable(reader, stop, deadline, &mut soi)? {
        return Ok(None);
    }
    if soi != [0xFF, 0xD8] {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "multipart frame missing JPEG SOI marker",
        ));
    }
    let mut jpg = Vec::with_capacity(len.min(FRAME_CHUNK_BYTES));
    jpg.extend_from_slice(&soi);
    let mut remaining = len - 2;
    let mut chunk = [0u8; FRAME_CHUNK_BYTES];
    while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        if !read_exact_stoppable(reader, stop, deadline, &mut chunk[..to_read])? {
            return Ok(None);
        }
        jpg.extend_from_slice(&chunk[..to_read]);
        remaining -= to_read;
    }
    Ok(Some(jpg))
}

fn handle_frame_stream<R: Read>(
    reader: &mut R,
    boundary: &str,
    stop: &AtomicBool,
    frame_tx: &SyncSender<Vec<u8>>,
    stream_ended: &AtomicBool,
    total_frames: &mut u64,
    frame_log: &mut Option<BoundedLog>,
) {
    let mut session_frames: u64 = 0;
    parse_multipart_jpeg_stream(reader, boundary, stop, |jpg| {
        if session_frames == 0 {
            // Clear any unconsumed end-of-stream flag from an earlier session so
            // the UI poll task cannot mistake Session 1's end for Session 2's end.
            stream_ended.store(false, Ordering::Release);
        }
        session_frames += 1;
        *total_frames += 1;
        if *total_frames <= 5 || total_frames.is_multiple_of(60) {
            log_line(
                frame_log,
                &format!("decoded JPEG frame #{} ({} bytes)", *total_frames, jpg.len()),
            );
        }
        let _ = frame_tx.try_send(jpg);
    });
    if session_frames > 0 && !stop.load(Ordering::Acquire) {
        stream_ended.store(true, Ordering::Release);
    }
}

/// Parses a `multipartmux boundary=<boundary>` JPEG stream and invokes `on_frame`
/// for each valid JPEG frame (`<= MAX_FRAME_BYTES`). Rejects wrong boundaries,
/// overlong header lines, excessive header counts, and non-JPEG payloads.
fn parse_multipart_jpeg_stream<R: Read>(
    reader: &mut R,
    boundary: &str,
    stop: &AtomicBool,
    mut on_frame: impl FnMut(Vec<u8>),
) {
    let part_marker = format!("--{boundary}");
    let close_marker = format!("--{boundary}--");
    let mut br = BufReader::with_capacity(FRAME_CHUNK_BYTES, reader);
    let mut line = Vec::with_capacity(128);
    while !stop.load(Ordering::Acquire) {
        let idle_deadline = Instant::now() + IDLE_STREAM_TIMEOUT;
        match read_line_bounded(&mut br, stop, idle_deadline, &mut line) {
            Ok(LineRead::Line) => {}
            _ => break,
        }
        let trimmed = std::str::from_utf8(&line)
            .unwrap_or("")
            .trim_end_matches(['\r', '\n']);
        if trimmed == close_marker {
            break;
        }
        if trimmed != part_marker {
            continue;
        }
        let part_deadline = Instant::now() + PART_DEADLINE;
        let mut content_len: Option<usize> = None;
        let mut header_count = 0usize;
        loop {
            match read_line_bounded(&mut br, stop, part_deadline, &mut line) {
                Ok(LineRead::Line) => {}
                _ => return,
            }
            let h = std::str::from_utf8(&line)
                .unwrap_or("")
                .trim_end_matches(['\r', '\n']);
            if h.is_empty() {
                break;
            }
            header_count += 1;
            if header_count > MAX_HEADERS_PER_PART {
                return;
            }
            if let Some((k, v)) = h.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
        if let Some(len) = content_len
            && (4..=MAX_FRAME_BYTES).contains(&len)
        {
            match read_jpeg_payload_incremental(&mut br, stop, part_deadline, len) {
                Ok(Some(jpg)) => on_frame(jpg),
                _ => return,
            }
        }
    }
}

impl Drop for CompanionReceiver {
    fn drop(&mut self) {
        self.stop();
    }
}

fn prepare_empty_register_file() -> Result<PathBuf, String> {
    let dir = private_cache_dir();
    for _ in 0..8 {
        let rnd: [u8; 16] = csprng_bytes()?;
        let path = dir.join(format!("uxplay-{}.reg", hex_encode(&rnd)));
        match create_private_new_file(&path) {
            Ok(_) => return Ok(path),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("failed to prepare companion pairing register: {e}")),
        }
    }
    Err("failed to allocate unique companion pairing register".into())
}

fn format_features_txt(features: u64) -> String {
    let lo = (features & 0xFFFF_FFFF) as u32;
    let hi = (features >> 32) as u32;
    format!("0x{lo:X},0x{hi:X}")
}

fn probe_companion_info(port: u16) -> (Option<String>, Option<String>) {
    for _ in 0..4 {
        if let Ok(resp) = AirPlayClient::probe_info_with_timeout(Ipv4Addr::LOCALHOST, port, PROBE_TIMEOUT)
            && resp.status_code == 200
            && let Ok(plist::Value::Dictionary(dict)) = plist::from_bytes(&resp.body)
        {
            let pk_hex = dict
                .get("pk")
                .and_then(|v| v.as_data())
                .filter(|b| b.len() == 32)
                .map(hex_encode);
            let features = dict
                .get("features")
                .and_then(|v| v.as_unsigned_integer())
                .map(format_features_txt);
            if pk_hex.is_some() {
                return (pk_hex, features);
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_start_when_mode_is_off() {
        let res = CompanionReceiver::start(
            Path::new("/nonexistent"),
            "RenkuOS",
            ReceiverMode::Off,
            None,
        );
        assert!(res.is_err());
    }

    #[test]
    fn uses_standard_airplay_port_7000() {
        assert_eq!(COMPANION_PORT, 7000);
    }

    #[test]
    fn parses_multipart_jpeg_stream_and_rejects_oversized_frame() {
        let boundary = "renku-0123456789abcdef";
        let f1 = b"\xff\xd8\xff\xe0frame1\xff\xd9";
        let f2 = b"\xff\xd8\xff\xe0frame2_longer\xff\xd9";
        let mut stream = Vec::new();
        // Wrong boundary must be ignored
        stream.extend_from_slice(
            format!(
                "--wrong\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                f1.len()
            )
            .as_bytes(),
        );
        stream.extend_from_slice(f1);
        stream.extend_from_slice(b"\r\n");
        // Valid frame 1
        stream.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                f1.len()
            )
            .as_bytes(),
        );
        stream.extend_from_slice(f1);
        stream.extend_from_slice(b"\r\n");
        // Oversized frame must be skipped cleanly without OOM or aborting stream.
        stream.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: image/jpeg\r\nContent-Length: 999999999\r\n\r\n"
            )
            .as_bytes(),
        );
        // Valid second frame
        stream.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                f2.len()
            )
            .as_bytes(),
        );
        stream.extend_from_slice(f2);
        stream.extend_from_slice(b"\r\n");
        // Closing delimiter ends parsing before any trailing frame
        stream.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        stream.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                f1.len()
            )
            .as_bytes(),
        );
        stream.extend_from_slice(f1);

        let stop = AtomicBool::new(false);
        let mut frames = Vec::new();
        parse_multipart_jpeg_stream(&mut stream.as_slice(), boundary, &stop, |jpg| {
            frames.push(jpg);
        });
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], f1);
        assert_eq!(frames[1], f2);
    }

    #[test]
    fn rejects_overlong_header_line_and_non_soi_payload() {
        let boundary = "renku-deadbeef01020304";
        let stop = AtomicBool::new(false);

        // Overlong header line (> MAX_HEADER_LINE_BYTES) aborts stream cleanly
        let mut overlong = Vec::new();
        overlong.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        overlong.extend_from_slice(&vec![b'X'; MAX_HEADER_LINE_BYTES + 64]);
        overlong.extend_from_slice(b"\r\nContent-Length: 8\r\n\r\n\xff\xd8\xff\xe0ab\xff\xd9");
        let mut frames = Vec::new();
        parse_multipart_jpeg_stream(&mut overlong.as_slice(), boundary, &stop, |jpg| {
            frames.push(jpg);
        });
        assert!(frames.is_empty());

        // Non-JPEG SOI payload claiming 8 MiB must fail immediately on first 2 bytes
        let fake = format!(
            "--{boundary}\r\nContent-Length: {MAX_FRAME_BYTES}\r\n\r\nNOTJPEG"
        );
        let mut frames2 = Vec::new();
        parse_multipart_jpeg_stream(&mut fake.as_bytes(), boundary, &stop, |jpg| {
            frames2.push(jpg);
        });
        assert!(frames2.is_empty());
    }

    #[test]
    fn signals_stream_ended_only_after_frames_and_clears_on_session_2() {
        let boundary = "renku-cafebabe11223344";
        let f1 = b"\xff\xd8\xff\xe0frame1\xff\xd9";
        let mut with_frame = Vec::new();
        with_frame.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                f1.len()
            )
            .as_bytes(),
        );
        with_frame.extend_from_slice(f1);
        with_frame.extend_from_slice(b"\r\n");

        let stop = AtomicBool::new(false);
        let ended = AtomicBool::new(false);
        let (tx, rx) = mpsc::sync_channel(2);
        let mut total = 0u64;
        handle_frame_stream(
            &mut with_frame.as_slice(),
            boundary,
            &stop,
            &tx,
            &ended,
            &mut total,
            &mut None,
        );
        assert_eq!(total, 1);
        let dummy = CompanionReceiver {
            child: None,
            stop: Arc::new(AtomicBool::new(false)),
            stream_ended: Arc::new(AtomicBool::new(ended.load(Ordering::Acquire))),
            announcer: None,
            frame_worker: None,
            frame_rx: rx,
            reg_file: None,
        };
        assert!(dummy.take_stream_ended());
        // Stale buffered frame from the ended session must be drained so it cannot re-open the window.
        assert!(dummy.try_recv_latest_frame().is_none());

        // Starting Session 2 while an unconsumed `stream_ended` flag is true must clear it first.
        let ended_race = AtomicBool::new(true);
        let mut seen_during_s2 = true;
        parse_multipart_jpeg_stream(&mut with_frame.as_slice(), boundary, &stop, |_| {
            ended_race.store(false, Ordering::Release);
            seen_during_s2 = ended_race.load(Ordering::Acquire);
        });
        assert!(!seen_during_s2);

        // Empty disconnect (no frames) must not falsely signal stream ended.
        ended.store(false, Ordering::Release);
        let empty: &[u8] = b"";
        handle_frame_stream(
            &mut &empty[..],
            boundary,
            &stop,
            &tx,
            &ended,
            &mut total,
            &mut None,
        );
        assert!(!ended.load(Ordering::Acquire));
    }

    #[test]
    fn formats_live_airplay_features_and_creates_private_register_file() {
        assert_eq!(format_features_txt(0x5A7F_FEE6), "0x5A7FFEE6,0x0");
        assert_eq!(format_features_txt(0x527F_FEE6), "0x527FFEE6,0x0");
        let reg = prepare_empty_register_file().expect("register file");
        assert!(reg.is_file());
        assert_eq!(std::fs::metadata(&reg).unwrap().len(), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&reg).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_file(reg);
    }
}
