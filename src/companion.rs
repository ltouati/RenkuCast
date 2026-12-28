// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Optional external AirPlay Screen Mirroring companion supervisor (`uxplay`).
//! Keeps `renku-cast` 100% MIT and `#![forbid(unsafe_code)]` while allowing
//! users who install a GPLv3 `uxplay` companion package to get full iPhone
//! FairPlay Screen Mirroring directly from the Cast Receive tab.
//!
//! Launches `uxplay` on fixed port 7000 and pairs it with our pure-Rust LAN
//! Bonjour mDNS announcer (`MacBookPro18,1` laptop icon, matching MAC ID) so
//! iPhone/macOS discovery works reliably even when Haiku's `mdnsd` does not
//! send multicast out the Wi-Fi interface.

#![forbid(unsafe_code)]

use crate::airplay_client::AirPlayClient;
use crate::mdns::{
    AirPlayTxtOptions, MAX_MDNS_PACKET_BYTES, MDNS_ADDR, MDNS_PORT,
    encode_airplay_announcement_with_options, encode_raop_announcement_with_options,
    query_matches_airplay,
};
use crate::receiver::is_lan_ipv4;
use crate::receiver::ReceiverMode;
use crate::receiver_server::detect_lan_ipv4;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
const FRAME_CHANNEL_CAP: usize = 2;

fn open_companion_log() -> Option<File> {
    let path = std::env::temp_dir().join("renku-cast-companion.log");
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .ok()
}

fn log_line(file: &mut Option<File>, msg: &str) {
    if let Some(f) = file.as_mut() {
        let _ = writeln!(f, "[renku-cast] {msg}");
        let _ = f.flush();
    }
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
        let [a, b, c, d] = lan_ip.octets();
        let mac = format!("52:45:{a:02X}:{b:02X}:{c:02X}:{d:02X}");

        let frame_listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("failed to bind companion frame listener: {e}"))?;
        let frame_port = frame_listener
            .local_addr()
            .map_err(|e| format!("failed to query companion frame port: {e}"))?
            .port();
        let _ = frame_listener.set_nonblocking(true);

        let mut log_file = open_companion_log();
        log_line(
            &mut log_file,
            &format!(
                "starting uxplay binary={} name={name} lan_ip={lan_ip} mac={mac} port={COMPANION_PORT} frame_port={frame_port} mode={mode:?}",
                binary.display()
            ),
        );

        let stop = Arc::new(AtomicBool::new(false));
        let stream_ended = Arc::new(AtomicBool::new(false));
        let (frame_tx, frame_rx) = mpsc::sync_channel::<Vec<u8>>(FRAME_CHANNEL_CAP);
        let stop_frames = Arc::clone(&stop);
        let ended_frames = Arc::clone(&stream_ended);
        let mut frame_log = log_file.as_ref().and_then(|f| f.try_clone().ok());
        let frame_worker = thread::spawn(move || {
            let mut frame_count: u64 = 0;
            while !stop_frames.load(Ordering::Acquire) {
                match frame_listener.accept() {
                    Ok((mut stream, peer)) => {
                        log_line(&mut frame_log, &format!("frame stream connected from {peer}"));
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                        handle_frame_stream(
                            &mut stream,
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
            "jpegenc quality=70 ! multipartmux boundary=renku ! tcpclientsink host=127.0.0.1 port={frame_port}"
        );

        let child_stdout = log_file
            .as_ref()
            .and_then(|f| f.try_clone().ok())
            .map(Stdio::from)
            .unwrap_or_else(Stdio::null);
        let child_stderr = log_file
            .as_ref()
            .and_then(|f| f.try_clone().ok())
            .map(Stdio::from)
            .unwrap_or_else(Stdio::null);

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
            .stdout(child_stdout)
            .stderr(child_stderr);
        let mut reg_file: Option<PathBuf> = None;
        if mode == ReceiverMode::AskFirst {
            let reg_path = prepare_empty_register_file()?;
            if let Some(p) = pin.filter(|s| s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()))
            {
                cmd.arg("-pin").arg(p);
            } else {
                cmd.arg("-pin");
            }
            cmd.arg("-reg").arg(&reg_path);
            reg_file = Some(reg_path);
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
        let require_pin = mode == ReceiverMode::AskFirst;
        let mut mdns_log = log_file.as_ref().and_then(|f| f.try_clone().ok());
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
            let Some(ip) = detect_lan_ipv4() else {
                return;
            };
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
            reg_file,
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

/// Reads a single `\n`-terminated header line up to `MAX_HEADER_LINE_BYTES`,
/// returning `Ok(None)` on EOF or stop signal and `Ok(Some(line))` otherwise.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    stop: &AtomicBool,
    out: &mut Vec<u8>,
) -> std::io::Result<bool> {
    out.clear();
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        let buf = match reader.fill_buf() {
            Ok([]) => return Ok(!out.is_empty()),
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                continue;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = (pos + 1).min(MAX_HEADER_LINE_BYTES.saturating_sub(out.len()));
            out.extend_from_slice(&buf[..take]);
            reader.consume(pos + 1);
            return Ok(true);
        }
        let avail = buf.len();
        let take = avail.min(MAX_HEADER_LINE_BYTES.saturating_sub(out.len()));
        out.extend_from_slice(&buf[..take]);
        reader.consume(avail);
        if out.len() >= MAX_HEADER_LINE_BYTES {
            return Ok(true);
        }
    }
}

fn read_exact_stoppable<R: Read>(
    reader: &mut R,
    stop: &AtomicBool,
    buf: &mut [u8],
) -> std::io::Result<bool> {
    let mut read_total = 0;
    while read_total < buf.len() {
        if stop.load(Ordering::Acquire) {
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

fn handle_frame_stream<R: Read>(
    reader: &mut R,
    stop: &AtomicBool,
    frame_tx: &SyncSender<Vec<u8>>,
    stream_ended: &AtomicBool,
    total_frames: &mut u64,
    frame_log: &mut Option<File>,
) {
    let mut session_frames: u64 = 0;
    parse_multipart_jpeg_stream(reader, stop, |jpg| {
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

/// Parses a `multipartmux boundary=renku` JPEG stream and invokes `on_frame`
/// for each valid JPEG frame (`<= MAX_FRAME_BYTES`).
fn parse_multipart_jpeg_stream<R: Read>(
    reader: &mut R,
    stop: &AtomicBool,
    mut on_frame: impl FnMut(Vec<u8>),
) {
    let mut br = BufReader::with_capacity(64 * 1024, reader);
    let mut line = Vec::with_capacity(128);
    while !stop.load(Ordering::Acquire) {
        match read_line_bounded(&mut br, stop, &mut line) {
            Ok(true) => {}
            _ => break,
        }
        let trimmed = std::str::from_utf8(&line)
            .unwrap_or("")
            .trim_end_matches(['\r', '\n']);
        if !trimmed.starts_with("--renku") {
            continue;
        }
        let mut content_len: Option<usize> = None;
        loop {
            match read_line_bounded(&mut br, stop, &mut line) {
                Ok(true) => {}
                _ => return,
            }
            let h = std::str::from_utf8(&line)
                .unwrap_or("")
                .trim_end_matches(['\r', '\n']);
            if h.is_empty() {
                break;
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
            let mut jpg = vec![0u8; len];
            match read_exact_stoppable(&mut br, stop, &mut jpg) {
                Ok(true) => {
                    if jpg[0] == 0xFF && jpg[1] == 0xD8 {
                        on_frame(jpg);
                    }
                }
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
    let path = std::env::temp_dir().join(format!("renku-cast-uxplay-{}.reg", std::process::id()));
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
        .map_err(|e| format!("failed to prepare companion pairing register: {e}"))?;
    Ok(path)
}

fn format_features_txt(features: u64) -> String {
    let lo = (features & 0xFFFF_FFFF) as u32;
    let hi = (features >> 32) as u32;
    format!("0x{lo:X},0x{hi:X}")
}

fn probe_companion_info(port: u16) -> (Option<String>, Option<String>) {
    for _ in 0..5 {
        if let Ok(resp) = AirPlayClient::probe_info(Ipv4Addr::LOCALHOST, port)
            && resp.status_code == 200
            && let Ok(plist::Value::Dictionary(dict)) = plist::from_bytes(&resp.body)
        {
            let pk_hex = dict
                .get("pk")
                .and_then(|v| v.as_data())
                .filter(|b| b.len() == 32)
                .map(|pk_bytes| {
                    let mut hex = String::with_capacity(64);
                    for b in pk_bytes {
                        use std::fmt::Write as _;
                        let _ = write!(&mut hex, "{b:02x}");
                    }
                    hex
                });
            let features = dict
                .get("features")
                .and_then(|v| v.as_unsigned_integer())
                .map(format_features_txt);
            if pk_hex.is_some() {
                return (pk_hex, features);
            }
        }
        thread::sleep(Duration::from_millis(120));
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
        let f1 = b"\xff\xd8\xff\xe0frame1\xff\xd9";
        let f2 = b"\xff\xd8\xff\xe0frame2_longer\xff\xd9";
        let mut stream = Vec::new();
        stream.extend_from_slice(
            format!(
                "--renku\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                f1.len()
            )
            .as_bytes(),
        );
        stream.extend_from_slice(f1);
        stream.extend_from_slice(b"\r\n");
        // Oversized frame must be rejected cleanly without OOM or aborting stream.
        stream.extend_from_slice(
            b"--renku\r\nContent-Type: image/jpeg\r\nContent-Length: 999999999\r\n\r\n",
        );
        // Valid second frame after a normal boundary
        stream.extend_from_slice(
            format!(
                "--renku\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                f2.len()
            )
            .as_bytes(),
        );
        stream.extend_from_slice(f2);
        stream.extend_from_slice(b"\r\n");

        let stop = AtomicBool::new(false);
        let mut frames = Vec::new();
        parse_multipart_jpeg_stream(&mut stream.as_slice(), &stop, |jpg| {
            frames.push(jpg);
        });
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], f1);
        assert_eq!(frames[1], f2);
    }

    #[test]
    fn signals_stream_ended_only_after_frames_received() {
        let f1 = b"\xff\xd8\xff\xe0frame1\xff\xd9";
        let mut with_frame = Vec::new();
        with_frame.extend_from_slice(
            format!(
                "--renku\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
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
        handle_frame_stream(&mut with_frame.as_slice(), &stop, &tx, &ended, &mut total, &mut None);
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

        // Empty disconnect (no frames) must not falsely signal stream ended.
        ended.store(false, Ordering::Release);
        let empty: &[u8] = b"";
        handle_frame_stream(&mut &empty[..], &stop, &tx, &ended, &mut total, &mut None);
        assert!(!ended.load(Ordering::Acquire));
    }

    #[test]
    fn formats_live_airplay_features_and_creates_empty_register_file() {
        assert_eq!(format_features_txt(0x5A7F_FEE6), "0x5A7FFEE6,0x0");
        assert_eq!(format_features_txt(0x527F_FEE6), "0x527FFEE6,0x0");
        let reg = prepare_empty_register_file().expect("register file");
        assert!(reg.is_file());
        assert_eq!(std::fs::metadata(&reg).unwrap().len(), 0);
        let _ = std::fs::remove_file(reg);
    }
}
