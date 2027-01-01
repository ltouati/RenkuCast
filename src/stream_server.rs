// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! LAN-only HTTP screen-mirroring server (`multipart/x-mixed-replace` MJPEG +
//! single-frame JPEG snapshot) with per-session random URL token and zero
//! shared locks.

#![forbid(unsafe_code)]

use crate::airplay::constant_time_eq;
use crate::hap::csprng_bytes;
use crate::hls_h264::{
    HlsGop, VenusHlsProducer, build_live_hls_playlist, encode_screen_hls_segment,
    mux_hls_gop_segment,
};
use crate::receiver::is_lan_ipv4;
use jpeg_encoder::{ColorType, Encoder};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 4096;
const HEADER_TIMEOUT: Duration = Duration::from_secs(3);
const KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_KEEPALIVE_REQUESTS: usize = 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(6);
const QUICK_ERROR_WRITE_TIMEOUT: Duration = Duration::from_millis(200);
const MAX_CONCURRENT_CLIENTS: usize = 8;
const STREAM_MAX_WIDTH: u32 = 1280;
const STREAM_MAX_HEIGHT: u32 = 720;
const STREAM_JPEG_QUALITY: u8 = 75;

/// Resolves the local IPv4 address used to route packets to `peer`.
pub fn local_lan_ip_for(peer: Ipv4Addr) -> Result<Ipv4Addr, String> {
    if !is_lan_ipv4(peer) {
        return Err("refused: target peer is not on a private LAN".into());
    }
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|e| format!("UDP bind failed: {e}"))?;
    sock.connect(SocketAddrV4::new(peer, 80))
        .map_err(|e| format!("UDP route lookup to {peer} failed: {e}"))?;
    match sock
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?
        .ip()
    {
        IpAddr::V4(ip) if is_lan_ipv4(ip) => Ok(ip),
        other => Err(format!("non-LAN local address resolved: {other}")),
    }
}

/// Captures the main screen and encodes it as an RGB24 baseline JPEG.
pub fn encode_screen_jpeg(max_w: u32, max_h: u32, quality: u8) -> Result<Vec<u8>, String> {
    let frame = renku_screen_grab::grab_screen_rgb(max_w, max_h, true)?;
    let w = u16::try_from(frame.width).map_err(|_| "screen width exceeds u16")?;
    let h = u16::try_from(frame.height).map_err(|_| "screen height exceeds u16")?;
    let mut out = Vec::with_capacity(64 * 1024);
    let encoder = Encoder::new(&mut out, quality.clamp(30, 95));
    encoder
        .encode(&frame.rgb, w, h, ColorType::Rgb)
        .map_err(|e| format!("JPEG encode failed: {e}"))?;
    Ok(out)
}

pub struct ScreenStreamServer {
    pub local_ip: Ipv4Addr,
    pub port: u16,
    pub mjpeg_url: String,
    pub snapshot_url: String,
    pub hls_url: String,
    stop: Arc<AtomicBool>,
    latest_hw_gop: Arc<RwLock<Option<Arc<HlsGop>>>>,
    hw_producer: Option<VenusHlsProducer>,
    handle: Option<JoinHandle<()>>,
}

impl ScreenStreamServer {
    /// Starts an ephemeral LAN-only HTTP server bound strictly to `local_ip`,
    /// streaming the live RenkuOS desktop as MJPEG (`/<token>/screen.mjpg`)
    /// and JPEG (`/<token>/screen.jpg`).
    pub fn start(target_ip: Ipv4Addr, fps: u8) -> Result<Self, String> {
        let local_ip = local_lan_ip_for(target_ip)?;
        let token_bytes: [u8; 16] = csprng_bytes()?;
        let mut token = String::with_capacity(32);
        for b in token_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut token, "{b:02x}");
        }

        let listener = TcpListener::bind(SocketAddrV4::new(local_ip, 0))
            .map_err(|e| format!("stream server bind failed: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("stream server local_addr failed: {e}"))?
            .port();
        let _ = listener.set_nonblocking(true);

        let mjpeg_url = format!("http://{local_ip}:{port}/{token}/screen.mjpg");
        let snapshot_url = format!("http://{local_ip}:{port}/{token}/screen.jpg");
        let hls_url = format!("http://{local_ip}:{port}/{token}/stream.m3u8");
        let started_at = Instant::now();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let latest_hw_gop: Arc<RwLock<Option<Arc<HlsGop>>>> = Arc::new(RwLock::new(None));
        let latest_hw_gop_bg = Arc::clone(&latest_hw_gop);
        let active_clients = Arc::new(AtomicUsize::new(0));
        let frame_interval = Duration::from_millis(1000 / u64::from(fps.clamp(1, 15)));

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, addr)) => {
                        let peer_ip = match addr.ip() {
                            IpAddr::V4(v4) => v4,
                            IpAddr::V6(_) => continue,
                        };
                        if !is_lan_ipv4(peer_ip) {
                            let _ = stream.set_write_timeout(Some(QUICK_ERROR_WRITE_TIMEOUT));
                            let _ = stream.write_all(
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            continue;
                        }
                        let Some(guard) =
                            ClientGuard::try_enter(Arc::clone(&active_clients), MAX_CONCURRENT_CLIENTS)
                        else {
                            let _ = stream.set_write_timeout(Some(QUICK_ERROR_WRITE_TIMEOUT));
                            let _ = stream.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            continue;
                        };
                        let token_c = token.clone();
                        let stop_c = Arc::clone(&stop_bg);
                        let gop_c = Arc::clone(&latest_hw_gop_bg);
                        thread::spawn(move || {
                            let _guard = guard;
                            handle_client(
                                stream,
                                &token_c,
                                frame_interval,
                                started_at,
                                &gop_c,
                                &stop_c,
                            );
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            local_ip,
            port,
            mjpeg_url,
            snapshot_url,
            hls_url,
            stop,
            latest_hw_gop,
            hw_producer: None,
            handle: Some(handle),
        })
    }

    /// Starts the background Reverse-Venus VA-API/KMS hardware H.264 producer
    /// if available on this host, returning a short human-readable backend label.
    /// When Venus is unavailable (e.g. QEMU/non-Venus), returns `None` and HLS
    /// seamlessly uses the pure-Rust H.264 software encoder.
    pub fn enable_hls_hardware(&mut self) -> Option<String> {
        if let Some(ref prod) = self.hw_producer {
            return Some(prod.backend_summary.clone());
        }
        let prod = VenusHlsProducer::try_start(
            Arc::clone(&self.latest_hw_gop),
            Arc::clone(&self.stop),
        )?;
        let summary = prod.backend_summary.clone();
        self.hw_producer = Some(prod);
        Some(summary)
    }

    /// Returns `true` once the hardware Venus producer has published at least
    /// one complete 1.0s H.264 GOP ready for instant HLS serving.
    pub fn has_ready_hw_gop(&self) -> bool {
        self.latest_hw_gop
            .read()
            .ok()
            .is_some_and(|g| g.is_some())
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(
            &SocketAddrV4::new(self.local_ip, self.port).into(),
            Duration::from_millis(100),
        );
        if let Some(mut prod) = self.hw_producer.take() {
            prod.join();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        renku_screen_grab::release_screen_cache();
    }
}

impl Drop for ScreenStreamServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ClientGuard {
    counter: Arc<AtomicUsize>,
}

impl ClientGuard {
    fn try_enter(counter: Arc<AtomicUsize>, max: usize) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        Some(Self { counter })
    }
}

impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_client(
    mut stream: TcpStream,
    expected_token: &str,
    frame_interval: Duration,
    started_at: Instant,
    latest_hw_gop: &RwLock<Option<Arc<HlsGop>>>,
    stop: &AtomicBool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));

    let mut req_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];

    for req_idx in 0..MAX_KEEPALIVE_REQUESTS {
        let idle_timeout = if req_idx == 0 {
            HEADER_TIMEOUT
        } else {
            KEEPALIVE_IDLE_TIMEOUT
        };
        let deadline = Instant::now() + idle_timeout;
        let hdr_end = loop {
            if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if stop.load(Ordering::Acquire) {
                return;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return;
            };
            if remaining.is_zero() {
                return;
            }
            let _ = stream.set_read_timeout(Some(remaining.min(Duration::from_millis(250))));
            match stream.read(&mut tmp) {
                Ok(0) => return,
                Ok(n) => {
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.len() >= MAX_HEADER_BYTES
                        && !req_buf.windows(4).any(|w| w == b"\r\n\r\n")
                    {
                        let _ = stream.write_all(
                            b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        return;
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
                Err(_) => return,
            }
        };

        let raw_hdr = req_buf[..hdr_end].to_vec();
        req_buf.drain(..hdr_end + 4);

        let Ok(hdr_text) = std::str::from_utf8(&raw_hdr) else {
            let _ = stream.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        };
        let Some(first_line) = hdr_text.lines().next() else {
            let _ = stream.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        };
        let parts: Vec<&str> = first_line.split(' ').collect();
        if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
            let _ = stream.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        let method = parts[0];
        let path = parts[1];
        let is_http11 = parts[2] == "HTTP/1.1";
        let mut conn_close = !is_http11;
        for line in hdr_text.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("Connection")
            {
                let v_low = v.to_ascii_lowercase();
                if v_low.contains("close") {
                    conn_close = true;
                } else if v_low.contains("keep-alive") {
                    conn_close = false;
                }
            }
        }
        let keep_alive = !conn_close && req_idx + 1 < MAX_KEEPALIVE_REQUESTS;
        let conn_hdr = if keep_alive {
            "Connection: keep-alive\r\nKeep-Alive: timeout=15"
        } else {
            "Connection: close"
        };

        if method != "GET" && method != "HEAD" {
            let _ = stream.write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }

        // Expected path: /<token>/screen.jpg, /<token>/screen.mjpg, /<token>/stream.m3u8, /<token>/seg-N.ts
        let clean_path = path.split('?').next().unwrap_or(path);
        let trimmed = clean_path.strip_prefix('/').unwrap_or("");
        let Some((req_token, tail)) = trimmed.split_once('/') else {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        };
        if !constant_time_eq(req_token.as_bytes(), expected_token.as_bytes()) {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }

        match tail {
            "screen.jpg" => {
                let Ok(jpeg) = encode_screen_jpeg(
                    STREAM_MAX_WIDTH,
                    STREAM_MAX_HEIGHT,
                    STREAM_JPEG_QUALITY,
                ) else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    return;
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: image/jpeg\r\n\
                     Content-Length: {}\r\n\
                     Cache-Control: no-store, no-cache, must-revalidate\r\n\
                     Access-Control-Allow-Origin: *\r\n\
                     {conn_hdr}\r\n\r\n",
                    jpeg.len()
                );
                if stream.write_all(hdr.as_bytes()).is_err() {
                    return;
                }
                if method == "GET" && stream.write_all(&jpeg).is_err() {
                    return;
                }
                if stream.flush().is_err() || !keep_alive {
                    return;
                }
            }
            "screen.mjpg" => {
                let hdr = "HTTP/1.1 200 OK\r\n\
                           Content-Type: multipart/x-mixed-replace; boundary=renkuframe\r\n\
                           Cache-Control: no-store, no-cache, must-revalidate\r\n\
                           Pragma: no-cache\r\n\
                           Access-Control-Allow-Origin: *\r\n\
                           Connection: close\r\n\r\n";
                if stream.write_all(hdr.as_bytes()).is_err() {
                    return;
                }
                if method == "HEAD" {
                    let _ = stream.flush();
                    return;
                }
                while !stop.load(Ordering::Acquire) {
                    let tick = Instant::now();
                    let Ok(jpeg) = encode_screen_jpeg(
                        STREAM_MAX_WIDTH,
                        STREAM_MAX_HEIGHT,
                        STREAM_JPEG_QUALITY,
                    ) else {
                        thread::sleep(Duration::from_millis(100));
                        continue;
                    };
                    let part_hdr = format!(
                        "--renkuframe\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                        jpeg.len()
                    );
                    if stream.write_all(part_hdr.as_bytes()).is_err()
                        || stream.write_all(&jpeg).is_err()
                        || stream.write_all(b"\r\n").is_err()
                        || stream.flush().is_err()
                    {
                        break;
                    }
                    while tick.elapsed() < frame_interval && !stop.load(Ordering::Acquire) {
                        let rem = frame_interval.saturating_sub(tick.elapsed());
                        thread::sleep(rem.min(Duration::from_millis(25)));
                    }
                }
                return;
            }
            "stream.m3u8" => {
                let t0 = Instant::now();
                let playlist = build_live_hls_playlist(started_at);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/vnd.apple.mpegurl\r\n\
                     Content-Length: {}\r\n\
                     Cache-Control: no-store, no-cache, must-revalidate\r\n\
                     Access-Control-Allow-Origin: *\r\n\
                     {conn_hdr}\r\n\r\n",
                    playlist.len()
                );
                if stream.write_all(hdr.as_bytes()).is_err() {
                    return;
                }
                if method == "GET" && stream.write_all(playlist.as_bytes()).is_err() {
                    return;
                }
                let ok = stream.flush().is_ok();
                if std::env::var_os("RENKU_CAST_TRACE_HLS").is_some() {
                    let seq = playlist
                        .lines()
                        .find(|l| l.starts_with("#EXT-X-MEDIA-SEQUENCE:"))
                        .unwrap_or("?");
                    eprintln!(
                        "[hls] {method} stream.m3u8 ({seq}, {}B, ka={keep_alive}, {:.1}ms)",
                        playlist.len(),
                        t0.elapsed().as_secs_f64() * 1000.0
                    );
                }
                if !ok || !keep_alive {
                    return;
                }
            }
            other
                if other.starts_with("seg-")
                    && other.ends_with(".ts")
                    && other.len() <= 27 =>
            {
                let t0 = Instant::now();
                let num_str = &other[4..other.len() - 3];
                let Ok(seg_seq) = num_str.parse::<u64>() else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    return;
                };
                let hw_gop = latest_hw_gop.read().ok().and_then(|g| g.clone());
                let (ts_bytes, backend_tag) = if let Some(ref gop) = hw_gop
                    && let Some(ts) = mux_hls_gop_segment(gop, seg_seq)
                {
                    (ts, gop.backend.as_str())
                } else {
                    let Ok(ts) = encode_screen_hls_segment(seg_seq) else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        return;
                    };
                    (ts, "sw-h264")
                };
                let enc_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: video/mp2t\r\n\
                     Content-Length: {}\r\n\
                     Cache-Control: no-store, no-cache, must-revalidate\r\n\
                     Access-Control-Allow-Origin: *\r\n\
                     {conn_hdr}\r\n\r\n",
                    ts_bytes.len()
                );
                if stream.write_all(hdr.as_bytes()).is_err() {
                    return;
                }
                let write_ok = if method == "GET" {
                    stream.write_all(&ts_bytes).is_ok()
                } else {
                    true
                };
                let flush_ok = stream.flush().is_ok();
                if std::env::var_os("RENKU_CAST_TRACE_HLS").is_some() {
                    eprintln!(
                        "[hls] {method} {other} ({}B, {backend_tag}, ka={keep_alive}, enc={enc_ms:.1}ms, total={:.1}ms, ok={})",
                        ts_bytes.len(),
                        t0.elapsed().as_secs_f64() * 1000.0,
                        write_ok && flush_ok
                    );
                }
                if !write_ok || !flush_ok || !keep_alive {
                    return;
                }
            }
            _ => {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    #[test]
    fn resolves_local_ip_for_loopback() {
        let ip = local_lan_ip_for(Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(ip, Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn encodes_valid_jpeg_markers() {
        let jpg = encode_screen_jpeg(320, 180, 75).unwrap();
        assert!(jpg.len() > 256);
        assert_eq!(&jpg[0..2], &[0xFF, 0xD8]); // SOI
        assert_eq!(&jpg[jpg.len() - 2..], &[0xFF, 0xD9]); // EOI
    }

    #[test]
    fn serves_snapshot_and_mjpeg_with_token_enforcement() {
        let mut srv = ScreenStreamServer::start(Ipv4Addr::LOCALHOST, 10).unwrap();
        assert!(srv.mjpeg_url.starts_with("http://127.0.0.1:"));
        assert!(srv.mjpeg_url.ends_with("/screen.mjpg"));
        assert!(srv.snapshot_url.ends_with("/screen.jpg"));

        // 1. Wrong token -> 404
        {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, srv.port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(b"GET /wrong-token/screen.jpg HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            assert!(resp.starts_with("HTTP/1.1 404"));
        }

        // 2. Valid token snapshot -> 200 OK + image/jpeg + SOI/EOI
        let snap_path = srv
            .snapshot_url
            .split_once(&format!(":{}", srv.port))
            .unwrap()
            .1
            .to_string();
        {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, srv.port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let req = format!(
                "GET {snap_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw);
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP header separator");
            let hdr = String::from_utf8_lossy(&raw[..split]);
            let body = &raw[split + 4..];
            assert!(hdr.starts_with("HTTP/1.1 200 OK"), "hdr={hdr}");
            assert!(hdr.contains("Content-Type: image/jpeg"), "hdr={hdr}");
            assert!(body.len() > 256);
            assert_eq!(&body[0..2], &[0xFF, 0xD8]);
            assert_eq!(&body[body.len() - 2..], &[0xFF, 0xD9]);
        }

        // 3. Valid token MJPEG stream -> 200 OK + multipart/x-mixed-replace + JPEG frame
        let mjpg_path = srv
            .mjpeg_url
            .split_once(&format!(":{}", srv.port))
            .unwrap()
            .1
            .to_string();
        {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, srv.port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let req = format!("GET {mjpg_path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            let mut acc = Vec::new();
            let mut chunk = [0u8; 4096];
            for _ in 0..8 {
                let n = s.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&chunk[..n]);
                if acc.windows(14).any(|w| w == b"--renkuframe\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&acc);
            assert!(head.starts_with("HTTP/1.1 200 OK"), "head={head}");
            assert!(
                head.contains("multipart/x-mixed-replace; boundary=renkuframe"),
                "head={head}"
            );
            assert!(head.contains("--renkuframe\r\n"), "head={head}");
        }

        // 4. Valid token HLS playlist + MPEG-TS segment over ONE persistent HTTP/1.1 keep-alive connection
        let hls_path = srv
            .hls_url
            .split_once(&format!(":{}", srv.port))
            .unwrap()
            .1
            .to_string();
        let seg_path = hls_path.replace("stream.m3u8", "seg-1.ts");
        {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, srv.port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

            // Request 1: stream.m3u8 (keep-alive)
            let req1 = format!("GET {hls_path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            s.write_all(req1.as_bytes()).unwrap();
            let (hdr1, body1) = read_http_response(&mut s);
            assert!(hdr1.starts_with("HTTP/1.1 200 OK"), "hdr1={hdr1}");
            assert!(hdr1.contains("application/vnd.apple.mpegurl"));
            assert!(hdr1.contains("Connection: keep-alive"));
            let pl = String::from_utf8_lossy(&body1);
            assert!(pl.contains("#EXTM3U"));
            assert!(pl.contains("seg-1.ts"));

            // Request 2 on the SAME socket: seg-1.ts (Connection: close)
            let req2 = format!(
                "GET {seg_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            s.write_all(req2.as_bytes()).unwrap();
            let (hdr2, body2) = read_http_response(&mut s);
            assert!(hdr2.starts_with("HTTP/1.1 200 OK"), "hdr2={hdr2}");
            assert!(hdr2.contains("Content-Type: video/mp2t"));
            assert!(hdr2.contains("Connection: close"));
            assert!(!body2.is_empty() && body2.len().is_multiple_of(188));
            assert_eq!(body2[0], 0x47);
        }

        srv.shutdown();
    }

    fn read_http_response(s: &mut TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let split = loop {
            let n = s.read(&mut chunk).unwrap();
            assert!(n > 0, "unexpected EOF reading HTTP headers");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let hdr = String::from_utf8_lossy(&buf[..split]).to_string();
        let cl = hdr
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("Content-Length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .expect("Content-Length header");
        let mut body = buf[split + 4..].to_vec();
        while body.len() < cl {
            let n = s.read(&mut chunk).unwrap();
            assert!(n > 0, "unexpected EOF reading HTTP body");
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(cl);
        (hdr, body)
    }
}
