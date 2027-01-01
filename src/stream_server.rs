// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! LAN-only HTTP screen-mirroring server (`multipart/x-mixed-replace` MJPEG +
//! single-frame JPEG snapshot) with per-session random URL token and zero
//! shared locks.

#![forbid(unsafe_code)]

use crate::airplay::constant_time_eq;
use crate::hap::csprng_bytes;
use crate::hls_h264::{build_live_hls_playlist, encode_screen_hls_segment};
use crate::receiver::is_lan_ipv4;
use jpeg_encoder::{ColorType, Encoder};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 4096;
const HEADER_TIMEOUT: Duration = Duration::from_secs(3);
const WRITE_TIMEOUT: Duration = Duration::from_secs(4);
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
                        thread::spawn(move || {
                            let _guard = guard;
                            handle_client(stream, &token_c, frame_interval, started_at, &stop_c);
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
            handle: Some(handle),
        })
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(
            &SocketAddrV4::new(self.local_ip, self.port).into(),
            Duration::from_millis(100),
        );
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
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
    stop: &AtomicBool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));

    let mut req_buf = Vec::with_capacity(512);
    let deadline = Instant::now() + HEADER_TIMEOUT;
    let mut tmp = [0u8; 512];
    loop {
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
                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if req_buf.len() >= MAX_HEADER_BYTES {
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
    }

    let Some(first_line_end) = req_buf.windows(2).position(|w| w == b"\r\n") else {
        let _ = stream.write_all(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    };
    let Ok(first_line) = std::str::from_utf8(&req_buf[..first_line_end]) else {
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

    if method != "GET" && method != "HEAD" {
        let _ = stream.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    }

    // Expected path: /<token>/screen.jpg or /<token>/screen.mjpg (strip optional ?query)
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
                 Connection: close\r\n\r\n",
                jpeg.len()
            );
            if stream.write_all(hdr.as_bytes()).is_err() {
                return;
            }
            if method == "GET" {
                let _ = stream.write_all(&jpeg);
            }
            let _ = stream.flush();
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
        }
        "stream.m3u8" => {
            let playlist = build_live_hls_playlist(started_at);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/vnd.apple.mpegurl\r\n\
                 Content-Length: {}\r\n\
                 Cache-Control: no-store, no-cache, must-revalidate\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Connection: close\r\n\r\n",
                playlist.len()
            );
            if stream.write_all(hdr.as_bytes()).is_err() {
                return;
            }
            if method == "GET" {
                let _ = stream.write_all(playlist.as_bytes());
            }
            let _ = stream.flush();
        }
        other
            if other.starts_with("seg-")
                && other.ends_with(".ts")
                && other.len() <= 27 =>
        {
            let num_str = &other[4..other.len() - 3];
            let Ok(seg_seq) = num_str.parse::<u64>() else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            };
            let Ok(ts_bytes) = encode_screen_hls_segment(seg_seq) else {
                let _ = stream.write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: video/mp2t\r\n\
                 Content-Length: {}\r\n\
                 Cache-Control: no-store, no-cache, must-revalidate\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Connection: close\r\n\r\n",
                ts_bytes.len()
            );
            if stream.write_all(hdr.as_bytes()).is_err() {
                return;
            }
            if method == "GET" {
                let _ = stream.write_all(&ts_bytes);
            }
            let _ = stream.flush();
        }
        _ => {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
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
            let req = format!("GET {snap_path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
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

        // 4. Valid token HLS playlist + MPEG-TS segment -> 200 OK + #EXTM3U + 188B TS packets
        let hls_path = srv
            .hls_url
            .split_once(&format!(":{}", srv.port))
            .unwrap()
            .1
            .to_string();
        {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, srv.port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!("GET {hls_path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            let mut raw = String::new();
            let _ = s.read_to_string(&mut raw);
            assert!(raw.starts_with("HTTP/1.1 200 OK"), "raw={raw}");
            assert!(raw.contains("application/vnd.apple.mpegurl"));
            assert!(raw.contains("#EXTM3U"));
            assert!(raw.contains("seg-1.ts"));
        }
        let seg_path = hls_path.replace("stream.m3u8", "seg-1.ts");
        {
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, srv.port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let req = format!("GET {seg_path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw);
            let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let hdr = String::from_utf8_lossy(&raw[..split]);
            let body = &raw[split + 4..];
            assert!(hdr.starts_with("HTTP/1.1 200 OK"), "hdr={hdr}");
            assert!(hdr.contains("Content-Type: video/mp2t"));
            assert!(!body.is_empty() && body.len().is_multiple_of(188));
            assert_eq!(body[0], 0x47);
        }

        srv.shutdown();
    }
}
