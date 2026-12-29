// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::airplay::constant_time_eq;
use crate::mdns::CastProtocol;
use std::fs::File;
use std::io::Read;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const MAX_FAILED_PIN_ATTEMPTS: u8 = 5;
const PIN_LOCKOUT_DURATION: Duration = Duration::from_secs(60);

/// AirPlay & Google Cast Receiver access policy (OFF by default for security).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverMode {
    Off,
    AskFirst,
    CurrentNetwork,
}

impl ReceiverMode {
    pub fn label(self) -> &'static str {
        match self {
            ReceiverMode::Off => "Off",
            ReceiverMode::AskFirst => "Ask First",
            ReceiverMode::CurrentNetwork => "Current Network",
        }
    }
}

/// Maximum size of a buffered AirPlay photo awaiting user consent (8 MiB,
/// matching `ReceiverServer`'s `MAX_PHOTO_BODY_BYTES`).
pub const MAX_PENDING_PHOTO_BYTES: usize = 8 * 1024 * 1024;
/// Maximum byte length of a buffered `POST /play` URL awaiting user consent.
pub const MAX_PENDING_URL_BYTES: usize = 2048;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ConsentPayload {
    #[default]
    None,
    Photo(Vec<u8>),
    PlayUrl(String),
}

impl ConsentPayload {
    pub fn bounded_photo(bytes: Vec<u8>) -> Self {
        if bytes.is_empty() || bytes.len() > MAX_PENDING_PHOTO_BYTES {
            Self::None
        } else {
            Self::Photo(bytes)
        }
    }

    pub fn bounded_url(url: String) -> Self {
        if url.is_empty() || url.len() > MAX_PENDING_URL_BYTES {
            Self::None
        } else {
            Self::PlayUrl(url)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRequest {
    pub sender_name: String,
    pub sender_ip: Ipv4Addr,
    pub protocol: CastProtocol,
    pub payload: ConsentPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSession {
    pub peer_name: String,
    pub peer_ip: Ipv4Addr,
    pub protocol: CastProtocol,
    pub media_title: String,
    pub volume_pct: u8,
    pub paused: bool,
    pub is_receiving: bool,
}

/// Only allow RFC 1918 private LAN, link-local, or loopback IPv4 addresses.
pub fn is_lan_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local() || ip.is_loopback()
}

/// Generate a cryptographically random 4-digit PIN (`0000..=9999`) from OS CSPRNG
/// (`/dev/urandom`) using rejection sampling to eliminate modulo bias.
pub fn generate_csprng_pin() -> String {
    if let Ok(mut f) = File::open("/dev/urandom") {
        let mut buf = [0u8; 4];
        for _ in 0..16 {
            if f.read_exact(&mut buf).is_ok() {
                let raw = u32::from_le_bytes(buf);
                // Rejection threshold: largest multiple of 10_000 <= u32::MAX
                const LIMIT: u32 = (u32::MAX / 10_000) * 10_000;
                if raw < LIMIT {
                    return format!("{:04}", raw % 10_000);
                }
            }
        }
    }
    // Fallback if /dev/urandom is somehow unavailable: mix monotonic clock,
    // wall-clock nanos, atomic counter, and PID into SHA-256.
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut h = Sha256::new();
    h.update(std::process::id().to_le_bytes());
    h.update(FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.update(now_nanos.to_le_bytes());
    h.update(format!("{:?}", Instant::now()).as_bytes());
    let digest = h.finalize();
    let v = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) % 10_000;
    format!("{v:04}")
}

#[derive(Debug, Clone)]
pub struct ReceiverState {
    pub mode: ReceiverMode,
    pub require_pin: bool,
    pub pin_code: String,
    pub pending_consent: Option<ConsentRequest>,
    pub active_session: Option<ActiveSession>,
    failed_attempts: u8,
    lockout_until: Option<Instant>,
}

impl Default for ReceiverState {
    fn default() -> Self {
        Self {
            mode: ReceiverMode::Off,
            require_pin: true,
            pin_code: generate_csprng_pin(),
            pending_consent: None,
            active_session: None,
            failed_attempts: 0,
            lockout_until: None,
        }
    }
}

impl ReceiverState {
    pub fn set_mode(&mut self, next: ReceiverMode) {
        let was_off = self.mode == ReceiverMode::Off;
        self.mode = next;
        if next == ReceiverMode::Off {
            self.pending_consent = None;
            self.active_session = None;
            self.failed_attempts = 0;
            self.lockout_until = None;
        } else if was_off {
            // Fresh CSPRNG PIN whenever Receiver is enabled.
            self.rotate_pin();
        }
    }

    pub fn evaluate_incoming(
        &mut self,
        req: ConsentRequest,
        supplied_pin: Option<&str>,
    ) -> Result<bool, String> {
        if self.mode == ReceiverMode::Off {
            return Err("Receiver is disabled".into());
        }
        if !is_lan_ipv4(req.sender_ip) {
            return Err("Refusing non-LAN cast sender".into());
        }
        if self.active_session.is_some() || self.pending_consent.is_some() {
            return Err("Receiver is busy with an existing session or consent prompt".into());
        }
        if let Some(until) = self.lockout_until {
            if Instant::now() < until {
                return Err("PIN verification locked out due to repeated failures".into());
            }
            self.lockout_until = None;
            self.failed_attempts = 0;
        }
        if self.require_pin {
            let Some(pin) = supplied_pin else {
                return Err("4-digit PIN required".into());
            };
            if !constant_time_eq(pin.as_bytes(), self.pin_code.as_bytes()) {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                if self.failed_attempts >= MAX_FAILED_PIN_ATTEMPTS {
                    self.lockout_until = Some(Instant::now() + PIN_LOCKOUT_DURATION);
                    self.rotate_pin();
                }
                return Err("Invalid PIN".into());
            }
            self.failed_attempts = 0;
        }
        match self.mode {
            ReceiverMode::Off => Err("Receiver is disabled".into()),
            ReceiverMode::AskFirst => {
                self.pending_consent = Some(req);
                Ok(false)
            }
            ReceiverMode::CurrentNetwork => {
                let title = format!("Incoming {} Stream", req.protocol.label());
                self.active_session = Some(ActiveSession {
                    peer_name: req.sender_name,
                    peer_ip: req.sender_ip,
                    protocol: req.protocol,
                    media_title: title,
                    volume_pct: 75,
                    paused: false,
                    is_receiving: true,
                });
                Ok(true)
            }
        }
    }

    pub fn accept_pending(&mut self) -> Option<ConsentRequest> {
        let req = self.pending_consent.take()?;
        let title = format!("Live {} Session", req.protocol.label());
        self.active_session = Some(ActiveSession {
            peer_name: req.sender_name.clone(),
            peer_ip: req.sender_ip,
            protocol: req.protocol,
            media_title: title,
            volume_pct: 75,
            paused: false,
            is_receiving: true,
        });
        Some(req)
    }

    pub fn decline_pending(&mut self) -> Option<Ipv4Addr> {
        self.pending_consent.take().map(|req| req.sender_ip)
    }

    pub fn rotate_pin(&mut self) {
        self.pin_code = generate_csprng_pin();
    }
}

/// Computes a comfortable, aspect-preserving GPUI window size `(width, height)`
/// for a mirrored AirPlay frame of pixel dimensions `(src_w, src_h)`.
/// Portrait devices (e.g. iPhone) cap at 780px height; landscape streams cap at
/// 960×720px, with a 280×220px minimum so window chrome never clips.
pub fn compute_mirror_window_size(src_w: u32, src_h: u32) -> (f32, f32) {
    if src_w == 0 || src_h == 0 {
        return (640.0, 480.0);
    }
    let fw = src_w as f32;
    let fh = src_h as f32;
    let (max_w, max_h) = if fh > fw {
        (540.0_f32, 780.0_f32)
    } else {
        (960.0_f32, 720.0_f32)
    };
    let scale = (max_w / fw).min(max_h / fh).min(1.0);
    let w = (fw * scale).round().max(280.0);
    let h = (fh * scale).round().max(220.0);
    (w, h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_is_off_by_default_enforces_lan_pin_and_lockout() {
        let mut st = ReceiverState::default();
        assert_eq!(st.mode, ReceiverMode::Off);
        assert_eq!(st.pin_code.len(), 4);
        let lan_req = ConsentRequest {
            sender_name: "Living Room iPhone".into(),
            sender_ip: Ipv4Addr::new(192, 168, 86, 42),
            protocol: CastProtocol::AirPlay,
            payload: ConsentPayload::None,
        };
        assert!(st.evaluate_incoming(lan_req.clone(), Some(&st.pin_code.clone())).is_err());

        st.set_mode(ReceiverMode::AskFirst);
        let good_pin = st.pin_code.clone();

        // Reject public WAN IP
        let wan_req = ConsentRequest {
            sender_ip: Ipv4Addr::new(8, 8, 8, 8),
            ..lan_req.clone()
        };
        assert!(st.evaluate_incoming(wan_req, Some(&good_pin)).is_err());

        // 5 failed PIN attempts trigger lockout
        let wrong_pin = if good_pin == "0000" { "1111" } else { "0000" };
        for _ in 0..5 {
            assert!(st.evaluate_incoming(lan_req.clone(), Some(wrong_pin)).is_err());
        }
        // Even with the old or new PIN, locked out now
        assert!(st.evaluate_incoming(lan_req.clone(), Some(&st.pin_code.clone())).is_err());

        // Reset lockout by toggling Off -> AskFirst
        st.set_mode(ReceiverMode::Off);
        st.set_mode(ReceiverMode::AskFirst);
        let fresh_pin = st.pin_code.clone();
        assert!(!st.evaluate_incoming(lan_req, Some(&fresh_pin)).unwrap());
        assert!(st.pending_consent.is_some());
        st.accept_pending();
        assert!(st.active_session.is_some());
    }

    #[test]
    fn computes_proportional_mirror_window_sizes() {
        // Portrait iPhone (1170x2532) -> tall phone window capped at 780px height
        let (pw, ph) = compute_mirror_window_size(1170, 2532);
        assert!((ph - 780.0).abs() < 1.0);
        assert!((355.0..=365.0).contains(&pw));

        // Landscape 16:9 (1920x1080) -> 960x540
        let (lw, lh) = compute_mirror_window_size(1920, 1080);
        assert!((lw - 960.0).abs() < 1.0);
        assert!((lh - 540.0).abs() < 1.0);

        // Zero / degenerate dimensions fall back cleanly
        let (dw, dh) = compute_mirror_window_size(0, 0);
        assert!(dw >= 280.0 && dh >= 220.0);
    }

    #[test]
    fn pending_consent_buffers_bounded_photo_and_url_and_drops_on_decline() {
        assert_eq!(ConsentPayload::bounded_photo(Vec::new()), ConsentPayload::None);
        assert_eq!(
            ConsentPayload::bounded_photo(vec![0u8; MAX_PENDING_PHOTO_BYTES + 1]),
            ConsentPayload::None
        );
        let photo = vec![0xFF, 0xD8, 0xFF, 0xD9];
        assert_eq!(
            ConsentPayload::bounded_photo(photo.clone()),
            ConsentPayload::Photo(photo.clone())
        );

        assert_eq!(ConsentPayload::bounded_url(String::new()), ConsentPayload::None);
        assert_eq!(
            ConsentPayload::bounded_url("x".repeat(MAX_PENDING_URL_BYTES + 1)),
            ConsentPayload::None
        );
        assert_eq!(
            ConsentPayload::bounded_url("http://192.168.1.5/v.mp4".into()),
            ConsentPayload::PlayUrl("http://192.168.1.5/v.mp4".into())
        );

        let mut st = ReceiverState::default();
        st.set_mode(ReceiverMode::AskFirst);
        let ip = Ipv4Addr::new(192, 168, 86, 55);
        st.pending_consent = Some(ConsentRequest {
            sender_name: "iPhone".into(),
            sender_ip: ip,
            protocol: CastProtocol::AirPlay,
            payload: ConsentPayload::bounded_photo(photo.clone()),
        });
        let accepted = st.accept_pending().expect("accept returns buffered request");
        assert_eq!(accepted.payload, ConsentPayload::Photo(photo));
        assert!(st.pending_consent.is_none());
        assert_eq!(st.active_session.as_ref().map(|s| s.peer_ip), Some(ip));

        st.active_session = None;
        st.pending_consent = Some(ConsentRequest {
            sender_name: "iPhone".into(),
            sender_ip: ip,
            protocol: CastProtocol::AirPlay,
            payload: ConsentPayload::bounded_url("http://192.168.86.55/clip.mp4".into()),
        });
        let declined_ip = st.decline_pending();
        assert_eq!(declined_ip, Some(ip));
        assert!(st.pending_consent.is_none());
        assert!(st.active_session.is_none());
    }
}
