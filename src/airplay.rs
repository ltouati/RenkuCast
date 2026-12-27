// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

//! Minimal pure-Rust AirPlay RTSP/HTTP-1.1 framing and PIN challenge-response hashing.

use sha2::{Digest, Sha256};
use std::hint::black_box;

pub const MAX_RTSP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_RTSP_HEADERS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspRequest {
    pub method: String,
    pub uri: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
}

impl RtspRequest {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        if raw.len() > MAX_RTSP_HEADER_BYTES {
            return Err("RTSP header exceeds 16 KiB limit".into());
        }
        let text = std::str::from_utf8(raw).map_err(|_| "non-UTF-8 RTSP header")?;
        let Some((header_block, _rest)) = text.split_once("\r\n\r\n") else {
            return Err("unterminated RTSP header block (missing CRLFCRLF)".into());
        };
        let mut lines = header_block.split("\r\n");
        let first = lines.next().ok_or_else(|| "empty RTSP request".to_string())?;
        if first.contains('\n') || first.contains('\r') || first.contains('\0') {
            return Err("illegal control character in RTSP request line".into());
        }
        let parts: Vec<&str> = first.split(' ').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err("malformed RTSP request line".into());
        }
        let method = parts[0].to_string();
        let uri = parts[1].to_string();
        let version = parts[2].to_string();

        let mut headers = Vec::new();
        for line in lines {
            if line.contains('\n') || line.contains('\r') || line.contains('\0') {
                return Err("bare CR/LF/NUL in RTSP header".into());
            }
            if headers.len() >= MAX_RTSP_HEADERS {
                return Err("too many RTSP headers".into());
            }
            let (k, v) = line.split_once(':').ok_or("malformed RTSP header line")?;
            if k.is_empty()
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err("invalid RTSP header name".into());
            }
            headers.push((k.to_string(), v.trim().to_string()));
        }
        Ok(Self {
            method,
            uri,
            version,
            headers,
        })
    }

    pub fn build_play_request(url: &str, start_pos: f32) -> Result<String, String> {
        if url.is_empty()
            || url.len() > 2048
            || url.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err("invalid or unsafe media URL".into());
        }
        if !start_pos.is_finite() || start_pos < 0.0 {
            return Err("invalid start position".into());
        }
        let body = format!("Content-Location: {url}\nStart-Position: {start_pos:.3}\n");
        Ok(format!(
            "POST /play HTTP/1.1\r\nContent-Type: text/parameters\r\nContent-Length: {}\r\nUser-Agent: RenkuCast/0.1\r\n\r\n{}",
            body.len(),
            body
        ))
    }
}

/// Compute a SHA-256 session authentication digest for AirPlay PIN pairing.
pub fn pin_session_digest(pin: &str, nonce: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"RenkuCast-AirPlay-PIN-v1:");
    hasher.update(pin.as_bytes());
    hasher.update(b":");
    hasher.update(nonce);
    hasher.finalize().into()
}

/// Constant-time comparison with `black_box` compiler barrier against short-circuiting.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff = black_box(diff | black_box(x ^ y));
    }
    black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rtsp_options_and_rejects_malformed() {
        let req = b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: RenkuCast/0.1\r\n\r\n";
        let parsed = RtspRequest::parse(req).unwrap();
        assert_eq!(parsed.method, "OPTIONS");
        assert_eq!(parsed.headers.len(), 2);

        // Missing CRLFCRLF terminator rejected
        assert!(RtspRequest::parse(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n").is_err());
        // Bare LF injection rejected
        assert!(RtspRequest::parse(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\nInjected: yes\r\n\r\n").is_err());
        // Play request rejects CRLF injection in URL
        assert!(RtspRequest::build_play_request("http://a\r\nEvil: 1", 0.0).is_err());
        assert!(RtspRequest::build_play_request("http://192.168.1.5/v.mp4", 0.0).is_ok());

        let huge = vec![b'A'; MAX_RTSP_HEADER_BYTES + 1];
        assert!(RtspRequest::parse(&huge).is_err());
    }

    #[test]
    fn pin_digest_and_constant_time_eq_work() {
        let d1 = pin_session_digest("4829", b"nonce123");
        let d2 = pin_session_digest("4829", b"nonce123");
        let d3 = pin_session_digest("0000", b"nonce123");
        assert!(constant_time_eq(&d1, &d2));
        assert!(!constant_time_eq(&d1, &d3));
    }
}
