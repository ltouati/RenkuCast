// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust Google Cast v2 (CASTV2 over TLS port 8009) sender client using
//! `rustls` + `rustls_rustcrypto` (zero C libraries, zero OpenSSL, zero `ring`).

#![forbid(unsafe_code)]

use crate::castv2::{
    CastMessage, MAX_CAST_FRAME_BYTES, NS_HEARTBEAT, NS_MEDIA, NS_RECEIVER,
};
use crate::receiver::is_lan_ipv4;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const SENDER_ID: &str = "sender-renkucast";
const RECEIVER_ID: &str = "receiver-0";
pub const DEFAULT_MEDIA_RECEIVER_APP_ID: &str = "CC1AD845";

/// LAN-only certificate verifier for Google Cast devices (which present
/// self-signed device certificates on LAN port 8009). Only constructed after
/// `is_lan_ipv4(ip)` has been enforced.
#[derive(Debug)]
struct LanCastCertVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for LanCastCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

pub struct CastV2Client {
    stream: StreamOwned<ClientConnection, TcpStream>,
    req_id: u32,
    pub peer_ip: Ipv4Addr,
    pub peer_port: u16,
    pub active_transport_id: Option<String>,
    pub active_media_session_id: Option<i64>,
}

impl CastV2Client {
    /// Connects over TLS to a LAN Google Cast v2 receiver (`port` usually `8009`),
    /// performs `CONNECT` + `PING/PONG`, and verifies live reachability.
    pub fn connect(ip: Ipv4Addr, port: u16) -> Result<Self, String> {
        if !is_lan_ipv4(ip) {
            return Err("refused: Google Cast target is not on a private LAN".into());
        }
        let addr = SocketAddrV4::new(ip, port);
        let tcp = TcpStream::connect_timeout(&addr.into(), CONNECT_TIMEOUT)
            .map_err(|e| format!("CastV2 TCP connect {addr} failed: {e}"))?;
        let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));

        let provider = Arc::new(rustls_rustcrypto::provider());
        let algs = provider.signature_verification_algorithms;
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config error: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(LanCastCertVerifier { algs }))
            .with_no_client_auth();

        let server_name = ServerName::IpAddress(ip.into());
        let conn = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("TLS client init failed: {e}"))?;
        let mut client = Self {
            stream: StreamOwned::new(conn, tcp),
            req_id: 0,
            peer_ip: ip,
            peer_port: port,
            active_transport_id: None,
            active_media_session_id: None,
        };

        client.send(&CastMessage::connect(SENDER_ID, RECEIVER_ID))?;
        client.send(&CastMessage::ping(SENDER_ID, RECEIVER_ID))?;

        // Wait up to 6 frames for PONG (device may emit broadcast status first).
        for _ in 0..6 {
            let msg = client.recv()?;
            if msg.namespace == NS_HEARTBEAT && msg.payload_utf8.contains("PONG") {
                return Ok(client);
            }
            if msg.namespace == NS_HEARTBEAT && msg.payload_utf8.contains("PING") {
                let _ = client.send_pong();
            }
        }
        Err("Google Cast device did not answer PING with PONG".into())
    }

    pub fn get_status(&mut self) -> Result<String, String> {
        self.req_id += 1;
        let payload = format!(r#"{{"type":"GET_STATUS","requestId":{}}}"#, self.req_id);
        self.send(&CastMessage {
            protocol_version: 0,
            source_id: SENDER_ID.into(),
            destination_id: RECEIVER_ID.into(),
            namespace: NS_RECEIVER.into(),
            payload_utf8: payload,
        })?;
        for _ in 0..6 {
            let msg = self.recv()?;
            if msg.namespace == NS_RECEIVER && msg.payload_utf8.contains("RECEIVER_STATUS") {
                return Ok(msg.payload_utf8);
            }
            if msg.namespace == NS_HEARTBEAT && msg.payload_utf8.contains("PING") {
                let _ = self.send_pong();
            }
        }
        Err("timed out waiting for RECEIVER_STATUS".into())
    }

    /// Launches the Google Default Media Receiver (`CC1AD845`) and returns its `transportId`.
    pub fn launch_default_media_receiver(&mut self) -> Result<String, String> {
        self.req_id += 1;
        let payload = build_launch_payload(self.req_id, DEFAULT_MEDIA_RECEIVER_APP_ID);
        self.send(&CastMessage {
            protocol_version: 0,
            source_id: SENDER_ID.into(),
            destination_id: RECEIVER_ID.into(),
            namespace: NS_RECEIVER.into(),
            payload_utf8: payload,
        })?;

        for _ in 0..10 {
            let msg = self.recv()?;
            if msg.namespace == NS_HEARTBEAT && msg.payload_utf8.contains("PING") {
                let _ = self.send_pong();
                continue;
            }
            if msg.namespace == NS_RECEIVER
                && let Some(tid) = extract_transport_id(&msg.payload_utf8)
            {
                self.active_transport_id = Some(tid.clone());
                self.send(&CastMessage::connect(SENDER_ID, &tid))?;
                return Ok(tid);
            }
        }
        Err("Cast receiver did not return transportId after LAUNCH".into())
    }

    pub fn load_media(
        &mut self,
        content_url: &str,
        content_type: &str,
        title: &str,
    ) -> Result<(), String> {
        if content_url.is_empty()
            || content_url.len() > 2048
            || content_url.bytes().any(|b| b < 0x20 || b == 0x7F)
            || !(content_url.starts_with("http://") || content_url.starts_with("https://"))
        {
            return Err("invalid or unsafe media content URL".into());
        }
        let tid = match self.active_transport_id.clone() {
            Some(t) => t,
            None => self.launch_default_media_receiver()?,
        };
        self.req_id += 1;
        let payload = build_load_payload(self.req_id, content_url, content_type, title);
        self.send(&CastMessage {
            protocol_version: 0,
            source_id: SENDER_ID.into(),
            destination_id: tid,
            namespace: NS_MEDIA.into(),
            payload_utf8: payload,
        })
    }

    pub fn set_volume(&mut self, level: f32) -> Result<(), String> {
        self.req_id += 1;
        let clamped = level.clamp(0.0, 1.0);
        let payload = build_volume_payload(self.req_id, clamped);
        self.send(&CastMessage {
            protocol_version: 0,
            source_id: SENDER_ID.into(),
            destination_id: RECEIVER_ID.into(),
            namespace: NS_RECEIVER.into(),
            payload_utf8: payload,
        })
    }

    pub fn stop_active_app(&mut self) -> Result<(), String> {
        self.req_id += 1;
        let payload = format!(r#"{{"type":"STOP","requestId":{}}}"#, self.req_id);
        self.send(&CastMessage {
            protocol_version: 0,
            source_id: SENDER_ID.into(),
            destination_id: RECEIVER_ID.into(),
            namespace: NS_RECEIVER.into(),
            payload_utf8: payload,
        })?;
        self.active_transport_id = None;
        self.active_media_session_id = None;
        Ok(())
    }

    fn send_pong(&mut self) -> Result<(), String> {
        self.send(&CastMessage {
            protocol_version: 0,
            source_id: SENDER_ID.into(),
            destination_id: RECEIVER_ID.into(),
            namespace: NS_HEARTBEAT.into(),
            payload_utf8: r#"{"type":"PONG"}"#.into(),
        })
    }

    pub fn send(&mut self, msg: &CastMessage) -> Result<(), String> {
        let framed = msg.encode_framed()?;
        self.stream
            .write_all(&framed)
            .map_err(|e| format!("CastV2 write failed: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("CastV2 flush failed: {e}"))
    }

    /// Polls for an incoming heartbeat `PING` with a short timeout and replies
    /// with `PONG` to keep the CastV2 session alive. Returns `Err` if the peer disconnected.
    pub fn keepalive_tick(&mut self) -> Result<(), String> {
        let _ = self
            .stream
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(150)));
        let res = self.recv_once();
        let _ = self.stream.get_ref().set_read_timeout(Some(IO_TIMEOUT));
        match res {
            Ok(msg) => {
                if msg.namespace == NS_HEARTBEAT && msg.payload_utf8.contains("PING") {
                    self.send_pong()?;
                }
                Ok(())
            }
            Err(CastRecvErr::WouldBlock) => Ok(()),
            Err(CastRecvErr::Other(e)) => Err(e),
        }
    }

    pub fn recv(&mut self) -> Result<CastMessage, String> {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            if Instant::now() >= deadline {
                return Err("CastV2 read timed out".into());
            }
            match self.recv_once() {
                Ok(msg) => return Ok(msg),
                Err(CastRecvErr::WouldBlock) => continue,
                Err(CastRecvErr::Other(e)) => return Err(e),
            }
        }
    }

    fn recv_once(&mut self) -> Result<CastMessage, CastRecvErr> {
        let mut len_buf = [0u8; 4];
        if let Err(e) = self.stream.read_exact(&mut len_buf) {
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                return Err(CastRecvErr::WouldBlock);
            }
            return Err(CastRecvErr::Other(format!("CastV2 length read failed: {e}")));
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_CAST_FRAME_BYTES {
            return Err(CastRecvErr::Other(format!(
                "CastV2 frame size {len} out of bounds"
            )));
        }
        let mut framed = vec![0u8; 4 + len];
        framed[0..4].copy_from_slice(&len_buf);
        self.stream
            .read_exact(&mut framed[4..])
            .map_err(|e| CastRecvErr::Other(format!("CastV2 body read failed: {e}")))?;
        CastMessage::decode_framed(&framed).map_err(CastRecvErr::Other)
    }
}

enum CastRecvErr {
    WouldBlock,
    Other(String),
}

pub fn build_launch_payload(req_id: u32, app_id: &str) -> String {
    serde_json::json!({
        "type": "LAUNCH",
        "requestId": req_id,
        "appId": app_id,
    })
    .to_string()
}

pub fn build_load_payload(req_id: u32, content_url: &str, content_type: &str, title: &str) -> String {
    serde_json::json!({
        "type": "LOAD",
        "requestId": req_id,
        "autoplay": true,
        "media": {
            "contentId": content_url,
            "contentType": content_type,
            "streamType": "BUFFERED",
            "metadata": {
                "metadataType": 0,
                "title": title,
            }
        }
    })
    .to_string()
}

pub fn build_volume_payload(req_id: u32, level: f32) -> String {
    serde_json::json!({
        "type": "SET_VOLUME",
        "requestId": req_id,
        "volume": { "level": level.clamp(0.0, 1.0) }
    })
    .to_string()
}

pub fn extract_transport_id(receiver_status_json: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(receiver_status_json).ok()?;
    let apps = val.get("status")?.get("applications")?.as_array()?;
    for app in apps {
        if let Some(tid) = app.get("transportId").and_then(|t| t.as_str())
            && !tid.is_empty()
        {
            return Some(tid.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_lan_cast_target() {
        let err = CastV2Client::connect(Ipv4Addr::new(1, 1, 1, 1), 8009)
            .err()
            .unwrap();
        assert!(err.contains("private LAN"));
    }

    #[test]
    fn builds_valid_cast_json_payloads_and_extracts_transport_id() {
        let launch = build_launch_payload(1, DEFAULT_MEDIA_RECEIVER_APP_ID);
        assert!(launch.contains("CC1AD845"));
        let load = build_load_payload(2, "http://192.168.1.5/v.mp4", "video/mp4", "Demo");
        assert!(load.contains("\"LOAD\""));
        let vol = build_volume_payload(3, 1.5);
        let parsed: serde_json::Value = serde_json::from_str(&vol).unwrap();
        assert_eq!(parsed["volume"]["level"].as_f64().unwrap(), 1.0);

        let status = r#"{"type":"RECEIVER_STATUS","status":{"applications":[{"appId":"CC1AD845","transportId":"web-42"}]}}"#;
        assert_eq!(extract_transport_id(status).as_deref(), Some("web-42"));
    }
}
