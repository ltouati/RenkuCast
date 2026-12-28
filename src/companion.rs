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
    MAX_MDNS_PACKET_BYTES, MDNS_ADDR, MDNS_PORT, encode_airplay_announcement_with_pk,
    encode_raop_announcement_with_pk, query_matches_airplay,
};
use crate::receiver::is_lan_ipv4;
use crate::receiver::ReceiverMode;
use crate::receiver_server::detect_lan_ipv4;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const COMPANION_PATHS: &[&str] = &[
    "/boot/system/bin/uxplay",
    "/boot/home/config/non-packaged/bin/uxplay",
];
const COMPANION_PORT: u16 = 7001;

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
    announcer: Option<JoinHandle<()>>,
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
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to launch companion receiver: {e}"))?;

        // Give uxplay a brief window to bind; if it exited immediately, fail cleanly
        // so Cast falls back to its built-in pure-Rust receiver.
        thread::sleep(Duration::from_millis(350));
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("companion receiver exited immediately ({status})"));
        }

        // Probe uxplay's live GET /info binary plist so our mDNS TXT `pk` matches
        // uxplay's Ed25519 public key byte-for-byte (required by iOS Screen Mirroring).
        let live_pk_hex = probe_companion_pk_hex(COMPANION_PORT);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let name_owned = name.to_string();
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
                        Err(_) => return,
                    },
                };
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
                if let Ok(pkt) = encode_airplay_announcement_with_pk(
                    &name_owned,
                    &hostname,
                    cur_ip,
                    COMPANION_PORT,
                    ttl,
                    live_pk_hex.as_deref(),
                ) {
                    let _ = sock.send_to(&pkt, target);
                }
                if let Ok(pkt) = encode_raop_announcement_with_pk(
                    &name_owned,
                    &hostname,
                    cur_ip,
                    COMPANION_PORT,
                    ttl,
                    live_pk_hex.as_deref(),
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
                    let mut should_reply = false;
                    for _ in 0..8 {
                        match sock.recv_from(&mut buf) {
                            Ok((n, src)) => {
                                if let std::net::SocketAddr::V4(v4) = src
                                    && is_lan_ipv4(*v4.ip())
                                    && query_matches_airplay(&buf[..n], &hostname)
                                {
                                    should_reply = true;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if should_reply
                        && last_reply.is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
                    {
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
            announcer: Some(announcer),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.announcer.take() {
            let _ = h.join();
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for CompanionReceiver {
    fn drop(&mut self) {
        self.stop();
    }
}

fn probe_companion_pk_hex(port: u16) -> Option<String> {
    for _ in 0..5 {
        if let Ok(resp) = AirPlayClient::probe_info(Ipv4Addr::LOCALHOST, port)
            && resp.status_code == 200
            && let Ok(plist::Value::Dictionary(dict)) = plist::from_bytes(&resp.body)
            && let Some(plist::Value::Data(pk_bytes)) = dict.get("pk")
            && pk_bytes.len() == 32
        {
            let mut hex = String::with_capacity(64);
            for b in pk_bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            return Some(hex);
        }
        thread::sleep(Duration::from_millis(120));
    }
    None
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
}
