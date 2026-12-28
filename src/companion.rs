// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Optional external AirPlay Screen Mirroring companion supervisor (`uxplay`).
//! Keeps `renku-cast` 100% MIT and `#![forbid(unsafe_code)]` while allowing
//! users who install a GPLv3 `uxplay` companion package to get full iPhone
//! FairPlay Screen Mirroring directly from the Cast Receive tab.

#![forbid(unsafe_code)]

use crate::receiver::ReceiverMode;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

const COMPANION_PATHS: &[&str] = &[
    "/boot/system/bin/uxplay",
    "/boot/home/config/non-packaged/bin/uxplay",
];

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
}

impl CompanionReceiver {
    /// Starts the external `uxplay` companion process when installed.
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

        let mut cmd = Command::new(binary);
        cmd.arg("-n")
            .arg(name)
            .arg("-nh")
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
        let child = cmd
            .spawn()
            .map_err(|e| format!("failed to launch companion receiver: {e}"))?;
        Ok(Self { child: Some(child) })
    }

    pub fn stop(&mut self) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_start_when_mode_is_off() {
        let res = CompanionReceiver::start(Path::new("/nonexistent"), "RenkuOS", ReceiverMode::Off, None);
        assert!(res.is_err());
    }
}
