// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Safe wrappers around Haiku screen capture (`BScreen::ReadBitmap` into a
//! reused `BBitmap`) and optional Reverse-Venus VA-API/KMS hardware H.264
//! encoding (`dlopen("libvenus_transport.so")`), with clean software fallbacks
//! when Venus is absent or on non-Haiku hosts.

#[derive(Debug, Clone)]
pub struct RgbFrame {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
}

/// Metadata describing an active Reverse-Venus VA-API H.264 hardware encoder session.
#[derive(Debug, Clone)]
pub struct VenusH264Info {
    pub width: u32,
    pub height: u32,
    pub uses_kms: bool,
    pub hw_active: bool,
    pub backend: String,
    pub driver: String,
}

/// Single Annex-B H.264 access unit emitted by `VenusH264Encoder`.
#[derive(Debug, Clone)]
pub struct EncodedH264Frame {
    pub annexb: Vec<u8>,
    pub is_keyframe: bool,
}

/// Outcome of a single `VenusH264Encoder::encode_frame` call.
#[derive(Debug)]
pub enum VenusEncodeOutcome {
    Packet(EncodedH264Frame),
    NeedMore,
    ResizeRequired,
}

#[cfg(target_os = "haiku")]
mod haiku_ffi {
    use super::{EncodedH264Frame, RgbFrame, VenusEncodeOutcome, VenusH264Info};

    #[repr(C)]
    struct ScreenGrabRgb {
        width: u32,
        height: u32,
        rgb: *mut u8,
        len: usize,
    }

    #[repr(C)]
    pub(super) struct RenkuVenusH264Session {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct VenusH264InfoC {
        width: u32,
        height: u32,
        uses_kms: u8,
        hw_active: u8,
        backend: [std::ffi::c_char; 24],
        driver: [std::ffi::c_char; 48],
    }

    #[repr(C)]
    struct VenusH264PacketC {
        data: *mut u8,
        len: usize,
        is_keyframe: u8,
    }

    unsafe extern "C" {
        fn renku_cast_grab_screen_rgb(
            max_w: u32,
            max_h: u32,
            include_cursor: i32,
            out: *mut ScreenGrabRgb,
        ) -> i32;
        fn renku_cast_free_screen_rgb(ptr: *mut u8);
        fn renku_cast_release_screen_cache(mark_shutdown: i32);

        fn renku_cast_venus_h264_create(
            max_w: u32,
            max_h: u32,
            bitrate_kbps: u32,
            fps: u32,
            out_info: *mut VenusH264InfoC,
        ) -> *mut RenkuVenusH264Session;
        fn renku_cast_venus_h264_encode(
            session: *mut RenkuVenusH264Session,
            pts_us: i64,
            force_idr: i32,
            out_pkt: *mut VenusH264PacketC,
        ) -> i32;
        fn renku_cast_venus_h264_destroy(session: *mut RenkuVenusH264Session);
    }

    struct FfiBuf(*mut u8);
    impl Drop for FfiBuf {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { renku_cast_free_screen_rgb(self.0) };
            }
        }
    }

    fn c_buf_to_string(buf: &[std::ffi::c_char]) -> String {
        let bytes: Vec<u8> = buf
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn grab(max_w: u32, max_h: u32, include_cursor: bool) -> Result<RgbFrame, String> {
        let mut raw = ScreenGrabRgb {
            width: 0,
            height: 0,
            rgb: std::ptr::null_mut(),
            len: 0,
        };
        let rc = unsafe {
            renku_cast_grab_screen_rgb(
                max_w.clamp(64, 1920),
                max_h.clamp(64, 1080),
                i32::from(include_cursor),
                &mut raw,
            )
        };
        let guard = FfiBuf(raw.rgb);
        if rc != 0 || guard.0.is_null() || raw.len == 0 {
            return Err(format!("BScreen capture failed (rc={rc})"));
        }
        let expected = (raw.width as usize)
            .checked_mul(raw.height as usize)
            .and_then(|px| px.checked_mul(3));
        if expected != Some(raw.len) {
            return Err("BScreen capture returned inconsistent buffer length".into());
        }
        let rgb = unsafe { std::slice::from_raw_parts(guard.0, raw.len) }.to_vec();
        Ok(RgbFrame {
            width: raw.width,
            height: raw.height,
            rgb,
        })
    }

    pub fn release_cache(mark_shutdown: bool) {
        unsafe { renku_cast_release_screen_cache(i32::from(mark_shutdown)) };
    }

    pub(super) struct VenusSessionHandle {
        ptr: *mut RenkuVenusH264Session,
    }

    // SAFETY: Each `VenusSessionHandle` owns an isolated Venus transport client,
    // context, and BAR4 blobs exclusively and is moved to a single producer thread.
    unsafe impl Send for VenusSessionHandle {}

    impl VenusSessionHandle {
        pub(super) fn try_open(
            max_w: u32,
            max_h: u32,
            bitrate_kbps: u32,
            fps: u32,
        ) -> Option<(Self, VenusH264Info)> {
            let mut info_c = VenusH264InfoC {
                width: 0,
                height: 0,
                uses_kms: 0,
                hw_active: 0,
                backend: [0; 24],
                driver: [0; 48],
            };
            let ptr = unsafe {
                renku_cast_venus_h264_create(max_w, max_h, bitrate_kbps, fps, &mut info_c)
            };
            if ptr.is_null() {
                return None;
            }
            let info = VenusH264Info {
                width: info_c.width,
                height: info_c.height,
                uses_kms: info_c.uses_kms != 0,
                hw_active: info_c.hw_active != 0,
                backend: c_buf_to_string(&info_c.backend),
                driver: c_buf_to_string(&info_c.driver),
            };
            Some((Self { ptr }, info))
        }

        pub(super) fn encode(
            &mut self,
            pts_us: i64,
            force_idr: bool,
        ) -> Result<VenusEncodeOutcome, String> {
            let mut pkt = VenusH264PacketC {
                data: std::ptr::null_mut(),
                len: 0,
                is_keyframe: 0,
            };
            let rc = unsafe {
                renku_cast_venus_h264_encode(self.ptr, pts_us, i32::from(force_idr), &mut pkt)
            };
            let guard = FfiBuf(pkt.data);
            match rc {
                0 => {
                    if guard.0.is_null() || pkt.len == 0 {
                        return Err("Venus VA-API returned empty packet".into());
                    }
                    let annexb = unsafe { std::slice::from_raw_parts(guard.0, pkt.len) }.to_vec();
                    Ok(VenusEncodeOutcome::Packet(EncodedH264Frame {
                        annexb,
                        is_keyframe: pkt.is_keyframe != 0,
                    }))
                }
                1 => Ok(VenusEncodeOutcome::ResizeRequired),
                2 => Ok(VenusEncodeOutcome::NeedMore),
                other => Err(format!("Venus VA-API encode failed (rc={other})")),
            }
        }
    }

    impl Drop for VenusSessionHandle {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { renku_cast_venus_h264_destroy(self.ptr) };
                self.ptr = std::ptr::null_mut();
            }
        }
    }
}

/// Optional hardware Reverse-Venus VA-API/KMS H.264 encoder session.
/// Returns `None` from `try_open` when Reverse-Venus is unavailable (e.g. QEMU
/// or non-Haiku hosts), allowing callers to fall back to pure-Rust H.264.
pub struct VenusH264Encoder {
    #[cfg(target_os = "haiku")]
    handle: haiku_ffi::VenusSessionHandle,
    info: VenusH264Info,
}

impl VenusH264Encoder {
    pub fn try_open(max_w: u32, max_h: u32, bitrate_kbps: u32, fps: u32) -> Option<Self> {
        #[cfg(target_os = "haiku")]
        {
            let (handle, info) = haiku_ffi::VenusSessionHandle::try_open(
                max_w,
                max_h,
                bitrate_kbps,
                fps,
            )?;
            Some(Self { handle, info })
        }
        #[cfg(not(target_os = "haiku"))]
        {
            let _ = (max_w, max_h, bitrate_kbps, fps);
            None
        }
    }

    pub fn info(&self) -> &VenusH264Info {
        &self.info
    }

    pub fn encode_frame(
        &mut self,
        pts_us: i64,
        force_idr: bool,
    ) -> Result<VenusEncodeOutcome, String> {
        #[cfg(target_os = "haiku")]
        {
            self.handle.encode(pts_us, force_idr)
        }
        #[cfg(not(target_os = "haiku"))]
        {
            let _ = (pts_us, force_idr);
            Err("Venus VA-API unavailable on non-Haiku host".into())
        }
    }
}

/// Releases the cached `BBitmap` used by `BScreen::ReadBitmap()` while `be_app`
/// is still alive (e.g. when a casting session stops) so memory is reclaimed
/// immediately without blocking future captures.
pub fn release_screen_cache() {
    #[cfg(target_os = "haiku")]
    haiku_ffi::release_cache(false);
}

/// Permanently releases the cached `BBitmap` before `BApplication` exits and
/// prevents any background worker from allocating new `BBitmap`s during shutdown.
pub fn shutdown_screen_cache() {
    #[cfg(target_os = "haiku")]
    haiku_ffi::release_cache(true);
}

/// Captures the main screen as an RGB24 frame scaled to fit within `max_w x max_h`.
pub fn grab_screen_rgb(max_w: u32, max_h: u32, include_cursor: bool) -> Result<RgbFrame, String> {
    #[cfg(target_os = "haiku")]
    {
        haiku_ffi::grab(max_w, max_h, include_cursor)
    }
    #[cfg(not(target_os = "haiku"))]
    {
        let _ = include_cursor;
        let w = max_w.clamp(64, 640);
        let h = max_h.clamp(64, 360);
        let mut rgb = vec![0u8; (w as usize) * (h as usize) * 3];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 3) as usize;
                rgb[idx] = ((x * 255) / w) as u8;
                rgb[idx + 1] = ((y * 255) / h) as u8;
                rgb[idx + 2] = 0x58;
            }
        }
        Ok(RgbFrame {
            width: w,
            height: h,
            rgb,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grabs_valid_rgb24_frame() {
        let frame = grab_screen_rgb(320, 180, true).unwrap();
        assert_eq!(frame.width, 320);
        assert_eq!(frame.height, 180);
        assert_eq!(frame.rgb.len(), 320 * 180 * 3);
    }

    #[test]
    fn venus_encoder_returns_none_gracefully_on_non_haiku_host() {
        assert!(VenusH264Encoder::try_open(1024, 640, 260, 8).is_none());
    }

    #[test]
    fn screen_grab_cpp_has_no_static_bbitmap_destructor() {
        // Haiku libbe.so BBitmap::~BBitmap() calls debugger() if run during
        // __cxa_finalize after BApplication / app_server has shut down.
        let cpp = include_str!("../cpp/screen_grab.cpp");
        assert!(
            !cpp.contains("unique_ptr<BBitmap> gCachedBitmap"),
            "gCachedBitmap must not be a global std::unique_ptr<BBitmap> (crashes in BBitmap::_CleanUp on app quit)"
        );
        assert!(cpp.contains("renku_cast_release_screen_cache"));
        release_screen_cache();
        let _ = grab_screen_rgb(160, 90, true).unwrap();
        shutdown_screen_cache();
    }
}
