// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Safe wrapper around Haiku `BScreen::GetBitmap` returning downscaled RGB24
//! frames for live screen mirroring, with a deterministic test-card fallback on
//! non-Haiku hosts for unit tests.

#[derive(Debug, Clone)]
pub struct RgbFrame {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
}

#[cfg(target_os = "haiku")]
mod haiku_ffi {
    use super::RgbFrame;

    #[repr(C)]
    struct ScreenGrabRgb {
        width: u32,
        height: u32,
        rgb: *mut u8,
        len: usize,
    }

    unsafe extern "C" {
        fn renku_cast_grab_screen_rgb(
            max_w: u32,
            max_h: u32,
            include_cursor: i32,
            out: *mut ScreenGrabRgb,
        ) -> i32;
        fn renku_cast_free_screen_rgb(ptr: *mut u8);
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
        struct FfiBuf(*mut u8);
        impl Drop for FfiBuf {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { renku_cast_free_screen_rgb(self.0) };
                }
            }
        }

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
}
