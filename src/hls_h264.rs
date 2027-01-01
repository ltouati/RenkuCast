// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust H.264 Baseline `I_PCM` + MPEG-TS + HLS live stream encoder for
//! modern AirPlay 2 receivers (tvOS 18–27 `VideoV2` / `type: 130`).
//!
//! Uses standard ITU-T H.264 Baseline `I_PCM` macroblocks (`mb_type = 25`)
//! with limited-range BT.601 YUV420 (`Y ∈ [16, 235]`, `Cb/Cr ∈ [16, 240]`),
//! delivering lossless crisp desktop text with zero external codec crates and
//! `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::time::Instant;

/// Fixed 16:9 output dimensions (exact multiples of 16: 64×36 macroblocks).
pub const HLS_WIDTH: u32 = 1024;
pub const HLS_HEIGHT: u32 = 576;
pub const HLS_SEGMENT_MS: u64 = 500;
const HLS_PTS_PER_SEGMENT: u64 = 45_000; // 0.5s at 90 kHz clock
const TS_PACKET_LEN: usize = 188;

struct BitWriter {
    buf: Vec<u8>,
    cur: u8,
    bits: u8,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            cur: 0,
            bits: 0,
        }
    }

    fn write_bits(&mut self, val: u32, count: u8) {
        for shift in (0..count).rev() {
            self.cur = (self.cur << 1) | (((val >> shift) & 1) as u8);
            self.bits += 1;
            if self.bits == 8 {
                self.buf.push(self.cur);
                self.cur = 0;
                self.bits = 0;
            }
        }
    }

    fn write_ue(&mut self, val: u32) {
        let code = val + 1;
        let nbits = (32 - code.leading_zeros()) as u8;
        self.write_bits(0, nbits - 1);
        self.write_bits(code, nbits);
    }

    fn write_se(&mut self, val: i32) {
        let mapped = if val > 0 {
            (val as u32) * 2 - 1
        } else {
            (val.unsigned_abs()) * 2
        };
        self.write_ue(mapped);
    }

    fn align_zero(&mut self) {
        if self.bits > 0 {
            self.buf.push(self.cur << (8 - self.bits));
            self.cur = 0;
            self.bits = 0;
        }
    }

    fn rbsp_trailing_bits(&mut self) {
        self.write_bits(1, 1);
        self.align_zero();
    }

    fn write_bytes_aligned(&mut self, data: &[u8]) {
        debug_assert_eq!(self.bits, 0);
        self.buf.extend_from_slice(data);
    }
}

fn append_annexb_nal(out: &mut Vec<u8>, nal_header: u8, rbsp: &[u8]) {
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, nal_header]);
    let mut zeros = 0u8;
    for &b in rbsp {
        if zeros >= 2 && b <= 3 {
            out.push(0x03);
            zeros = 0;
        }
        out.push(b);
        if b == 0 {
            zeros = zeros.saturating_add(1);
        } else {
            zeros = 0;
        }
    }
}

fn build_sps_rbsp(w_mbs: u32, h_mbs: u32) -> Vec<u8> {
    let mut bw = BitWriter::with_capacity(32);
    bw.write_bits(66, 8); // Baseline profile
    bw.write_bits(0xC0, 8); // constraint_set0_flag | constraint_set1_flag
    bw.write_bits(40, 8); // Level 4.0
    bw.write_ue(0); // seq_parameter_set_id
    bw.write_ue(0); // log2_max_frame_num_minus4
    bw.write_ue(2); // pic_order_cnt_type = 2 (no POC fields in slice header)
    bw.write_ue(0); // max_num_ref_frames = 0 (all IDR)
    bw.write_bits(0, 1); // gaps_in_frame_num_value_allowed_flag
    bw.write_ue(w_mbs.saturating_sub(1));
    bw.write_ue(h_mbs.saturating_sub(1));
    bw.write_bits(1, 1); // frame_mbs_only_flag
    bw.write_bits(1, 1); // direct_8x8_inference_flag
    bw.write_bits(0, 1); // frame_cropping_flag
    bw.write_bits(0, 1); // vui_parameters_present_flag
    bw.rbsp_trailing_bits();
    bw.buf
}

fn build_pps_rbsp() -> Vec<u8> {
    let mut bw = BitWriter::with_capacity(16);
    bw.write_ue(0); // pic_parameter_set_id
    bw.write_ue(0); // seq_parameter_set_id
    bw.write_bits(0, 1); // entropy_coding_mode_flag (CAVLC)
    bw.write_bits(0, 1); // bottom_field_pic_order_in_frame_present_flag
    bw.write_ue(0); // num_slice_groups_minus1
    bw.write_ue(0); // num_ref_idx_l0_default_active_minus1
    bw.write_ue(0); // num_ref_idx_l1_default_active_minus1
    bw.write_bits(0, 1); // weighted_pred_flag
    bw.write_bits(0, 2); // weighted_bipred_idc
    bw.write_se(0); // pic_init_qp_minus26
    bw.write_se(0); // pic_init_qs_minus26
    bw.write_se(0); // chroma_qp_index_offset
    bw.write_bits(0, 1); // deblocking_filter_control_present_flag
    bw.write_bits(0, 1); // constrained_intra_pred_flag
    bw.write_bits(0, 1); // redundant_pic_cnt_present_flag
    bw.rbsp_trailing_bits();
    bw.buf
}

/// Converts an RGB24 frame into a center-letterboxed limited-range BT.601
/// YUV420 planar buffer (`y`, `cb`, `cr`) of exact size `dst_w × dst_h`
/// (both must be non-zero multiples of 16).
pub fn rgb_to_letterboxed_yuv420(
    rgb: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    let cw = dw / 2;
    let ch = dh / 2;

    // Limited-range BT.601 black: Y = 16, Cb = 128, Cr = 128
    let mut y_plane = vec![16u8; dw * dh];
    let mut cb_plane = vec![128u8; cw * ch];
    let mut cr_plane = vec![128u8; cw * ch];

    if src_w == 0 || src_h == 0 || rgb.len() < (src_w as usize) * (src_h as usize) * 3 {
        return (y_plane, cb_plane, cr_plane);
    }

    let sw = src_w as usize;
    let sh = src_h as usize;
    let (fit_w, fit_h) = if sw <= dw && sh <= dh {
        (sw, sh)
    } else if sw * dh >= sh * dw {
        (dw, ((sh * dw) / sw).max(2))
    } else {
        (((sw * dh) / sh).max(2), dh)
    };
    let fit_w = fit_w.min(dw);
    let fit_h = fit_h.min(dh);
    let off_x = ((dw - fit_w) / 2) & !1;
    let off_y = ((dh - fit_h) / 2) & !1;

    // Fill Y plane
    for dy in 0..fit_h {
        let sy = (dy * sh) / fit_h;
        let dst_row = (off_y + dy) * dw + off_x;
        let src_row = sy * sw;
        for dx in 0..fit_w {
            let sx = (dx * sw) / fit_w;
            let s_idx = (src_row + sx) * 3;
            let r = i32::from(rgb[s_idx]);
            let g = i32::from(rgb[s_idx + 1]);
            let b = i32::from(rgb[s_idx + 2]);
            let y = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
            y_plane[dst_row + dx] = y.clamp(16, 235) as u8;
        }
    }

    // Fill 2×2 averaged Cb / Cr planes
    for cy in 0..(fit_h / 2) {
        let sy0 = ((cy * 2) * sh) / fit_h;
        let sy1 = ((cy * 2 + 1).min(fit_h - 1) * sh) / fit_h;
        let c_row = (off_y / 2 + cy) * cw + (off_x / 2);
        for cx in 0..(fit_w / 2) {
            let sx0 = ((cx * 2) * sw) / fit_w;
            let sx1 = ((cx * 2 + 1).min(fit_w - 1) * sw) / fit_w;
            let mut r_sum = 0i32;
            let mut g_sum = 0i32;
            let mut b_sum = 0i32;
            for &(sy, sx) in &[(sy0, sx0), (sy0, sx1), (sy1, sx0), (sy1, sx1)] {
                let s_idx = (sy * sw + sx) * 3;
                r_sum += i32::from(rgb[s_idx]);
                g_sum += i32::from(rgb[s_idx + 1]);
                b_sum += i32::from(rgb[s_idx + 2]);
            }
            let r = r_sum >> 2;
            let g = g_sum >> 2;
            let b = b_sum >> 2;
            let cb = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let cr = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
            cb_plane[c_row + cx] = cb.clamp(16, 240) as u8;
            cr_plane[c_row + cx] = cr.clamp(16, 240) as u8;
        }
    }

    (y_plane, cb_plane, cr_plane)
}

/// Encodes a YUV420 frame into an Annex-B H.264 Access Unit (`AUD + SPS + PPS + IDR I_PCM`).
pub fn encode_h264_ipcm_access_unit(
    width: u32,
    height: u32,
    idr_id: u32,
    y_plane: &[u8],
    cb_plane: &[u8],
    cr_plane: &[u8],
) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 || !width.is_multiple_of(16) || !height.is_multiple_of(16) {
        return Err("H.264 dimensions must be non-zero multiples of 16".into());
    }
    let w = width as usize;
    let h = height as usize;
    let cw = w / 2;
    if y_plane.len() != w * h || cb_plane.len() != cw * (h / 2) || cr_plane.len() != cw * (h / 2) {
        return Err("YUV420 plane sizes do not match width x height".into());
    }

    let w_mbs = width / 16;
    let h_mbs = height / 16;
    let mb_count = (w_mbs as usize) * (h_mbs as usize);

    let mut slice_bw = BitWriter::with_capacity(mb_count * 386 + 32);
    slice_bw.write_ue(0); // first_mb_in_slice
    slice_bw.write_ue(7); // slice_type = I (all I)
    slice_bw.write_ue(0); // pic_parameter_set_id
    slice_bw.write_bits(0, 4); // frame_num (log2_max_frame_num_minus4 = 0)
    slice_bw.write_ue(idr_id & 0xFFFF); // idr_pic_id
    slice_bw.write_bits(0, 1); // no_output_of_prior_pics_flag
    slice_bw.write_bits(0, 1); // long_term_reference_flag
    slice_bw.write_se(0); // slice_qp_delta

    for mby in 0..(h_mbs as usize) {
        for mbx in 0..(w_mbs as usize) {
            slice_bw.write_ue(25); // mb_type = I_PCM
            slice_bw.align_zero();
            let y0 = mby * 16;
            let x0 = mbx * 16;
            for row in 0..16 {
                let start = (y0 + row) * w + x0;
                slice_bw.write_bytes_aligned(&y_plane[start..start + 16]);
            }
            let cy0 = mby * 8;
            let cx0 = mbx * 8;
            for row in 0..8 {
                let start = (cy0 + row) * cw + cx0;
                slice_bw.write_bytes_aligned(&cb_plane[start..start + 8]);
            }
            for row in 0..8 {
                let start = (cy0 + row) * cw + cx0;
                slice_bw.write_bytes_aligned(&cr_plane[start..start + 8]);
            }
        }
    }
    slice_bw.rbsp_trailing_bits();

    let sps = build_sps_rbsp(w_mbs, h_mbs);
    let pps = build_pps_rbsp();
    let mut au = Vec::with_capacity(slice_bw.buf.len() + 64);
    // Access Unit Delimiter (AUD)
    au.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]);
    append_annexb_nal(&mut au, 0x67, &sps);
    append_annexb_nal(&mut au, 0x68, &pps);
    append_annexb_nal(&mut au, 0x65, &slice_bw.buf);
    Ok(au)
}

fn crc32_mpeg2(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn write_ts_packet(
    out: &mut Vec<u8>,
    pid: u16,
    pusi: bool,
    cc: u8,
    payload: &[u8],
    pcr_90k: Option<u64>,
) -> usize {
    let mut pkt = [0xFFu8; TS_PACKET_LEN];
    pkt[0] = 0x47;
    pkt[1] = (if pusi { 0x40 } else { 0x00 }) | (((pid >> 8) & 0x1F) as u8);
    pkt[2] = (pid & 0xFF) as u8;

    if let Some(pcr) = pcr_90k {
        let max_payload = 184 - 8; // 1 len byte + 1 flags byte + 6 PCR bytes
        let take = payload.len().min(max_payload);
        let stuff = max_payload - take;
        pkt[3] = 0x30 | (cc & 0x0F);
        pkt[4] = (7 + stuff) as u8;
        pkt[5] = 0x10; // PCR_flag
        pkt[6] = ((pcr >> 25) & 0xFF) as u8;
        pkt[7] = ((pcr >> 17) & 0xFF) as u8;
        pkt[8] = ((pcr >> 9) & 0xFF) as u8;
        pkt[9] = ((pcr >> 1) & 0xFF) as u8;
        pkt[10] = (((pcr & 1) << 7) as u8) | 0x7E;
        pkt[11] = 0x00;
        // Bytes 12..(12+stuff) are already 0xFF stuffing
        let start = 12 + stuff;
        pkt[start..start + take].copy_from_slice(&payload[..take]);
        out.extend_from_slice(&pkt);
        return take;
    }

    if payload.len() < 184 {
        let pad = 184 - payload.len();
        pkt[3] = 0x30 | (cc & 0x0F);
        pkt[4] = (pad - 1) as u8;
        if pad > 1 {
            pkt[5] = 0x00;
        }
        pkt[4 + pad..].copy_from_slice(payload);
        out.extend_from_slice(&pkt);
        return payload.len();
    }

    pkt[3] = 0x10 | (cc & 0x0F);
    pkt[4..].copy_from_slice(&payload[..184]);
    out.extend_from_slice(&pkt);
    184
}

/// Muxes one or more Annex-B H.264 access units into a valid MPEG-TS segment
/// with PAT (PID `0x0000`), PMT (PID `0x1000`, H.264 stream `0x1B`), and PES
/// video packets (PID `0x0100`) carrying 90 kHz PTS and PCR timestamps.
pub fn mux_mpegts_segment(
    access_units: &[&[u8]],
    base_pts_90k: u64,
    frame_dur_90k: u64,
) -> Vec<u8> {
    let total_payload: usize = access_units.iter().map(|au| au.len() + 14).sum();
    let mut out = Vec::with_capacity(((total_payload / 184) + 8) * TS_PACKET_LEN);

    // PAT: program 1 -> PMT PID 0x1000
    let pat_sec: [u8; 12] = [
        0x00, 0xB0, 0x0D, 0x00, 0x01, 0xC1, 0x00, 0x00, 0x00, 0x01, 0xF0, 0x00,
    ];
    let mut pat = Vec::with_capacity(17);
    pat.push(0x00); // pointer_field
    pat.extend_from_slice(&pat_sec);
    pat.extend_from_slice(&crc32_mpeg2(&pat_sec).to_be_bytes());
    write_ts_packet(&mut out, 0x0000, true, 0, &pat, None);

    // PMT: PCR PID 0x0100, stream_type 0x1B (H.264) on PID 0x0100
    let pmt_sec: [u8; 17] = [
        0x02, 0xB0, 0x12, 0x00, 0x01, 0xC1, 0x00, 0x00, 0xE1, 0x00, 0xF0, 0x00, 0x1B, 0xE1, 0x00,
        0xF0, 0x00,
    ];
    let mut pmt = Vec::with_capacity(22);
    pmt.push(0x00); // pointer_field
    pmt.extend_from_slice(&pmt_sec);
    pmt.extend_from_slice(&crc32_mpeg2(&pmt_sec).to_be_bytes());
    write_ts_packet(&mut out, 0x1000, true, 0, &pmt, None);

    let mut cc = 0u8;
    for (idx, au) in access_units.iter().enumerate() {
        let pts = base_pts_90k.wrapping_add((idx as u64).wrapping_mul(frame_dur_90k))
            & ((1u64 << 33) - 1);
        let pts_bytes: [u8; 5] = [
            0x21 | ((((pts >> 30) & 0x07) << 1) as u8),
            ((pts >> 22) & 0xFF) as u8,
            0x01 | ((((pts >> 15) & 0x7F) << 1) as u8),
            ((pts >> 7) & 0xFF) as u8,
            0x01 | (((pts & 0x7F) << 1) as u8),
        ];
        let mut pes = Vec::with_capacity(14 + au.len());
        pes.extend_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05]);
        pes.extend_from_slice(&pts_bytes);
        pes.extend_from_slice(au);

        let mut off = 0usize;
        let mut first = true;
        while off < pes.len() {
            let used = write_ts_packet(
                &mut out,
                0x0100,
                first,
                cc,
                &pes[off..],
                first.then_some(pts),
            );
            cc = (cc + 1) & 0x0F;
            off += used;
            first = false;
        }
    }
    out
}

/// Builds an RFC 8216 live sliding-window HLS playlist advancing every 500 ms.
pub fn build_live_hls_playlist(started_at: Instant) -> String {
    let cur_seq = (started_at.elapsed().as_millis() as u64 / HLS_SEGMENT_MS) + 3;
    let s0 = cur_seq.saturating_sub(2);
    format!(
        "#EXTM3U\n\
         #EXT-X-VERSION:3\n\
         #EXT-X-TARGETDURATION:1\n\
         #EXT-X-MEDIA-SEQUENCE:{s0}\n\
         #EXT-X-INDEPENDENT-SEGMENTS\n\
         #EXTINF:0.500,\n\
         seg-{s0}.ts\n\
         #EXTINF:0.500,\n\
         seg-{s1}.ts\n\
         #EXTINF:0.500,\n\
         seg-{s2}.ts\n",
        s0 = s0,
        s1 = s0 + 1,
        s2 = s0 + 2
    )
}

/// Captures the live screen and encodes a single 500 ms MPEG-TS H.264 segment
/// ready for `AppleCoreMedia` / AirPlay 2 HLS playback.
pub fn encode_screen_hls_segment(seg_seq: u64) -> Result<Vec<u8>, String> {
    let frame = renku_screen_grab::grab_screen_rgb(HLS_WIDTH, HLS_HEIGHT, true)?;
    let (y, cb, cr) =
        rgb_to_letterboxed_yuv420(&frame.rgb, frame.width, frame.height, HLS_WIDTH, HLS_HEIGHT);
    let au = encode_h264_ipcm_access_unit(
        HLS_WIDTH,
        HLS_HEIGHT,
        (seg_seq & 0xFFFF) as u32,
        &y,
        &cb,
        &cr,
    )?;
    let base_pts = seg_seq.saturating_add(1).saturating_mul(HLS_PTS_PER_SEGMENT);
    Ok(mux_mpegts_segment(&[&au], base_pts, HLS_PTS_PER_SEGMENT))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letterbox_yuv420_clamps_to_bt601_video_range() {
        // Pure black and pure white 32x16 RGB input -> must stay inside [16..235] / [16..240]
        let mut rgb = vec![0u8; 32 * 16 * 3];
        for px in rgb.as_chunks_mut::<3>().0.iter_mut().skip(32 * 8) {
            *px = [255, 255, 255];
        }
        let (y, cb, cr) = rgb_to_letterboxed_yuv420(&rgb, 32, 16, 64, 32);
        assert_eq!(y.len(), 64 * 32);
        assert_eq!(cb.len(), 32 * 16);
        assert_eq!(cr.len(), 32 * 16);
        assert!(y.iter().all(|&v| (16..=235).contains(&v)));
        assert!(cb.iter().all(|&v| (16..=240).contains(&v)));
        assert!(cr.iter().all(|&v| (16..=240).contains(&v)));
        assert!(y.contains(&16));
        assert!(y.contains(&235));
    }

    #[test]
    fn h264_ipcm_access_unit_and_mpegts_segment_are_structurally_valid() {
        let rgb = vec![0x80u8; 64 * 32 * 3];
        let (y, cb, cr) = rgb_to_letterboxed_yuv420(&rgb, 64, 32, 64, 32);
        let au = encode_h264_ipcm_access_unit(64, 32, 7, &y, &cb, &cr).unwrap();

        // Starts with AUD (09 F0), followed by SPS (67), PPS (68), IDR (65)
        assert_eq!(&au[0..6], &[0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]);
        assert!(au.windows(5).any(|w| w == [0x00, 0x00, 0x00, 0x01, 0x67]));
        assert!(au.windows(5).any(|w| w == [0x00, 0x00, 0x00, 0x01, 0x68]));
        assert!(au.windows(5).any(|w| w == [0x00, 0x00, 0x00, 0x01, 0x65]));

        let ts = mux_mpegts_segment(&[&au], 90_000, 45_000);
        assert_eq!(ts.len() % TS_PACKET_LEN, 0);
        assert!(ts.len() >= TS_PACKET_LEN * 4);
        // Every 188-byte packet starts with sync byte 0x47
        for pkt in ts.as_chunks::<TS_PACKET_LEN>().0 {
            assert_eq!(pkt[0], 0x47);
        }
        // Packet 0 = PAT (PID 0x0000), Packet 1 = PMT (PID 0x1000), Packet 2 = PES (PID 0x0100)
        assert_eq!(((u16::from(ts[1]) & 0x1F) << 8) | u16::from(ts[2]), 0x0000);
        assert_eq!(
            ((u16::from(ts[189]) & 0x1F) << 8) | u16::from(ts[190]),
            0x1000
        );
        assert_eq!(
            ((u16::from(ts[377]) & 0x1F) << 8) | u16::from(ts[378]),
            0x0100
        );
    }

    #[test]
    fn live_playlist_is_valid_hls_v3_without_endlist() {
        let pl = build_live_hls_playlist(Instant::now());
        assert!(pl.starts_with("#EXTM3U\n"));
        assert!(pl.contains("#EXT-X-VERSION:3\n"));
        assert!(pl.contains("#EXT-X-MEDIA-SEQUENCE:"));
        assert!(pl.contains("#EXT-X-INDEPENDENT-SEGMENTS\n"));
        assert!(pl.contains("seg-1.ts\n"));
        assert!(!pl.contains("#EXT-X-ENDLIST"));
    }
}
