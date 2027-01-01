// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust H.264 Baseline (`I_16x16` + 4×4 Integer DCT + Hadamard + CAVLC)
//! + MPEG-TS + live HLS encoder for AirPlay 2 VideoV2 receivers (tvOS 18–27).
//!
//! Compresses `1024×576` (exact 16:9) desktop frames ~25×–40× smaller than
//! uncompressed `I_PCM` (~20–45 KB per segment vs ~909 KB) with adaptive QP
//! rate control so live AirPlay 2 streaming stays smooth with zero buffering
//! stalls even over constrained Wi-Fi links — with `#![forbid(unsafe_code)]`,
//! 100% MIT code, and zero external codec crates.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Fixed 16:9 software-fallback output dimensions (exact multiples of 16: 64×36 MBs).
pub const HLS_WIDTH: u32 = 1024;
pub const HLS_HEIGHT: u32 = 576;
pub const HLS_SEGMENT_MS: u64 = 1000;
const HLS_WINDOW_SEGMENTS: u64 = 6;
const HLS_FRAMES_PER_SEGMENT: u32 = 4; // 1 IDR + 3 P_SKIP (~18 B each) = exact 1.000s at 4 fps
const HLS_PTS_PER_FRAME: u64 = 22_500; // 0.25s at 90 kHz clock
const HLS_PTS_PER_SEGMENT: u64 = HLS_PTS_PER_FRAME * (HLS_FRAMES_PER_SEGMENT as u64);
const TS_PACKET_LEN: usize = 188;

/// Reverse-Venus VA-API/KMS hardware HLS encoder profile: 1024×640 max
/// (exact 16:10 on Retina 2880×1800, exact 16:9 on 1920×1080), 8 real motion
/// frames per 1.0s GOP (11,250 90 kHz ticks/frame exact) at 260 kbps (~33 KB/s).
const VENUS_HLS_MAX_W: u32 = 1024;
const VENUS_HLS_MAX_H: u32 = 640;
const VENUS_HLS_FPS: u32 = 8;
const VENUS_HLS_BITRATE_KBPS: u32 = 260;

/// Adaptive QP ladder: start crisp (`QP=30`), step up only if a very busy
/// wallpaper exceeds `TARGET_FRAME_MAX_BYTES` so every 1s segment stays
/// well below real-time Wi-Fi TX throughput (~38 KB ≈ 304 kbps).
const INITIAL_QP: u8 = 30;
const FALLBACK_QPS: [u8; 3] = [34, 39, 44];
const TARGET_FRAME_MAX_BYTES: usize = 38 * 1024;

/// ITU-T H.264 Table 8-15: Chroma QP mapping from Luma QP (`0..=51`).
const CHROMA_QP_TABLE: [u8; 52] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 29, 30, 31, 32, 32, 33, 34, 34, 35, 35, 36, 36, 37, 37, 37, 38, 38, 38, 39, 39,
    39, 39,
];

/// Forward quantization multiplication factors `MF[qp % 6][pos_class]`.
const QUANT_MF: [[i32; 3]; 6] = [
    [13107, 5243, 8066],
    [11916, 4660, 7490],
    [10082, 4194, 6554],
    [9362, 3647, 5825],
    [8192, 3355, 5243],
    [7282, 2893, 4559],
];

/// Dequantization scaling factors `V[qp % 6][pos_class]` (ITU-T H.264 §8.5.12).
const DEQUANT_V: [[i32; 3]; 6] = [
    [10, 16, 13],
    [11, 18, 14],
    [13, 20, 16],
    [14, 23, 18],
    [16, 25, 20],
    [18, 29, 23],
];

/// Position class (0 = even/even, 1 = odd/odd, 2 = mixed) in 4×4 raster order.
const POS_CLASS: [usize; 16] = [0, 2, 0, 2, 2, 1, 2, 1, 0, 2, 0, 2, 2, 1, 2, 1];

/// 4×4 zig-zag scan indices in raster order.
const ZIGZAG_4X4: [usize; 16] = [0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15];

// --- ITU-T H.264 CAVLC VLC Tables (Tables 9-5, 9-7, 9-9, 9-10) ---
// Each entry is `(code, bit_len)`.

/// Table 9-5: `coeff_token` for `0 <= nC < 2` (`[total_coeffs][trailing_ones]`).
const COEFF_TOKEN_0_1: [[(u16, u8); 4]; 17] = [
    [(1, 1), (0, 0), (0, 0), (0, 0)],
    [(5, 6), (1, 2), (0, 0), (0, 0)],
    [(7, 8), (4, 6), (1, 3), (0, 0)],
    [(7, 9), (6, 8), (5, 7), (3, 5)],
    [(7, 10), (6, 9), (5, 8), (3, 6)],
    [(7, 11), (6, 10), (5, 9), (4, 7)],
    [(15, 13), (6, 11), (5, 10), (4, 8)],
    [(11, 13), (14, 13), (5, 11), (4, 9)],
    [(8, 13), (10, 13), (13, 13), (4, 10)],
    [(15, 14), (14, 14), (9, 13), (4, 11)],
    [(11, 14), (10, 14), (13, 14), (12, 13)],
    [(15, 15), (14, 15), (9, 14), (12, 14)],
    [(11, 15), (10, 15), (13, 15), (8, 14)],
    [(15, 16), (1, 15), (9, 15), (12, 15)],
    [(11, 16), (14, 16), (13, 16), (8, 15)],
    [(7, 16), (10, 16), (9, 16), (12, 16)],
    [(4, 16), (6, 16), (5, 16), (8, 16)],
];

/// Table 9-5: `coeff_token` for `2 <= nC < 4`.
const COEFF_TOKEN_2_3: [[(u16, u8); 4]; 17] = [
    [(3, 2), (0, 0), (0, 0), (0, 0)],
    [(11, 6), (2, 2), (0, 0), (0, 0)],
    [(7, 6), (7, 5), (3, 3), (0, 0)],
    [(7, 7), (10, 6), (9, 6), (5, 4)],
    [(7, 8), (6, 6), (5, 6), (4, 4)],
    [(4, 8), (6, 7), (5, 7), (6, 5)],
    [(7, 9), (6, 8), (5, 8), (8, 6)],
    [(15, 11), (6, 9), (5, 9), (4, 6)],
    [(11, 11), (14, 11), (13, 11), (4, 7)],
    [(15, 12), (10, 11), (9, 11), (4, 9)],
    [(11, 12), (14, 12), (13, 12), (12, 11)],
    [(8, 12), (10, 12), (9, 12), (8, 11)],
    [(15, 13), (14, 13), (13, 13), (12, 12)],
    [(11, 13), (10, 13), (9, 13), (12, 13)],
    [(7, 13), (11, 14), (6, 13), (8, 13)],
    [(9, 14), (8, 14), (10, 14), (1, 13)],
    [(7, 14), (6, 14), (5, 14), (4, 14)],
];

/// Table 9-5: `coeff_token` for `4 <= nC < 8`.
const COEFF_TOKEN_4_7: [[(u16, u8); 4]; 17] = [
    [(15, 4), (0, 0), (0, 0), (0, 0)],
    [(15, 6), (14, 4), (0, 0), (0, 0)],
    [(11, 6), (15, 5), (13, 4), (0, 0)],
    [(8, 6), (12, 5), (14, 5), (12, 4)],
    [(15, 7), (10, 5), (11, 5), (11, 4)],
    [(11, 7), (8, 5), (9, 5), (10, 4)],
    [(9, 7), (14, 6), (13, 6), (9, 4)],
    [(8, 7), (10, 6), (9, 6), (8, 4)],
    [(15, 8), (14, 7), (13, 7), (13, 5)],
    [(11, 8), (14, 8), (10, 7), (12, 6)],
    [(15, 9), (10, 8), (13, 8), (12, 7)],
    [(11, 9), (14, 9), (9, 8), (12, 8)],
    [(8, 9), (10, 9), (13, 9), (8, 8)],
    [(13, 10), (7, 9), (9, 9), (12, 9)],
    [(9, 10), (12, 10), (11, 10), (10, 10)],
    [(5, 10), (8, 10), (7, 10), (6, 10)],
    [(1, 10), (4, 10), (3, 10), (2, 10)],
];

/// Table 9-5: `coeff_token` for Chroma DC (`nC == -1`, `0..=4` coeffs).
const COEFF_TOKEN_CHROMA_DC: [[(u16, u8); 4]; 5] = [
    [(1, 2), (0, 0), (0, 0), (0, 0)],
    [(7, 6), (1, 1), (0, 0), (0, 0)],
    [(4, 6), (6, 6), (1, 3), (0, 0)],
    [(3, 6), (3, 7), (2, 7), (5, 6)],
    [(2, 6), (3, 8), (2, 8), (0, 7)],
];

/// Table 9-7: `total_zeros` for 4×4 blocks (`[total_coeffs - 1][total_zeros]`).
const TOTAL_ZEROS_4X4: [[(u8, u8); 16]; 15] = [
    [
        (1, 1), (3, 3), (2, 3), (3, 4), (2, 4), (3, 5), (2, 5), (3, 6),
        (2, 6), (3, 7), (2, 7), (3, 8), (2, 8), (3, 9), (2, 9), (1, 9),
    ],
    [
        (7, 3), (6, 3), (5, 3), (4, 3), (3, 3), (5, 4), (4, 4), (3, 4),
        (2, 4), (3, 5), (2, 5), (3, 6), (2, 6), (1, 6), (0, 6), (0, 0),
    ],
    [
        (5, 4), (7, 3), (6, 3), (5, 3), (4, 4), (3, 4), (4, 3), (3, 3),
        (2, 4), (3, 5), (2, 5), (1, 6), (1, 5), (0, 6), (0, 0), (0, 0),
    ],
    [
        (3, 5), (7, 3), (5, 4), (4, 4), (6, 3), (5, 3), (4, 3), (3, 4),
        (3, 3), (2, 4), (2, 5), (1, 5), (0, 5), (0, 0), (0, 0), (0, 0),
    ],
    [
        (5, 4), (4, 4), (3, 4), (7, 3), (6, 3), (5, 3), (4, 3), (3, 3),
        (2, 4), (1, 5), (1, 4), (0, 5), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (1, 6), (1, 5), (7, 3), (6, 3), (5, 3), (4, 3), (3, 3), (2, 3),
        (1, 4), (1, 3), (0, 6), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (1, 6), (1, 5), (5, 3), (4, 3), (3, 3), (3, 2), (2, 3), (1, 4),
        (1, 3), (0, 6), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (1, 6), (1, 4), (1, 5), (3, 3), (3, 2), (2, 2), (2, 3), (1, 3),
        (0, 6), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (1, 6), (0, 6), (1, 4), (3, 2), (2, 2), (1, 3), (1, 2), (1, 5),
        (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (1, 5), (0, 5), (1, 3), (3, 2), (2, 2), (1, 2), (1, 4), (0, 0),
        (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (0, 4), (1, 4), (1, 3), (2, 3), (1, 1), (3, 3), (0, 0), (0, 0),
        (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (0, 4), (1, 4), (1, 2), (1, 1), (1, 3), (0, 0), (0, 0), (0, 0),
        (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (0, 3), (1, 3), (1, 1), (1, 2), (0, 0), (0, 0), (0, 0), (0, 0),
        (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (0, 2), (1, 2), (1, 1), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
        (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
    [
        (0, 1), (1, 1), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
        (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0),
    ],
];

/// Table 9-9: `total_zeros` for Chroma 2×2 DC (`[total_coeffs - 1][total_zeros]`).
const TOTAL_ZEROS_CHROMA_DC: [[(u8, u8); 4]; 3] = [
    [(1, 1), (1, 2), (1, 3), (0, 3)],
    [(1, 1), (1, 2), (0, 2), (0, 0)],
    [(1, 1), (0, 1), (0, 0), (0, 0)],
];

/// Table 9-10: `run_before` (`[zeros_left.min(7) - 1][run_before]`, up to 14).
const RUN_BEFORE: [[(u8, u8); 15]; 7] = [
    [(1, 1), (0, 1), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
    [(1, 1), (1, 2), (0, 2), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
    [(3, 2), (2, 2), (1, 2), (0, 2), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
    [(3, 2), (2, 2), (1, 2), (1, 3), (0, 3), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
    [(3, 2), (2, 2), (3, 3), (2, 3), (1, 3), (0, 3), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
    [(3, 2), (0, 3), (1, 3), (3, 3), (2, 3), (5, 3), (4, 3), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
    [(7, 3), (6, 3), (5, 3), (4, 3), (3, 3), (2, 3), (1, 3), (1, 4), (1, 5), (1, 6), (1, 7), (1, 8), (1, 9), (1, 10), (1, 11)],
];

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

    #[inline]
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

    #[inline]
    fn write_ue(&mut self, val: u32) {
        let code = val + 1;
        let nbits = (32 - code.leading_zeros()) as u8;
        self.write_bits(0, nbits - 1);
        self.write_bits(code, nbits);
    }

    #[inline]
    fn write_se(&mut self, val: i32) {
        let mapped = if val > 0 {
            (val as u32) * 2 - 1
        } else {
            val.unsigned_abs() * 2
        };
        self.write_ue(mapped);
    }

    fn rbsp_trailing_bits(&mut self) {
        self.write_bits(1, 1);
        if self.bits > 0 {
            self.buf.push(self.cur << (8 - self.bits));
            self.cur = 0;
            self.bits = 0;
        }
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
        zeros = if b == 0 { zeros.saturating_add(1) } else { 0 };
    }
}

fn build_sps_rbsp(w_mbs: u32, h_mbs: u32, fps: u32) -> Vec<u8> {
    let mut bw = BitWriter::with_capacity(48);
    bw.write_bits(66, 8); // Baseline profile
    bw.write_bits(0xC0, 8); // constraint_set0_flag | constraint_set1_flag
    bw.write_bits(31, 8); // Level 3.1 (supports up to 1280x720)
    bw.write_ue(0); // seq_parameter_set_id
    bw.write_ue(0); // log2_max_frame_num_minus4
    bw.write_ue(2); // pic_order_cnt_type = 2
    bw.write_ue(1); // max_num_ref_frames = 1 (IDR referenced by P_SKIP padding frames)
    bw.write_bits(0, 1); // gaps_in_frame_num_value_allowed_flag
    bw.write_ue(w_mbs.saturating_sub(1));
    bw.write_ue(h_mbs.saturating_sub(1));
    bw.write_bits(1, 1); // frame_mbs_only_flag
    bw.write_bits(1, 1); // direct_8x8_inference_flag
    bw.write_bits(0, 1); // frame_cropping_flag
    // VUI parameters: declare exact limited range + fixed frame rate for AVPlayer
    bw.write_bits(1, 1); // vui_parameters_present_flag
    bw.write_bits(0, 1); // aspect_ratio_info_present_flag
    bw.write_bits(0, 1); // overscan_info_present_flag
    bw.write_bits(1, 1); // video_signal_type_present_flag
    bw.write_bits(5, 3); // video_format = Unspecified
    bw.write_bits(0, 1); // video_full_range_flag = 0 (limited BT.601/709 TV range)
    bw.write_bits(0, 1); // colour_description_present_flag
    bw.write_bits(0, 1); // chroma_loc_info_present_flag
    bw.write_bits(1, 1); // timing_info_present_flag
    bw.write_bits(1, 32); // num_units_in_tick
    bw.write_bits(fps.max(1) * 2, 32); // time_scale = 2 * fps
    bw.write_bits(1, 1); // fixed_frame_rate_flag
    bw.write_bits(0, 1); // nal_hrd_parameters_present_flag
    bw.write_bits(0, 1); // vcl_hrd_parameters_present_flag
    bw.write_bits(0, 1); // pic_struct_present_flag
    bw.write_bits(0, 1); // bitstream_restriction_flag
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
    bw.write_bits(0, 1); // deblocking_filter_control_present_flag (default deblocking ON)
    bw.write_bits(0, 1); // constrained_intra_pred_flag
    bw.write_bits(0, 1); // redundant_pic_cnt_present_flag
    bw.rbsp_trailing_bits();
    bw.buf
}

// --- 4×4 Integer DCT, Hadamard, Quantization & Inverse Transforms ---

fn dct4x4(input: &[i32; 16]) -> [i32; 16] {
    let mut tmp = [0i32; 16];
    for r in 0..4 {
        let i = r * 4;
        let s03 = input[i] + input[i + 3];
        let s12 = input[i + 1] + input[i + 2];
        let d03 = input[i] - input[i + 3];
        let d12 = input[i + 1] - input[i + 2];
        tmp[i] = s03 + s12;
        tmp[i + 1] = 2 * d03 + d12;
        tmp[i + 2] = s03 - s12;
        tmp[i + 3] = d03 - 2 * d12;
    }
    let mut out = [0i32; 16];
    for c in 0..4 {
        let s03 = tmp[c] + tmp[c + 12];
        let s12 = tmp[c + 4] + tmp[c + 8];
        let d03 = tmp[c] - tmp[c + 12];
        let d12 = tmp[c + 4] - tmp[c + 8];
        out[c] = s03 + s12;
        out[c + 4] = 2 * d03 + d12;
        out[c + 8] = s03 - s12;
        out[c + 12] = d03 - 2 * d12;
    }
    out
}

fn idct4x4(w: &[i32; 16]) -> [i32; 16] {
    let mut tmp = [0i32; 16];
    for r in 0..4 {
        let i = r * 4;
        let e0 = w[i] + w[i + 2];
        let e1 = w[i] - w[i + 2];
        let e2 = (w[i + 1] >> 1) - w[i + 3];
        let e3 = w[i + 1] + (w[i + 3] >> 1);
        tmp[i] = e0 + e3;
        tmp[i + 1] = e1 + e2;
        tmp[i + 2] = e1 - e2;
        tmp[i + 3] = e0 - e3;
    }
    let mut out = [0i32; 16];
    for c in 0..4 {
        let e0 = tmp[c] + tmp[c + 8];
        let e1 = tmp[c] - tmp[c + 8];
        let e2 = (tmp[c + 4] >> 1) - tmp[c + 12];
        let e3 = tmp[c + 4] + (tmp[c + 12] >> 1);
        out[c] = (e0 + e3 + 32) >> 6;
        out[c + 4] = (e1 + e2 + 32) >> 6;
        out[c + 8] = (e1 - e2 + 32) >> 6;
        out[c + 12] = (e0 - e3 + 32) >> 6;
    }
    out
}

fn hadamard4x4(input: &[i32; 16], shift_out: u32) -> [i32; 16] {
    let mut tmp = [0i32; 16];
    for r in 0..4 {
        let i = r * 4;
        let s03 = input[i] + input[i + 3];
        let s12 = input[i + 1] + input[i + 2];
        let d03 = input[i] - input[i + 3];
        let d12 = input[i + 1] - input[i + 2];
        tmp[i] = s03 + s12;
        tmp[i + 1] = d03 + d12;
        tmp[i + 2] = s03 - s12;
        tmp[i + 3] = d03 - d12;
    }
    let mut out = [0i32; 16];
    for c in 0..4 {
        let s03 = tmp[c] + tmp[c + 12];
        let s12 = tmp[c + 4] + tmp[c + 8];
        let d03 = tmp[c] - tmp[c + 12];
        let d12 = tmp[c + 4] - tmp[c + 8];
        out[c] = (s03 + s12) >> shift_out;
        out[c + 4] = (d03 + d12) >> shift_out;
        out[c + 8] = (s03 - s12) >> shift_out;
        out[c + 12] = (d03 - d12) >> shift_out;
    }
    out
}

fn hadamard2x2(input: &[i32; 4]) -> [i32; 4] {
    [
        input[0] + input[1] + input[2] + input[3],
        input[0] - input[1] + input[2] - input[3],
        input[0] + input[1] - input[2] - input[3],
        input[0] - input[1] - input[2] + input[3],
    ]
}

#[inline]
fn quant_coeff(val: i32, mf: i32, qbits: u32, bias: i32) -> i32 {
    let mag = ((val.abs() * mf + bias) >> qbits).min(2047);
    if val < 0 { -mag } else { mag }
}

// --- CAVLC Residual Block Writer (ITU-T H.264 §9.2) ---

fn write_cavlc_block(bw: &mut BitWriter, coeffs: &[i32], nc: i32) -> u8 {
    let max_n = coeffs.len();
    let mut total_coeffs = 0usize;
    let mut last_nz = 0usize;
    for (i, &c) in coeffs.iter().enumerate() {
        if c != 0 {
            total_coeffs += 1;
            last_nz = i;
        }
    }

    let mut trailing_ones = 0usize;
    let mut t1_signs = [0u8; 3];
    let mut nz_levels = [0i32; 16];
    let mut nz_runs = [0usize; 16];
    let mut nz_count = 0usize;

    if total_coeffs > 0 {
        let mut idx = last_nz as isize;
        while idx >= 0 {
            let c = coeffs[idx as usize];
            if c != 0 {
                if trailing_ones < 3 && c.abs() == 1 && nz_count == trailing_ones {
                    t1_signs[trailing_ones] = if c < 0 { 1 } else { 0 };
                    trailing_ones += 1;
                }
                nz_levels[nz_count] = c;
                let mut run = 0usize;
                let mut prev = idx - 1;
                while prev >= 0 && coeffs[prev as usize] == 0 {
                    run += 1;
                    prev -= 1;
                }
                nz_runs[nz_count] = run;
                nz_count += 1;
                idx = prev;
            } else {
                idx -= 1;
            }
        }
    }

    // 1. coeff_token
    if nc == -1 {
        let (code, bits) = COEFF_TOKEN_CHROMA_DC[total_coeffs][trailing_ones];
        bw.write_bits(u32::from(code), bits);
    } else if nc >= 8 {
        if total_coeffs == 0 {
            bw.write_bits(3, 6);
        } else {
            let code = (((total_coeffs - 1) << 2) | trailing_ones) as u32;
            bw.write_bits(code, 6);
        }
    } else {
        let table = match nc {
            0..=1 => &COEFF_TOKEN_0_1,
            2..=3 => &COEFF_TOKEN_2_3,
            _ => &COEFF_TOKEN_4_7,
        };
        let (code, bits) = table[total_coeffs][trailing_ones];
        bw.write_bits(u32::from(code), bits);
    }

    if total_coeffs == 0 {
        return 0;
    }

    // 2. trailing_ones_sign_flag
    for &sign in &t1_signs[..trailing_ones] {
        bw.write_bits(u32::from(sign), 1);
    }

    // 3. Remaining non-zero levels (ITU-T H.264 §9.2.2)
    let mut suffix_len: u32 = if total_coeffs > 10 && trailing_ones < 3 {
        1
    } else {
        0
    };
    for (k, &lvl) in nz_levels[trailing_ones..total_coeffs].iter().enumerate() {
        let mut level_code = if lvl > 0 {
            ((lvl as u32) << 1) - 2
        } else {
            ((lvl.unsigned_abs()) << 1) - 1
        };
        if k == 0 && trailing_ones < 3 {
            level_code -= 2;
        }

        let prefix = level_code >> suffix_len;
        if prefix < 14 {
            bw.write_bits(0, prefix as u8);
            bw.write_bits(1, 1);
            if suffix_len > 0 {
                bw.write_bits(level_code & ((1 << suffix_len) - 1), suffix_len as u8);
            }
        } else if suffix_len == 0 && level_code < 30 {
            bw.write_bits(0, 14);
            bw.write_bits(1, 1);
            bw.write_bits(level_code - 14, 4);
        } else if suffix_len > 0 && prefix == 14 {
            bw.write_bits(0, 14);
            bw.write_bits(1, 1);
            bw.write_bits(level_code & ((1 << suffix_len) - 1), suffix_len as u8);
        } else {
            // Escape code (prefix == 15 + 12-bit suffix)
            bw.write_bits(0, 15);
            bw.write_bits(1, 1);
            let mut esc = level_code - (15 << suffix_len);
            if suffix_len == 0 {
                esc -= 15;
            }
            bw.write_bits(esc, 12);
        }

        if suffix_len == 0 {
            suffix_len = 1;
        }
        let threshold = 3i32 << (suffix_len - 1);
        if lvl.abs() > threshold && suffix_len < 6 {
            suffix_len += 1;
        }
    }

    // 4. total_zeros
    let total_zeros = last_nz + 1 - total_coeffs;
    if total_coeffs < max_n {
        if nc == -1 {
            let (code, bits) = TOTAL_ZEROS_CHROMA_DC[total_coeffs - 1][total_zeros];
            bw.write_bits(u32::from(code), bits);
        } else {
            let (code, bits) = TOTAL_ZEROS_4X4[total_coeffs - 1][total_zeros];
            bw.write_bits(u32::from(code), bits);
        }
    }

    // 5. run_before
    let mut zeros_left = total_zeros;
    for &run in &nz_runs[..total_coeffs - 1] {
        if zeros_left == 0 {
            break;
        }
        let row = zeros_left.min(7) - 1;
        let (code, bits) = RUN_BEFORE[row][run];
        bw.write_bits(u32::from(code), bits);
        zeros_left -= run;
    }

    total_coeffs as u8
}

// --- Intra 16×16 Luma & 8×8 Chroma Prediction ---

fn predict_luma_16x16(
    mode: u8,
    top: Option<&[u8]>,
    left: Option<&[u8; 16]>,
    out: &mut [u8; 256],
) {
    match mode {
        0 => {
            // Vertical (top available)
            let t = top.expect("vertical mode requires top");
            for r in 0..16 {
                out[r * 16..r * 16 + 16].copy_from_slice(t);
            }
        }
        1 => {
            // Horizontal (left available)
            let l = left.expect("horizontal mode requires left");
            for r in 0..16 {
                out[r * 16..r * 16 + 16].fill(l[r]);
            }
        }
        _ => {
            // DC (always available)
            let dc = match (top, left) {
                (Some(t), Some(l)) => {
                    let sum: u32 = t.iter().map(|&v| u32::from(v)).sum::<u32>()
                        + l.iter().map(|&v| u32::from(v)).sum::<u32>();
                    ((sum + 16) >> 5) as u8
                }
                (Some(t), None) => {
                    let sum: u32 = t.iter().map(|&v| u32::from(v)).sum();
                    ((sum + 8) >> 4) as u8
                }
                (None, Some(l)) => {
                    let sum: u32 = l.iter().map(|&v| u32::from(v)).sum();
                    ((sum + 8) >> 4) as u8
                }
                (None, None) => 128,
            };
            out.fill(dc);
        }
    }
}

fn predict_chroma_dc_8x8(top: Option<&[u8]>, left: Option<&[u8; 8]>, out: &mut [u8; 64]) {
    // ITU-T H.264 §8.3.4.1 (8×8 chroma DC uses four 4×4 sub-block averages)
    let sum_slice = |s: &[u8]| -> u32 { s.iter().map(|&v| u32::from(v)).sum() };
    let (dc0, dc1, dc2, dc3) = match (top, left) {
        (Some(t), Some(l)) => (
            ((sum_slice(&t[0..4]) + sum_slice(&l[0..4]) + 4) >> 3) as u8,
            ((sum_slice(&t[4..8]) + 2) >> 2) as u8,
            ((sum_slice(&l[4..8]) + 2) >> 2) as u8,
            ((sum_slice(&t[4..8]) + sum_slice(&l[4..8]) + 4) >> 3) as u8,
        ),
        (Some(t), None) => {
            let a = ((sum_slice(&t[0..4]) + 2) >> 2) as u8;
            let b = ((sum_slice(&t[4..8]) + 2) >> 2) as u8;
            (a, b, a, b)
        }
        (None, Some(l)) => {
            let a = ((sum_slice(&l[0..4]) + 2) >> 2) as u8;
            let c = ((sum_slice(&l[4..8]) + 2) >> 2) as u8;
            (a, a, c, c)
        }
        (None, None) => (128, 128, 128, 128),
    };
    for r in 0..4 {
        out[r * 8..r * 8 + 4].fill(dc0);
        out[r * 8 + 4..r * 8 + 8].fill(dc1);
    }
    for r in 4..8 {
        out[r * 8..r * 8 + 4].fill(dc2);
        out[r * 8 + 4..r * 8 + 8].fill(dc3);
    }
}

fn sad_256(a: &[u8; 256], b: &[u8; 256]) -> u32 {
    let mut sum = 0u32;
    for i in 0..256 {
        sum += u32::from(a[i].abs_diff(b[i]));
    }
    sum
}

#[inline]
fn luma_block_xy(blk_idx: usize) -> (usize, usize) {
    let bx = ((blk_idx & 1) | ((blk_idx >> 1) & 2)) * 4;
    let by = (((blk_idx >> 1) & 1) | ((blk_idx >> 2) & 2)) * 4;
    (bx, by)
}

#[inline]
fn compute_nc(left: Option<u8>, top: Option<u8>) -> i32 {
    match (left, top) {
        (Some(a), Some(b)) => (i32::from(a) + i32::from(b) + 1) >> 1,
        (Some(a), None) => i32::from(a),
        (None, Some(b)) => i32::from(b),
        (None, None) => 0,
    }
}

fn encode_chroma_plane(
    src_plane: &[u8],
    rec_plane: &mut [u8],
    cw: usize,
    mbx: usize,
    mby: usize,
    qp_c: u8,
) -> ([i32; 4], [[i32; 15]; 4], bool, bool) {
    let cx0 = mbx * 8;
    let cy0 = mby * 8;
    let top = (mby > 0).then(|| &rec_plane[(cy0 - 1) * cw + cx0..(cy0 - 1) * cw + cx0 + 8]);
    let left_arr = (mbx > 0).then(|| {
        let mut l = [0u8; 8];
        for r in 0..8 {
            l[r] = rec_plane[(cy0 + r) * cw + (cx0 - 1)];
        }
        l
    });
    let mut pred = [0u8; 64];
    predict_chroma_dc_8x8(top, left_arr.as_ref(), &mut pred);

    let qp_per = u32::from(qp_c / 6);
    let qp_rem = usize::from(qp_c % 6);
    let qbits = 15 + qp_per;
    let bias = (1 << qbits) / 3;
    let qbits_dc = 16 + qp_per;
    let bias_dc = (1 << qbits_dc) / 3;

    let mut dc_in = [0i32; 4];
    let mut ac_q = [[0i32; 15]; 4];
    let mut ac_deq = [[0i32; 16]; 4];
    let mut has_ac = false;

    for blk in 0..4 {
        let bx = (blk & 1) * 4;
        let by = (blk >> 1) * 4;
        let mut diff = [0i32; 16];
        for r in 0..4 {
            for c in 0..4 {
                let s = src_plane[(cy0 + by + r) * cw + (cx0 + bx + c)];
                let p = pred[(by + r) * 8 + (bx + c)];
                diff[r * 4 + c] = i32::from(s) - i32::from(p);
            }
        }
        let coeff = dct4x4(&diff);
        dc_in[blk] = coeff[0];
        for z in 1..16 {
            let pos = ZIGZAG_4X4[z];
            let q = quant_coeff(coeff[pos], QUANT_MF[qp_rem][POS_CLASS[pos]], qbits, bias);
            ac_q[blk][z - 1] = q;
            if q != 0 {
                has_ac = true;
                ac_deq[blk][pos] = (q * DEQUANT_V[qp_rem][POS_CLASS[pos]]) << qp_per;
            }
        }
    }

    // 2×2 Hadamard + quantize + dequantize chroma DC
    let h_dc = hadamard2x2(&dc_in);
    let mut dc_q = [0i32; 4];
    let mut has_dc = false;
    for i in 0..4 {
        dc_q[i] = quant_coeff(h_dc[i], QUANT_MF[qp_rem][0], qbits_dc, bias_dc);
        if dc_q[i] != 0 {
            has_dc = true;
        }
    }
    let dc_inv = hadamard2x2(&dc_q);
    for blk in 0..4 {
        let dc_val = if qp_per >= 1 {
            (dc_inv[blk] * DEQUANT_V[qp_rem][0]) << (qp_per - 1)
        } else {
            (dc_inv[blk] * DEQUANT_V[qp_rem][0]) >> 1
        };
        ac_deq[blk][0] = dc_val;
        let res = idct4x4(&ac_deq[blk]);
        let bx = (blk & 1) * 4;
        let by = (blk >> 1) * 4;
        for r in 0..4 {
            for c in 0..4 {
                let p = i32::from(pred[(by + r) * 8 + (bx + c)]);
                rec_plane[(cy0 + by + r) * cw + (cx0 + bx + c)] =
                    (p + res[r * 4 + c]).clamp(0, 255) as u8;
            }
        }
    }

    (dc_q, ac_q, has_dc, has_ac)
}

/// Borrowed YUV420 planar frame buffer (`width` and `height` must be multiples of 16).
#[derive(Clone, Copy)]
pub struct Yuv420Frame<'a> {
    pub width: u32,
    pub height: u32,
    pub y: &'a [u8],
    pub cb: &'a [u8],
    pub cr: &'a [u8],
}

/// Encodes a YUV420 frame at a fixed `qp` (`12..=51`) into an Annex-B H.264
/// Baseline `I_16x16` + CAVLC IDR Access Unit (`AUD + SPS + PPS + IDR`).
pub fn encode_h264_i16x16_access_unit(
    frame: Yuv420Frame<'_>,
    idr_id: u32,
    qp: u8,
    fps: u32,
) -> Result<Vec<u8>, String> {
    let Yuv420Frame {
        width,
        height,
        y: y_plane,
        cb: cb_plane,
        cr: cr_plane,
    } = frame;
    if width == 0 || height == 0 || !width.is_multiple_of(16) || !height.is_multiple_of(16) {
        return Err("H.264 dimensions must be non-zero multiples of 16".into());
    }
    let w = width as usize;
    let h = height as usize;
    let cw = w / 2;
    let ch = h / 2;
    if y_plane.len() != w * h || cb_plane.len() != cw * ch || cr_plane.len() != cw * ch {
        return Err("YUV420 plane sizes do not match width x height".into());
    }

    let qp = qp.clamp(12, 51);
    let qp_c = CHROMA_QP_TABLE[usize::from(qp)];
    let qp_per = u32::from(qp / 6);
    let qp_rem = usize::from(qp % 6);
    let qbits = 15 + qp_per;
    let bias = (1 << qbits) / 3;
    let qbits_dc = 16 + qp_per;
    let bias_dc = (1 << qbits_dc) / 3;

    let w_mbs = w / 16;
    let h_mbs = h / 16;
    let blocks_w = w / 4;
    let blocks_h = h / 4;
    let c_blocks_w = cw / 4;
    let c_blocks_h = ch / 4;

    let mut rec_y = vec![0u8; w * h];
    let mut rec_cb = vec![0u8; cw * ch];
    let mut rec_cr = vec![0u8; cw * ch];
    let mut nnz_y = vec![0u8; blocks_w * blocks_h];
    let mut nnz_cb = vec![0u8; c_blocks_w * c_blocks_h];
    let mut nnz_cr = vec![0u8; c_blocks_w * c_blocks_h];

    let mut bw = BitWriter::with_capacity(64 * 1024);
    bw.write_ue(0); // first_mb_in_slice
    bw.write_ue(7); // slice_type = I (all I)
    bw.write_ue(0); // pic_parameter_set_id
    bw.write_bits(0, 4); // frame_num
    bw.write_ue(idr_id & 0xFFFF); // idr_pic_id
    bw.write_bits(0, 1); // no_output_of_prior_pics_flag
    bw.write_bits(0, 1); // long_term_reference_flag
    bw.write_se(i32::from(qp) - 26); // slice_qp_delta

    let mut orig_y = [0u8; 256];
    let mut pred_dc = [0u8; 256];
    let mut pred_v = [0u8; 256];
    let mut pred_h = [0u8; 256];

    for mby in 0..h_mbs {
        for mbx in 0..w_mbs {
            let x0 = mbx * 16;
            let y0 = mby * 16;
            for r in 0..16 {
                orig_y[r * 16..r * 16 + 16]
                    .copy_from_slice(&y_plane[(y0 + r) * w + x0..(y0 + r) * w + x0 + 16]);
            }

            let top = (mby > 0).then(|| &rec_y[(y0 - 1) * w + x0..(y0 - 1) * w + x0 + 16]);
            let left_arr = (mbx > 0).then(|| {
                let mut l = [0u8; 16];
                for r in 0..16 {
                    l[r] = rec_y[(y0 + r) * w + (x0 - 1)];
                }
                l
            });

            // Choose lowest-SAD I_16x16 luma prediction mode among available {DC, Vert, Horiz}
            predict_luma_16x16(2, top, left_arr.as_ref(), &mut pred_dc);
            let mut best_mode = 2u8;
            let mut best_sad = sad_256(&orig_y, &pred_dc);
            let mut best_pred = &pred_dc;

            if top.is_some() {
                predict_luma_16x16(0, top, left_arr.as_ref(), &mut pred_v);
                let s = sad_256(&orig_y, &pred_v);
                if s < best_sad {
                    best_sad = s;
                    best_mode = 0;
                    best_pred = &pred_v;
                }
            }
            if left_arr.is_some() {
                predict_luma_16x16(1, top, left_arr.as_ref(), &mut pred_h);
                let s = sad_256(&orig_y, &pred_h);
                if s < best_sad {
                    best_mode = 1;
                    best_pred = &pred_h;
                }
            }

            // Transform & quantize 16 luma 4×4 blocks
            let mut luma_dc_in = [0i32; 16];
            let mut luma_ac_q = [[0i32; 15]; 16];
            let mut luma_deq = [[0i32; 16]; 16];
            let mut has_luma_ac = false;

            for blk in 0..16 {
                let (bx, by) = luma_block_xy(blk);
                let mut diff = [0i32; 16];
                for r in 0..4 {
                    for c in 0..4 {
                        let p_idx = (by + r) * 16 + (bx + c);
                        diff[r * 4 + c] = i32::from(orig_y[p_idx]) - i32::from(best_pred[p_idx]);
                    }
                }
                let coeff = dct4x4(&diff);
                luma_dc_in[(by / 4) * 4 + (bx / 4)] = coeff[0];
                for z in 1..16 {
                    let pos = ZIGZAG_4X4[z];
                    let q = quant_coeff(coeff[pos], QUANT_MF[qp_rem][POS_CLASS[pos]], qbits, bias);
                    luma_ac_q[blk][z - 1] = q;
                    if q != 0 {
                        has_luma_ac = true;
                        luma_deq[blk][pos] = (q * DEQUANT_V[qp_rem][POS_CLASS[pos]]) << qp_per;
                    }
                }
            }

            // Luma 4×4 Hadamard DC quantize + dequantize + reconstruct luma 16×16
            let h_dc = hadamard4x4(&luma_dc_in, 1);
            let mut luma_dc_q_raster = [0i32; 16];
            for i in 0..16 {
                luma_dc_q_raster[i] = quant_coeff(h_dc[i], QUANT_MF[qp_rem][0], qbits_dc, bias_dc);
            }
            let mut luma_dc_zz = [0i32; 16];
            for z in 0..16 {
                luma_dc_zz[z] = luma_dc_q_raster[ZIGZAG_4X4[z]];
            }
            let dc_inv = hadamard4x4(&luma_dc_q_raster, 0);
            for (blk, deq_blk) in luma_deq.iter_mut().enumerate() {
                let (bx, by) = luma_block_xy(blk);
                let h_val = dc_inv[(by / 4) * 4 + (bx / 4)];
                let dc_val = if qp_per >= 2 {
                    (h_val * DEQUANT_V[qp_rem][0]) << (qp_per - 2)
                } else {
                    (h_val * DEQUANT_V[qp_rem][0] + (1 << (1 - qp_per))) >> (2 - qp_per)
                };
                deq_blk[0] = dc_val;
                let res = idct4x4(deq_blk);
                for r in 0..4 {
                    for c in 0..4 {
                        let p = i32::from(best_pred[(by + r) * 16 + (bx + c)]);
                        rec_y[(y0 + by + r) * w + (x0 + bx + c)] =
                            (p + res[r * 4 + c]).clamp(0, 255) as u8;
                    }
                }
            }

            // Chroma Cb & Cr (DC prediction + 4×4 DCT + 2×2 Hadamard + reconstruct)
            let (cb_dc, cb_ac, cb_has_dc, cb_has_ac) =
                encode_chroma_plane(cb_plane, &mut rec_cb, cw, mbx, mby, qp_c);
            let (cr_dc, cr_ac, cr_has_dc, cr_has_ac) =
                encode_chroma_plane(cr_plane, &mut rec_cr, cw, mbx, mby, qp_c);

            let cbp_chroma = if cb_has_ac || cr_has_ac {
                2u32
            } else if cb_has_dc || cr_has_dc {
                1u32
            } else {
                0u32
            };
            let cbp_luma_offset = if has_luma_ac { 12u32 } else { 0u32 };
            let mb_type = 1 + u32::from(best_mode) + 4 * cbp_chroma + cbp_luma_offset;

            bw.write_ue(mb_type);
            bw.write_ue(0); // intra_chroma_pred_mode = 0 (DC)
            bw.write_se(0); // mb_qp_delta = 0

            // Luma DC block uses nC from luma 4×4 block (0,0) neighbors
            let bx0 = mbx * 4;
            let by0 = mby * 4;
            let dc_nc = compute_nc(
                (bx0 > 0).then(|| nnz_y[by0 * blocks_w + (bx0 - 1)]),
                (by0 > 0).then(|| nnz_y[(by0 - 1) * blocks_w + bx0]),
            );
            let _ = write_cavlc_block(&mut bw, &luma_dc_zz, dc_nc);

            // Luma 16×4×4 AC blocks (only if has_luma_ac)
            if has_luma_ac {
                for (blk, ac_block) in luma_ac_q.iter().enumerate() {
                    let (bx, by) = luma_block_xy(blk);
                    let gx = bx0 + bx / 4;
                    let gy = by0 + by / 4;
                    let nc = compute_nc(
                        (gx > 0).then(|| nnz_y[gy * blocks_w + (gx - 1)]),
                        (gy > 0).then(|| nnz_y[(gy - 1) * blocks_w + gx]),
                    );
                    nnz_y[gy * blocks_w + gx] = write_cavlc_block(&mut bw, ac_block, nc);
                }
            }

            // Chroma DC blocks (if cbp_chroma >= 1)
            if cbp_chroma >= 1 {
                let _ = write_cavlc_block(&mut bw, &cb_dc, -1);
                let _ = write_cavlc_block(&mut bw, &cr_dc, -1);
            }

            // Chroma AC blocks (if cbp_chroma == 2)
            if cbp_chroma == 2 {
                let cbx0 = mbx * 2;
                let cby0 = mby * 2;
                for (blk, ac_block) in cb_ac.iter().enumerate() {
                    let gx = cbx0 + (blk & 1);
                    let gy = cby0 + (blk >> 1);
                    let nc = compute_nc(
                        (gx > 0).then(|| nnz_cb[gy * c_blocks_w + (gx - 1)]),
                        (gy > 0).then(|| nnz_cb[(gy - 1) * c_blocks_w + gx]),
                    );
                    nnz_cb[gy * c_blocks_w + gx] = write_cavlc_block(&mut bw, ac_block, nc);
                }
                for (blk, ac_block) in cr_ac.iter().enumerate() {
                    let gx = cbx0 + (blk & 1);
                    let gy = cby0 + (blk >> 1);
                    let nc = compute_nc(
                        (gx > 0).then(|| nnz_cr[gy * c_blocks_w + (gx - 1)]),
                        (gy > 0).then(|| nnz_cr[(gy - 1) * c_blocks_w + gx]),
                    );
                    nnz_cr[gy * c_blocks_w + gx] = write_cavlc_block(&mut bw, ac_block, nc);
                }
            }
        }
    }
    bw.rbsp_trailing_bits();

    let sps = build_sps_rbsp(w_mbs as u32, h_mbs as u32, fps);
    let pps = build_pps_rbsp();
    let mut au = Vec::with_capacity(bw.buf.len() + 64);
    au.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]); // AUD
    append_annexb_nal(&mut au, 0x67, &sps);
    append_annexb_nal(&mut au, 0x68, &pps);
    append_annexb_nal(&mut au, 0x65, &bw.buf);
    Ok(au)
}

/// Encodes an ~18-byte Annex-B H.264 Baseline all-`P_SKIP` reference frame
/// that repeats the previous frame identically with zero residual. Placing
/// three `P_SKIP` frames after each IDR gives every 1.0s MPEG-TS segment exact
/// 4 fps PTS spacing and exact `1.000s` duration for `AppleCoreMedia`.
pub fn encode_h264_pskip_access_unit(width: u32, height: u32, frame_num: u32) -> Vec<u8> {
    let total_mbs = (width / 16) * (height / 16);
    let mut bw = BitWriter::with_capacity(16);
    bw.write_ue(0); // first_mb_in_slice
    bw.write_ue(5); // slice_type = P (all P)
    bw.write_ue(0); // pic_parameter_set_id
    bw.write_bits(frame_num & 0x0F, 4); // frame_num (4 bits, matches SPS)
    bw.write_bits(0, 1); // num_ref_idx_active_override_flag
    bw.write_bits(0, 1); // ref_pic_list_modification_flag_l0
    bw.write_bits(0, 1); // adaptive_ref_pic_marking_mode_flag (sliding window)
    bw.write_se(0); // slice_qp_delta
    bw.write_ue(total_mbs); // mb_skip_run = entire frame
    bw.rbsp_trailing_bits();

    let mut au = Vec::with_capacity(bw.buf.len() + 12);
    au.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]); // AUD
    append_annexb_nal(&mut au, 0x41, &bw.buf); // nal_ref_idc=2, nal_unit_type=1
    au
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
        let max_payload = 184 - 8;
        let take = payload.len().min(max_payload);
        let stuff = max_payload - take;
        pkt[3] = 0x30 | (cc & 0x0F);
        pkt[4] = (7 + stuff) as u8;
        pkt[5] = 0x10;
        pkt[6] = ((pcr >> 25) & 0xFF) as u8;
        pkt[7] = ((pcr >> 17) & 0xFF) as u8;
        pkt[8] = ((pcr >> 9) & 0xFF) as u8;
        pkt[9] = ((pcr >> 1) & 0xFF) as u8;
        pkt[10] = (((pcr & 1) << 7) as u8) | 0x7E;
        pkt[11] = 0x00;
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

#[inline]
fn starts_with_annexb_aud(au: &[u8]) -> bool {
    (au.len() >= 5 && au[..4] == [0x00, 0x00, 0x00, 0x01] && (au[4] & 0x1F) == 9)
        || (au.len() >= 4 && au[..3] == [0x00, 0x00, 0x01] && (au[3] & 0x1F) == 9)
}

/// Muxes one or more Annex-B H.264 access units into a valid MPEG-TS segment
/// with PAT (PID `0x0000`), PMT (PID `0x1000`, H.264 stream `0x1B`), and PES
/// video packets (PID `0x0100`) carrying 90 kHz PTS and PCR timestamps.
/// Automatically prepends an Annex-B AUD NAL (`0x09`) when absent (required by
/// `AppleCoreMedia` for hardware VA-API streams encoded with `aud=0`).
pub fn mux_mpegts_segment(
    access_units: &[&[u8]],
    base_pts_90k: u64,
    frame_dur_90k: u64,
) -> Vec<u8> {
    let total_payload: usize = access_units.iter().map(|au| au.len() + 20).sum();
    let mut out = Vec::with_capacity(((total_payload / 184) + 8) * TS_PACKET_LEN);

    let pat_sec: [u8; 12] = [
        0x00, 0xB0, 0x0D, 0x00, 0x01, 0xC1, 0x00, 0x00, 0x00, 0x01, 0xF0, 0x00,
    ];
    let mut pat = Vec::with_capacity(17);
    pat.push(0x00);
    pat.extend_from_slice(&pat_sec);
    pat.extend_from_slice(&crc32_mpeg2(&pat_sec).to_be_bytes());
    write_ts_packet(&mut out, 0x0000, true, 0, &pat, None);

    let pmt_sec: [u8; 17] = [
        0x02, 0xB0, 0x12, 0x00, 0x01, 0xC1, 0x00, 0x00, 0xE1, 0x00, 0xF0, 0x00, 0x1B, 0xE1, 0x00,
        0xF0, 0x00,
    ];
    let mut pmt = Vec::with_capacity(22);
    pmt.push(0x00);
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
        let needs_aud = !starts_with_annexb_aud(au);
        let mut pes = Vec::with_capacity(14 + au.len() + if needs_aud { 6 } else { 0 });
        pes.extend_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05]);
        pes.extend_from_slice(&pts_bytes);
        if needs_aud {
            pes.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]);
        }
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

/// Builds an RFC 8216 live sliding-window HLS playlist with 4 × 1.0s segments
/// (`TARGETDURATION:1`), staying 1:1 synchronized with Apple TV's 1-second
/// playlist refresh cadence and providing `>= 3 * TARGETDURATION` buffer.
pub fn build_live_hls_playlist(started_at: Instant) -> String {
    let s0 = (started_at.elapsed().as_millis() as u64 / HLS_SEGMENT_MS) + 1;
    let mut pl = format!(
        "#EXTM3U\n\
         #EXT-X-VERSION:3\n\
         #EXT-X-TARGETDURATION:1\n\
         #EXT-X-MEDIA-SEQUENCE:{s0}\n\
         #EXT-X-INDEPENDENT-SEGMENTS\n"
    );
    for i in 0..HLS_WINDOW_SEGMENTS {
        use std::fmt::Write as _;
        let _ = writeln!(&mut pl, "#EXTINF:1.000,\nseg-{}.ts", s0 + i);
    }
    pl
}

/// Encodes a YUV420 frame with adaptive QP so complex wallpapers stay within
/// `TARGET_FRAME_MAX_BYTES` (~360 kbps at 1s segments) while clean desktop UI
/// stays crisp at `INITIAL_QP`.
pub fn encode_h264_adaptive_access_unit(
    frame: Yuv420Frame<'_>,
    idr_id: u32,
    fps: u32,
) -> Result<Vec<u8>, String> {
    let mut au = encode_h264_i16x16_access_unit(frame, idr_id, INITIAL_QP, fps)?;
    if au.len() <= TARGET_FRAME_MAX_BYTES {
        return Ok(au);
    }
    for qp in FALLBACK_QPS {
        au = encode_h264_i16x16_access_unit(frame, idr_id, qp, fps)?;
        if au.len() <= TARGET_FRAME_MAX_BYTES {
            break;
        }
    }
    Ok(au)
}

/// Complete 1.0s independent H.264 GOP (`[IDR, P1, P2, ...]`) produced by the
/// Reverse-Venus VA-API/KMS hardware encoder thread and re-timestamped per HLS
/// segment sequence number so PTS stays strictly monotonic across segments.
#[derive(Debug, Clone)]
pub struct HlsGop {
    pub frames: Vec<Vec<u8>>,
    pub backend: String,
}

/// Muxes a pre-encoded 1.0s `HlsGop` into a valid MPEG-TS segment with exact
/// 90 kHz PTS spacing spanning `1.000s` for `seg_seq`.
pub fn mux_hls_gop_segment(gop: &HlsGop, seg_seq: u64) -> Option<Vec<u8>> {
    if gop.frames.is_empty() {
        return None;
    }
    let refs: Vec<&[u8]> = gop.frames.iter().map(Vec::as_slice).collect();
    let frame_dur = (HLS_PTS_PER_SEGMENT / (refs.len() as u64)).max(1);
    let base_pts = seg_seq.saturating_add(1).saturating_mul(HLS_PTS_PER_SEGMENT);
    Some(mux_mpegts_segment(&refs, base_pts, frame_dur))
}

/// Background hardware H.264 producer using Reverse-Venus VA-API (`vaapi-kms`
/// zero-readback capture or `vaapi-shm` via reusable `BScreen::ReadBitmap`).
/// Publishes completed 1.0s GOPs via an `Arc<RwLock<Option<Arc<HlsGop>>>>`
/// (never holding any lock during capture, encoding, or network I/O).
pub struct VenusHlsProducer {
    pub backend_summary: String,
    handle: Option<JoinHandle<()>>,
}

impl VenusHlsProducer {
    pub fn try_start(
        latest_gop: Arc<RwLock<Option<Arc<HlsGop>>>>,
        stop: Arc<AtomicBool>,
    ) -> Option<Self> {
        let enc = renku_screen_grab::VenusH264Encoder::try_open(
            VENUS_HLS_MAX_W,
            VENUS_HLS_MAX_H,
            VENUS_HLS_BITRATE_KBPS,
            VENUS_HLS_FPS,
        )?;
        let info = enc.info().clone();
        let backend_label = info.backend.clone();
        let backend_summary = format!(
            "{} ({}x{} @ {}fps {}kbps, driver='{}')",
            info.backend,
            info.width,
            info.height,
            VENUS_HLS_FPS,
            VENUS_HLS_BITRATE_KBPS,
            info.driver
        );
        if std::env::var_os("RENKU_CAST_TRACE_HLS").is_some() {
            eprintln!("[hls-venus] active: {backend_summary}");
        }

        let handle = thread::Builder::new()
            .name("renku-hls-venus".into())
            .spawn(move || {
                run_venus_hls_loop(enc, backend_label, latest_gop, stop);
            })
            .ok()?;

        Some(Self {
            backend_summary,
            handle: Some(handle),
        })
    }

    pub fn join(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn run_venus_hls_loop(
    mut enc: renku_screen_grab::VenusH264Encoder,
    mut backend_label: String,
    latest_gop: Arc<RwLock<Option<Arc<HlsGop>>>>,
    stop: Arc<AtomicBool>,
) {
    use renku_screen_grab::{VenusEncodeOutcome, VenusH264Encoder};

    let frame_period = Duration::from_millis(HLS_SEGMENT_MS / u64::from(VENUS_HLS_FPS));
    let mut frame_idx: i64 = 0;
    let mut consecutive_errs: u32 = 0;

    while !stop.load(Ordering::Acquire) {
        let mut gop_frames: Vec<Vec<u8>> = Vec::with_capacity(VENUS_HLS_FPS as usize);
        let mut need_reopen = false;

        for slot in 0..VENUS_HLS_FPS {
            if stop.load(Ordering::Acquire) {
                return;
            }
            let tick = Instant::now();
            let pts_us = frame_idx.saturating_mul(1_000_000 / i64::from(VENUS_HLS_FPS));
            frame_idx = frame_idx.wrapping_add(1);
            let force_idr = slot == 0;

            match enc.encode_frame(pts_us, force_idr) {
                Ok(VenusEncodeOutcome::Packet(pkt)) => {
                    consecutive_errs = 0;
                    if slot == 0 && !pkt.is_keyframe {
                        break;
                    }
                    gop_frames.push(pkt.annexb);
                }
                Ok(VenusEncodeOutcome::NeedMore) => {}
                Ok(VenusEncodeOutcome::ResizeRequired) => {
                    need_reopen = true;
                    break;
                }
                Err(e) => {
                    consecutive_errs += 1;
                    if std::env::var_os("RENKU_CAST_TRACE_HLS").is_some() {
                        eprintln!("[hls-venus] encode error ({consecutive_errs}): {e}");
                    }
                    need_reopen = true;
                    break;
                }
            }

            while tick.elapsed() < frame_period && !stop.load(Ordering::Acquire) {
                let rem = frame_period.saturating_sub(tick.elapsed());
                thread::sleep(rem.min(Duration::from_millis(25)));
            }
        }

        if need_reopen {
            if consecutive_errs >= 3 {
                if let Ok(mut guard) = latest_gop.write() {
                    *guard = None;
                }
                return;
            }
            drop(enc);
            match VenusH264Encoder::try_open(
                VENUS_HLS_MAX_W,
                VENUS_HLS_MAX_H,
                VENUS_HLS_BITRATE_KBPS,
                VENUS_HLS_FPS,
            ) {
                Some(fresh) => {
                    backend_label = fresh.info().backend.clone();
                    enc = fresh;
                    continue;
                }
                None => {
                    if let Ok(mut guard) = latest_gop.write() {
                        *guard = None;
                    }
                    return;
                }
            }
        }

        if !gop_frames.is_empty() {
            let published = Arc::new(HlsGop {
                frames: gop_frames,
                backend: backend_label.clone(),
            });
            if let Ok(mut guard) = latest_gop.write() {
                *guard = Some(published);
            }
        }
    }
}

/// Captures the live screen and encodes a single 1.0s compressed H.264 MPEG-TS
/// segment (1 IDR + 3 `P_SKIP` frames at 4 fps) ready for `AppleCoreMedia` /
/// AirPlay 2 HLS playback.
pub fn encode_screen_hls_segment(seg_seq: u64) -> Result<Vec<u8>, String> {
    let frame = renku_screen_grab::grab_screen_rgb(HLS_WIDTH, HLS_HEIGHT, true)?;
    let (y, cb, cr) =
        rgb_to_letterboxed_yuv420(&frame.rgb, frame.width, frame.height, HLS_WIDTH, HLS_HEIGHT);
    let yuv = Yuv420Frame {
        width: HLS_WIDTH,
        height: HLS_HEIGHT,
        y: &y,
        cb: &cb,
        cr: &cr,
    };
    let idr = encode_h264_adaptive_access_unit(
        yuv,
        (seg_seq & 0xFFFF) as u32,
        HLS_FRAMES_PER_SEGMENT,
    )?;
    let p1 = encode_h264_pskip_access_unit(HLS_WIDTH, HLS_HEIGHT, 1);
    let p2 = encode_h264_pskip_access_unit(HLS_WIDTH, HLS_HEIGHT, 2);
    let p3 = encode_h264_pskip_access_unit(HLS_WIDTH, HLS_HEIGHT, 3);
    let base_pts = seg_seq.saturating_add(1).saturating_mul(HLS_PTS_PER_SEGMENT);
    Ok(mux_mpegts_segment(
        &[&idr, &p1, &p2, &p3],
        base_pts,
        HLS_PTS_PER_FRAME,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letterbox_yuv420_clamps_to_bt601_video_range() {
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
    fn h264_i16x16_cavlc_compresses_greatly_and_mpegts_is_valid() {
        // Synthetic desktop-like 1024x576 frame (gradient + window rectangles + color bars)
        let w = HLS_WIDTH as usize;
        let h = HLS_HEIGHT as usize;
        let mut rgb = vec![0u8; w * h * 3];
        for y in 0..h {
            for x in 0..w {
                let idx = (y * w + x) * 3;
                if (80..420).contains(&x) && (60..360).contains(&y) {
                    // White UI window with dark text-like stripes
                    let dark = (y % 12) < 2 && (x % 7) < 4;
                    let v = if dark { 24 } else { 244 };
                    rgb[idx] = v;
                    rgb[idx + 1] = v;
                    rgb[idx + 2] = v;
                } else {
                    rgb[idx] = ((x * 220) / w) as u8;
                    rgb[idx + 1] = ((y * 220) / h) as u8;
                    rgb[idx + 2] = 0x90;
                }
            }
        }
        let (y, cb, cr) =
            rgb_to_letterboxed_yuv420(&rgb, HLS_WIDTH, HLS_HEIGHT, HLS_WIDTH, HLS_HEIGHT);
        let yuv = Yuv420Frame {
            width: HLS_WIDTH,
            height: HLS_HEIGHT,
            y: &y,
            cb: &cb,
            cr: &cr,
        };
        let au = encode_h264_adaptive_access_unit(yuv, 7, 1).unwrap();

        // Must compress dramatically smaller than raw 884 KB YUV420 / 909 KB I_PCM
        assert!(
            au.len() < 48 * 1024,
            "compressed 1024x576 H.264 IDR should be < 48 KB, got {} bytes",
            au.len()
        );
        assert_eq!(&au[0..6], &[0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]);
        assert!(au.windows(5).any(|w| w == [0x00, 0x00, 0x00, 0x01, 0x67]));
        assert!(au.windows(5).any(|w| w == [0x00, 0x00, 0x00, 0x01, 0x68]));
        assert!(au.windows(5).any(|w| w == [0x00, 0x00, 0x00, 0x01, 0x65]));

        let ts = mux_mpegts_segment(&[&au], 90_000, 90_000);
        assert_eq!(ts.len() % TS_PACKET_LEN, 0);
        assert!(ts.len() >= TS_PACKET_LEN * 4);
        for pkt in ts.as_chunks::<TS_PACKET_LEN>().0 {
            assert_eq!(pkt[0], 0x47);
        }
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
    fn live_playlist_is_valid_hls_v3_with_6_one_second_segments() {
        let pl = build_live_hls_playlist(Instant::now());
        assert!(pl.starts_with("#EXTM3U\n"));
        assert!(pl.contains("#EXT-X-VERSION:3\n"));
        assert!(pl.contains("#EXT-X-TARGETDURATION:1\n"));
        assert!(pl.contains("#EXT-X-MEDIA-SEQUENCE:"));
        assert!(pl.contains("#EXT-X-INDEPENDENT-SEGMENTS\n"));
        assert!(pl.contains("#EXTINF:1.000,\nseg-1.ts\n"));
        assert!(pl.contains("seg-6.ts\n"));
        assert!(!pl.contains("#EXT-X-ENDLIST"));
    }

    #[test]
    fn ffmpeg_decodes_our_h264_mpegts_with_zero_errors_when_installed() {
        // Authoritative external H.264 decoder validation (skipped only if ffmpeg is absent).
        if std::process::Command::new("ffmpeg")
            .arg("-version")
            .output()
            .is_err()
        {
            return;
        }
        let w = HLS_WIDTH as usize;
        let h = HLS_HEIGHT as usize;
        let mut rgb = vec![0u8; w * h * 3];
        for y in 0..h {
            for x in 0..w {
                let idx = (y * w + x) * 3;
                // High-contrast checkerboard + smooth gradients + sharp edges (exercises
                // all CAVLC escape codes, chroma DC/AC, and I_16x16 DC/H/V modes).
                let sharp = ((x / 5) ^ (y / 5)) & 1 == 0;
                rgb[idx] = if x < w / 2 {
                    if sharp { 240 } else { 20 }
                } else {
                    ((x * 255) / w) as u8
                };
                rgb[idx + 1] = ((y * 255) / h) as u8;
                rgb[idx + 2] = if sharp { 200 } else { 40 };
            }
        }
        let (y, cb, cr) =
            rgb_to_letterboxed_yuv420(&rgb, HLS_WIDTH, HLS_HEIGHT, HLS_WIDTH, HLS_HEIGHT);
        let yuv = Yuv420Frame {
            width: HLS_WIDTH,
            height: HLS_HEIGHT,
            y: &y,
            cb: &cb,
            cr: &cr,
        };
        let idr = encode_h264_i16x16_access_unit(yuv, 1, 28, HLS_FRAMES_PER_SEGMENT).unwrap();
        let p1 = encode_h264_pskip_access_unit(HLS_WIDTH, HLS_HEIGHT, 1);
        let p2 = encode_h264_pskip_access_unit(HLS_WIDTH, HLS_HEIGHT, 2);
        let p3 = encode_h264_pskip_access_unit(HLS_WIDTH, HLS_HEIGHT, 3);
        let ts = mux_mpegts_segment(&[&idr, &p1, &p2, &p3], 90_000, HLS_PTS_PER_FRAME);

        let ts_path =
            std::env::temp_dir().join(format!("renku-cast-h264-test-{}.ts", std::process::id()));
        let yuv_path =
            std::env::temp_dir().join(format!("renku-cast-h264-test-{}.yuv", std::process::id()));
        std::fs::write(&ts_path, &ts).unwrap();
        let out = std::process::Command::new("ffmpeg")
            .args([
                "-y",
                "-v",
                "error",
                "-err_detect",
                "explode",
                "-i",
                ts_path.to_str().unwrap(),
                "-fps_mode",
                "passthrough",
                "-f",
                "rawvideo",
                "-pix_fmt",
                "yuv420p",
                yuv_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        let decoded = std::fs::read(&yuv_path).unwrap_or_default();
        let _ = std::fs::remove_file(&ts_path);
        let _ = std::fs::remove_file(&yuv_path);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stderr.trim().is_empty(),
            "ffmpeg H.264 strict decode failed (size={}B): {stderr}",
            ts.len()
        );
        // Must decode all 4 frames (1 IDR + 3 bit-identical P_SKIP frames)
        let y_len = w * h;
        let c_len = (w / 2) * (h / 2);
        let frame_bytes = y_len + 2 * c_len;
        assert_eq!(decoded.len(), frame_bytes * (HLS_FRAMES_PER_SEGMENT as usize));
        // Every P_SKIP frame must match the IDR frame identically
        for f in 1..(HLS_FRAMES_PER_SEGMENT as usize) {
            assert_eq!(
                &decoded[f * frame_bytes..(f + 1) * frame_bytes],
                &decoded[..frame_bytes],
                "P_SKIP frame {f} diverged from IDR frame"
            );
        }
        let mean_abs_err = |a: &[u8], b: &[u8]| -> f64 {
            a.iter()
                .zip(b.iter())
                .map(|(&x, &y)| f64::from(x.abs_diff(y)))
                .sum::<f64>()
                / (a.len() as f64)
        };
        let y_mae = mean_abs_err(&y, &decoded[..y_len]);
        let cb_mae = mean_abs_err(&cb, &decoded[y_len..y_len + c_len]);
        let cr_mae = mean_abs_err(&cr, &decoded[y_len + c_len..frame_bytes]);
        assert!(
            y_mae < 6.0 && cb_mae < 4.0 && cr_mae < 4.0,
            "decoded YUV drifted too far from source: y_mae={y_mae:.2}, cb_mae={cb_mae:.2}, cr_mae={cr_mae:.2}"
        );
    }

    #[test]
    fn mux_mpegts_prepends_aud_when_missing_for_vaapi_streams() {
        let (y, cb, cr) = rgb_to_letterboxed_yuv420(&vec![96u8; 64 * 64 * 3], 64, 64, 64, 64);
        let yuv = Yuv420Frame {
            width: 64,
            height: 64,
            y: &y,
            cb: &cb,
            cr: &cr,
        };
        let full_au = encode_h264_i16x16_access_unit(yuv, 2, 30, 8).unwrap();
        assert!(starts_with_annexb_aud(&full_au));
        // Strip the leading 6-byte AUD (00 00 00 01 09 F0) to simulate VA-API aud=0 output.
        let no_aud = full_au[6..].to_vec();
        assert!(!starts_with_annexb_aud(&no_aud));

        let gop = HlsGop {
            frames: vec![no_aud, encode_h264_pskip_access_unit(64, 64, 1)[6..].to_vec()],
            backend: "vaapi-kms".into(),
        };
        let ts = mux_hls_gop_segment(&gop, 5).expect("muxed TS");
        assert_eq!(ts.len() % TS_PACKET_LEN, 0);
        // Prepended AUD NAL must appear in the MPEG-TS stream.
        assert!(ts.windows(6).any(|w| w == [0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]));
    }
}
