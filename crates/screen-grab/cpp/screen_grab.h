// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#ifndef RENKU_CAST_SCREEN_GRAB_H
#define RENKU_CAST_SCREEN_GRAB_H

#include <stddef.h>
#include <stdint.h>

// Internal C++ helper shared between screen_grab.cpp and venus_h264.cpp.
// Captures the main Haiku BScreen into a reused BBitmap via BScreen::ReadBitmap
// and copies packed BGRA32 (rowBytes = width * 4) into `dst`.
// Returns 0 on success, 1 if screen dimensions changed from expected_w/h, or < 0 on error.
int renku_cast_capture_bgra32_into(
    uint8_t* dst,
    size_t dst_cap,
    uint32_t expected_w,
    uint32_t expected_h,
    bool include_cursor
) noexcept;

// Queries current BScreen(B_MAIN_SCREEN_ID) pixel dimensions. Returns 0 on success.
int renku_cast_query_screen_size(uint32_t* out_w, uint32_t* out_h) noexcept;

#endif // RENKU_CAST_SCREEN_GRAB_H
