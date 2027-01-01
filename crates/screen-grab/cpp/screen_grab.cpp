// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#include "screen_grab.h"

#include <Application.h>
#include <Bitmap.h>
#include <InterfaceDefs.h>
#include <Screen.h>
#include <atomic>
#include <limits.h>
#include <mutex>
#include <new>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

namespace {
std::mutex gCliAppMutex;
BApplication* gCliApp = nullptr;
std::atomic<bool> gAppSeen{false};
std::atomic<bool> gShuttingDown{false};

// Reusable BBitmap capture buffer (modeled on HaikuRemoteDesktop's ScreenCapture.cpp):
// avoids per-frame 20+ MB BBitmap / kernel area creation & teardown by reusing one
// pre-allocated BBitmap with BScreen::ReadBitmap() whenever screen dimensions match.
//
// IMPORTANT: Must remain a raw pointer (never a file-scope std::unique_ptr<BBitmap>)
// because Haiku's BBitmap::_CleanUp() invokes debugger() if destroyed during
// __cxa_finalize() after BApplication / app_server has already shut down.
// Instead, callers release it explicitly via renku_cast_release_screen_cache()
// while be_app is still alive, and team exit reclaims any remaining server state.
std::mutex gCaptureMutex;
BBitmap* gCachedBitmap = nullptr;
uint32_t gCachedW = 0;
uint32_t gCachedH = 0;

bool ensure_haiku_app() noexcept {
    if (gShuttingDown.load(std::memory_order_acquire))
        return false;
    if (be_app != nullptr) {
        gAppSeen.store(true, std::memory_order_release);
        return true;
    }
    // If a GUI BApplication existed previously and has already been torn down,
    // never construct a replacement BApplication during process exit.
    if (gAppSeen.load(std::memory_order_acquire))
        return false;
    std::lock_guard<std::mutex> lock(gCliAppMutex);
    if (gShuttingDown.load(std::memory_order_acquire))
        return false;
    if (be_app != nullptr) {
        gAppSeen.store(true, std::memory_order_release);
        return true;
    }
    if (gAppSeen.load(std::memory_order_acquire))
        return false;
    if (gCliApp == nullptr) {
        gCliApp = new (std::nothrow) BApplication("application/x-vnd.RenkuOS-Cast");
    }
    if (be_app != nullptr) {
        gAppSeen.store(true, std::memory_order_release);
        return true;
    }
    return false;
}

void delete_cached_bitmap_locked() noexcept {
    if (gCachedBitmap != nullptr) {
        if (be_app != nullptr) {
            delete gCachedBitmap;
        }
        gCachedBitmap = nullptr;
    }
    gCachedW = 0;
    gCachedH = 0;
}

// Caller must hold gCaptureMutex. Ensures gCachedBitmap matches the current
// BScreen dimensions and reads the desktop into it via BScreen::ReadBitmap.
int capture_into_cached_bitmap_locked(
    bool include_cursor,
    const uint8_t** out_bits,
    uint32_t* out_w,
    uint32_t* out_h,
    uint32_t* out_bpr
) noexcept {
    if (!ensure_haiku_app())
        return -2;
    BScreen screen(B_MAIN_SCREEN_ID);
    if (!screen.IsValid())
        return -2;

    BRect frame = screen.Frame();
    int32 iw = frame.IntegerWidth();
    int32 ih = frame.IntegerHeight();
    if (iw < 0 || ih < 0 || iw >= 16384 || ih >= 16384)
        return -4;
    uint32_t w = (uint32_t)iw + 1;
    uint32_t h = (uint32_t)ih + 1;

    if (!gCachedBitmap || gCachedW != w || gCachedH != h) {
        delete_cached_bitmap_locked();
        BBitmap* fresh = new (std::nothrow)
            BBitmap(BRect(0, 0, (float)(w - 1), (float)(h - 1)), B_RGB32);
        if (!fresh || fresh->InitCheck() != B_OK) {
            if (fresh && be_app != nullptr)
                delete fresh;
            return -5;
        }
        gCachedBitmap = fresh;
        gCachedW = w;
        gCachedH = h;
    }

    status_t st = screen.ReadBitmap(gCachedBitmap, include_cursor);
    if (st != B_OK) {
        // Fallback to GetBitmap if ReadBitmap fails (e.g. unexpected color space).
        BBitmap* raw_bmp = nullptr;
        if (screen.GetBitmap(&raw_bmp, include_cursor) != B_OK || !raw_bmp)
            return -3;
        delete_cached_bitmap_locked();
        gCachedBitmap = raw_bmp;
        BRect b = gCachedBitmap->Bounds();
        if (b.IntegerWidth() < 0 || b.IntegerHeight() < 0
            || b.IntegerWidth() >= 16384 || b.IntegerHeight() >= 16384) {
            delete_cached_bitmap_locked();
            return -4;
        }
        gCachedW = (uint32_t)b.IntegerWidth() + 1;
        gCachedH = (uint32_t)b.IntegerHeight() + 1;
    }

    color_space cs = gCachedBitmap->ColorSpace();
    if (cs != B_RGB32 && cs != B_RGBA32)
        return -4;

    int32 bpr = gCachedBitmap->BytesPerRow();
    int32 bits_len = gCachedBitmap->BitsLength();
    const uint8_t* bits = static_cast<const uint8_t*>(gCachedBitmap->Bits());
    if (!bits || bpr <= 0 || bits_len <= 0)
        return -4;
    if ((uint64_t)gCachedW * 4ULL > (uint64_t)bpr)
        return -4;
    if ((uint64_t)gCachedH * (uint64_t)bpr > (uint64_t)bits_len)
        return -4;

    *out_bits = bits;
    *out_w = gCachedW;
    *out_h = gCachedH;
    *out_bpr = (uint32_t)bpr;
    return 0;
}
} // namespace

int renku_cast_query_screen_size(uint32_t* out_w, uint32_t* out_h) noexcept {
    if (!out_w || !out_h)
        return -1;
    try {
        if (!ensure_haiku_app())
            return -2;
        BScreen screen(B_MAIN_SCREEN_ID);
        if (!screen.IsValid())
            return -2;
        BRect frame = screen.Frame();
        int32 iw = frame.IntegerWidth();
        int32 ih = frame.IntegerHeight();
        if (iw < 0 || ih < 0 || iw >= 16384 || ih >= 16384)
            return -4;
        *out_w = (uint32_t)iw + 1;
        *out_h = (uint32_t)ih + 1;
        return 0;
    } catch (...) {
        return -6;
    }
}

int renku_cast_capture_bgra32_into(
    uint8_t* dst,
    size_t dst_cap,
    uint32_t expected_w,
    uint32_t expected_h,
    bool include_cursor
) noexcept {
    if (!dst || expected_w == 0 || expected_h == 0)
        return -1;
    try {
        std::lock_guard<std::mutex> lock(gCaptureMutex);
        const uint8_t* bits = nullptr;
        uint32_t w = 0, h = 0, bpr = 0;
        int rc = capture_into_cached_bitmap_locked(include_cursor, &bits, &w, &h, &bpr);
        if (rc != 0)
            return rc;
        if (w != expected_w || h != expected_h)
            return 1; // resolution changed

        const size_t row_bytes = (size_t)w * 4U;
        const size_t total_bytes = row_bytes * (size_t)h;
        if (total_bytes > dst_cap)
            return -5;

        if ((size_t)bpr == row_bytes) {
            memcpy(dst, bits, total_bytes);
        } else {
            for (uint32_t y = 0; y < h; ++y) {
                memcpy(dst + (size_t)y * row_bytes, bits + (size_t)y * (size_t)bpr, row_bytes);
            }
        }
        return 0;
    } catch (...) {
        return -6;
    }
}

extern "C" {

struct ScreenGrabRgb {
    uint32_t width;
    uint32_t height;
    uint8_t* rgb;
    size_t len;
};

int renku_cast_grab_screen_rgb(
    uint32_t max_w,
    uint32_t max_h,
    int32_t include_cursor,
    ScreenGrabRgb* out
) noexcept {
    if (!out || max_w == 0 || max_h == 0 || max_w > 16384 || max_h > 16384)
        return -1;
    memset(out, 0, sizeof(*out));

    try {
        std::lock_guard<std::mutex> lock(gCaptureMutex);
        const uint8_t* bits = nullptr;
        uint32_t src_w = 0, src_h = 0, bpr = 0;
        int rc = capture_into_cached_bitmap_locked(
            include_cursor != 0, &bits, &src_w, &src_h, &bpr
        );
        if (rc != 0)
            return rc;

        // Preserve aspect ratio while fitting within max_w x max_h.
        uint32_t dst_w = src_w;
        uint32_t dst_h = src_h;
        if (dst_w > max_w) {
            dst_h = (uint32_t)((uint64_t)dst_h * max_w / dst_w);
            dst_w = max_w;
        }
        if (dst_h > max_h) {
            dst_w = (uint32_t)((uint64_t)dst_w * max_h / dst_h);
            dst_h = max_h;
        }
        if (dst_w == 0)
            dst_w = 1;
        if (dst_h == 0)
            dst_h = 1;

        uint64_t pixels = (uint64_t)dst_w * (uint64_t)dst_h;
        if (pixels > (uint64_t)(SIZE_MAX / 3))
            return -5;
        size_t rgb_len = (size_t)(pixels * 3ULL);
        uint8_t* rgb = static_cast<uint8_t*>(malloc(rgb_len));
        if (!rgb)
            return -5;

        // Haiku B_RGB32 / B_RGBA32 on little-endian x86_64 is BGRA in memory.
        for (uint32_t y = 0; y < dst_h; ++y) {
            uint32_t sy = (uint32_t)((uint64_t)y * src_h / dst_h);
            if (sy >= src_h)
                sy = src_h - 1;
            const uint8_t* src_row = bits + (size_t)sy * (size_t)bpr;
            uint8_t* dst_row = rgb + (size_t)y * (size_t)dst_w * 3;
            for (uint32_t x = 0; x < dst_w; ++x) {
                uint32_t sx = (uint32_t)((uint64_t)x * src_w / dst_w);
                if (sx >= src_w)
                    sx = src_w - 1;
                const uint8_t* p = src_row + (size_t)sx * 4;
                size_t dx = (size_t)x * 3;
                dst_row[dx + 0] = p[2]; // R
                dst_row[dx + 1] = p[1]; // G
                dst_row[dx + 2] = p[0]; // B
            }
        }

        out->width = dst_w;
        out->height = dst_h;
        out->rgb = rgb;
        out->len = rgb_len;
        return 0;
    } catch (...) {
        return -6;
    }
}

void renku_cast_free_screen_rgb(uint8_t* ptr) noexcept {
    if (ptr)
        free(ptr);
}

void renku_cast_release_screen_cache(int32_t mark_shutdown) noexcept {
    try {
        std::lock_guard<std::mutex> lock(gCaptureMutex);
        if (mark_shutdown != 0) {
            gShuttingDown.store(true, std::memory_order_release);
        }
        delete_cached_bitmap_locked();
    } catch (...) {
    }
}

} // extern "C"
