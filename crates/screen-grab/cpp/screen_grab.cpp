// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#include <Application.h>
#include <Bitmap.h>
#include <InterfaceDefs.h>
#include <Screen.h>
#include <limits.h>
#include <memory>
#include <mutex>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

namespace {
std::mutex gCliAppMutex;
BApplication* gCliApp = nullptr;

void ensure_haiku_app() noexcept {
    if (be_app != nullptr)
        return;
    std::lock_guard<std::mutex> lock(gCliAppMutex);
    if (be_app == nullptr && gCliApp == nullptr) {
        gCliApp = new (std::nothrow) BApplication("application/x-vnd.RenkuOS-Cast");
    }
}
} // namespace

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
        ensure_haiku_app();
        BScreen screen(B_MAIN_SCREEN_ID);
        if (!screen.IsValid())
            return -2;

        BBitmap* raw_bmp = nullptr;
        if (screen.GetBitmap(&raw_bmp, include_cursor != 0) != B_OK || !raw_bmp)
            return -3;
        std::unique_ptr<BBitmap> bmp(raw_bmp);

        color_space cs = bmp->ColorSpace();
        if (cs != B_RGB32 && cs != B_RGBA32)
            return -4;

        BRect bounds = bmp->Bounds();
        int32 iw = bounds.IntegerWidth();
        int32 ih = bounds.IntegerHeight();
        if (iw < 0 || ih < 0 || iw >= 16384 || ih >= 16384)
            return -4;
        uint32_t src_w = (uint32_t)iw + 1;
        uint32_t src_h = (uint32_t)ih + 1;

        int32 bpr = bmp->BytesPerRow();
        int32 bits_len = bmp->BitsLength();
        const uint8_t* bits = static_cast<const uint8_t*>(bmp->Bits());
        if (!bits || bpr <= 0 || bits_len <= 0)
            return -4;
        if ((uint64_t)src_w * 4ULL > (uint64_t)bpr)
            return -4;
        if ((uint64_t)src_h * (uint64_t)bpr > (uint64_t)bits_len)
            return -4;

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

} // extern "C"
