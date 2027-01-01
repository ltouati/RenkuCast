// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

// Dynamic Reverse-Venus VA-API hardware H.264 encoder backend (dlopen'd
// libvenus_transport.so), modeled on HaikuRemoteDesktop's VenusEncoder.cpp.
// Supports Mode-B zero-readback KMS scanout capture (when authorized on
// VENUS_CHAN_CLASS_CAPTURE) and Mode-A BAR4 SHM input encoding via reusable
// BScreen::ReadBitmap, with clean fallback when Venus is unavailable.

#include "screen_grab.h"

#include <dlfcn.h>
#include <new>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr uint32_t kVenusCapsetIdVenus          = 4U;
constexpr uint32_t kVenusFeatVideoEncode        = (1U << 18);
constexpr uint32_t kVenusFeatKmsCapture         = (1U << 19);

constexpr uint32_t kVenusChanClassCapture       = 3U;
constexpr uint32_t kVenusChanFlagCapture        = (1U << 3);

constexpr uint32_t kVenusBlobMemGuest           = 0x0001U;
constexpr uint32_t kVenusBlobFlagMappable       = (1U << 0);

constexpr uint32_t kVenusVideoCodecH264         = 1U;
constexpr uint32_t kVenusPixfmtBGRA32           = 2U;

constexpr uint32_t kVenusEncFlagForceIdr        = (1U << 0);
constexpr uint32_t kVenusEncFlagLowLatency      = (1U << 1);
constexpr uint32_t kVenusEncFlagSourceKms       = (1U << 3);

constexpr uint32_t kVenusEncCapKmsCapture       = (1U << 1);
constexpr uint32_t kVenusEncPktFlagKeyframe     = (1U << 0);

constexpr uint32_t kVenusEncStatusPacketReady   = 0U;
constexpr uint32_t kVenusEncStatusUnchanged     = 1U;
constexpr uint32_t kVenusEncStatusNeedMoreData  = 2U;

constexpr size_t kVenusOutBlobBytes             = 2U * 1024U * 1024U; // 2 MiB H.264 bitstream cap

struct VenusBlobWire {
    uint32_t resource_id;
    uint64_t shm_offset;
    uint64_t size;
    void* host_ptr;
};
static_assert(sizeof(VenusBlobWire) == 32, "VenusBlobWire ABI mismatch");

struct VenusRspHello {
    uint32_t protocol_version;
    uint32_t server_features;
    uint32_t max_contexts;
    uint32_t vk_api_version;
    uint32_t vk_driver_version;
    uint32_t vk_vendor_id;
    uint32_t vk_device_id;
    uint32_t vk_device_type;
    char device_name[128];
    char backend_name[32];
};
static_assert(sizeof(VenusRspHello) == 192, "VenusRspHello ABI mismatch");

struct VenusRspVideoEncQueryCaps {
    uint32_t hw_backend;
    uint32_t codec_mask;
    uint32_t max_width;
    uint32_t max_height;
    uint32_t in_pixfmt_mask;
    uint32_t flags;
    char driver_name[40];
};
static_assert(sizeof(VenusRspVideoEncQueryCaps) == 64, "VenusRspVideoEncQueryCaps ABI mismatch");

struct VenusCmdVideoEncSessionCreate {
    uint32_t codec;
    uint32_t src_width;
    uint32_t src_height;
    uint32_t enc_width;
    uint32_t enc_height;
    uint32_t in_pixfmt;
    uint32_t bitrate_kbps;
    uint32_t fps_num;
    uint32_t fps_den;
    uint32_t gop_size;
    uint32_t flags;
    uint32_t kms_output_id;
};
static_assert(sizeof(VenusCmdVideoEncSessionCreate) == 48, "VenusCmdVideoEncSessionCreate ABI mismatch");

struct VenusRspVideoEncSessionCreate {
    uint32_t session_id;
    uint32_t hw_active;
    uint32_t codec;
    uint32_t flags;
};
static_assert(sizeof(VenusRspVideoEncSessionCreate) == 16, "VenusRspVideoEncSessionCreate ABI mismatch");

struct VenusCmdVideoEncEncode {
    uint32_t session_id;
    uint32_t flags;
    uint64_t in_shm_offset;
    uint32_t in_stride;
    uint32_t in_shm_size;
    int64_t pts;
    uint64_t last_kms_frame_seq;
    uint64_t out_shm_offset;
    uint64_t out_shm_size;
};
static_assert(sizeof(VenusCmdVideoEncEncode) == 56, "VenusCmdVideoEncEncode ABI mismatch");

struct VenusRspVideoEncEncode {
    uint32_t encode_status;
    uint32_t packet_bytes;
    uint32_t flags;
    uint32_t reserved;
    int64_t pts;
    uint64_t kms_frame_seq;
    uint64_t encode_time_ns;
    uint32_t src_width;
    uint32_t src_height;
};
static_assert(sizeof(VenusRspVideoEncEncode) == 48, "VenusRspVideoEncEncode ABI mismatch");

struct venus_client;

struct VenusTransportApi {
    void* dl;
    int (*connect)(const char*, const char*, struct venus_client**);
    int (*connect_ex)(const char*, const char*, uint32_t, struct venus_client**);
    void (*disconnect)(struct venus_client*);
    const VenusRspHello* (*info)(const struct venus_client*);
    uint32_t (*channel_flags)(const struct venus_client*);
    int (*ctx_create)(struct venus_client*, uint32_t, const char*, uint32_t*);
    int (*ctx_destroy)(struct venus_client*, uint32_t);
    int (*blob_create)(struct venus_client*, uint32_t, uint32_t, uint32_t,
                       uint64_t, uint64_t, VenusBlobWire*);
    int (*blob_destroy)(struct venus_client*, uint32_t, VenusBlobWire*);
    int (*enc_query_caps)(struct venus_client*, VenusRspVideoEncQueryCaps*);
    int (*enc_session_create)(struct venus_client*,
                              const VenusCmdVideoEncSessionCreate*,
                              VenusRspVideoEncSessionCreate*);
    int (*enc_encode)(struct venus_client*, const VenusCmdVideoEncEncode*,
                      VenusRspVideoEncEncode*);
    int (*enc_session_destroy)(struct venus_client*, uint32_t);
    bool ready;
};

static const VenusTransportApi& GetVenusApi() noexcept {
    static VenusTransportApi api = []() {
        VenusTransportApi a;
        memset(&a, 0, sizeof(a));
        a.dl = dlopen("/boot/system/lib/libvenus_transport.so", RTLD_LAZY | RTLD_LOCAL);
        if (!a.dl)
            a.dl = dlopen("libvenus_transport.so", RTLD_LAZY | RTLD_LOCAL);
        if (!a.dl)
            return a;

        *(void**)(&a.connect)             = dlsym(a.dl, "venus_client_connect");
        *(void**)(&a.connect_ex)          = dlsym(a.dl, "venus_client_connect_ex");
        *(void**)(&a.disconnect)          = dlsym(a.dl, "venus_client_disconnect");
        *(void**)(&a.info)                = dlsym(a.dl, "venus_client_info");
        *(void**)(&a.channel_flags)       = dlsym(a.dl, "venus_client_channel_flags");
        *(void**)(&a.ctx_create)          = dlsym(a.dl, "venus_client_ctx_create");
        *(void**)(&a.ctx_destroy)         = dlsym(a.dl, "venus_client_ctx_destroy");
        *(void**)(&a.blob_create)         = dlsym(a.dl, "venus_client_blob_create");
        *(void**)(&a.blob_destroy)        = dlsym(a.dl, "venus_client_blob_destroy");
        *(void**)(&a.enc_query_caps)      = dlsym(a.dl, "venus_client_video_enc_query_caps");
        *(void**)(&a.enc_session_create)  = dlsym(a.dl, "venus_client_video_enc_session_create");
        *(void**)(&a.enc_encode)          = dlsym(a.dl, "venus_client_video_enc_encode");
        *(void**)(&a.enc_session_destroy) = dlsym(a.dl, "venus_client_video_enc_session_destroy");

        a.ready = (a.connect && a.disconnect && a.info
                   && a.ctx_create && a.ctx_destroy
                   && a.blob_create && a.blob_destroy
                   && a.enc_query_caps && a.enc_session_create
                   && a.enc_encode && a.enc_session_destroy);
        if (!a.ready) {
            dlclose(a.dl);
            a.dl = nullptr;
        }
        return a;
    }();
    return api;
}

static size_t AlignPage(size_t n) noexcept {
    return (n + 4095U) & ~size_t(4095U);
}

static void ComputeEncDims(
    uint32_t src_w, uint32_t src_h, uint32_t max_w, uint32_t max_h,
    uint32_t* out_w, uint32_t* out_h
) noexcept {
    uint32_t w = src_w;
    uint32_t h = src_h;
    if (w > max_w) {
        h = (uint32_t)((uint64_t)h * max_w / w);
        w = max_w;
    }
    if (h > max_h) {
        w = (uint32_t)((uint64_t)w * max_h / h);
        h = max_h;
    }
    w &= ~15U;
    h &= ~15U;
    if (w < 64U) w = 64U;
    if (h < 64U) h = 64U;
    *out_w = w;
    *out_h = h;
}

static struct venus_client* ConnectBestChannel(
    const VenusTransportApi& api, bool* out_has_capture
) noexcept {
    *out_has_capture = false;
    struct venus_client* client = nullptr;
    const char* sock = getenv("RENKU_VENUS_SOCKET");

    if (api.connect_ex != nullptr) {
        if (api.connect_ex(sock, "RenkuCast", kVenusChanClassCapture, &client) == 0
            && client != nullptr) {
            if (api.channel_flags != nullptr
                && (api.channel_flags(client) & kVenusChanFlagCapture) != 0) {
                *out_has_capture = true;
            }
            return client;
        }
    }

    if (api.connect(sock, "RenkuCast", &client) == 0 && client != nullptr) {
        return client;
    }
    return nullptr;
}

} // namespace

struct RenkuVenusH264Session {
    struct venus_client* client;
    uint32_t ctx_id;
    uint32_t session_id;
    VenusBlobWire in_blob;
    VenusBlobWire out_blob;
    bool uses_kms;
    bool hw_active;
    uint32_t src_w;
    uint32_t src_h;
    uint32_t enc_w;
    uint32_t enc_h;
    uint32_t actual_kms_w;
    uint32_t actual_kms_h;
};

static void destroy_session_inner(RenkuVenusH264Session* s) noexcept {
    if (!s)
        return;
    const VenusTransportApi& api = GetVenusApi();
    if (api.ready && s->client) {
        if (s->session_id != 0) {
            api.enc_session_destroy(s->client, s->session_id);
            s->session_id = 0;
        }
        if (s->in_blob.resource_id != 0) {
            api.blob_destroy(s->client, s->ctx_id, &s->in_blob);
            memset(&s->in_blob, 0, sizeof(s->in_blob));
        }
        if (s->out_blob.resource_id != 0) {
            api.blob_destroy(s->client, s->ctx_id, &s->out_blob);
            memset(&s->out_blob, 0, sizeof(s->out_blob));
        }
        if (s->ctx_id != 0) {
            api.ctx_destroy(s->client, s->ctx_id);
            s->ctx_id = 0;
        }
        api.disconnect(s->client);
        s->client = nullptr;
    }
    delete s;
}

extern "C" {

struct VenusH264InfoC {
    uint32_t width;
    uint32_t height;
    uint8_t uses_kms;
    uint8_t hw_active;
    char backend[24];
    char driver[48];
};

struct VenusH264PacketC {
    uint8_t* data;
    size_t len;
    uint8_t is_keyframe;
};

RenkuVenusH264Session* renku_cast_venus_h264_create(
    uint32_t max_w,
    uint32_t max_h,
    uint32_t bitrate_kbps,
    uint32_t fps,
    VenusH264InfoC* out_info
) noexcept {
    if (out_info)
        memset(out_info, 0, sizeof(*out_info));
    if (getenv("RENKU_CAST_DISABLE_VENUS") != nullptr)
        return nullptr;
    if (max_w < 64U || max_h < 64U || max_w > 4096U || max_h > 4096U)
        return nullptr;
    if (fps < 1U) fps = 8U;
    if (fps > 60U) fps = 60U;
    if (bitrate_kbps < 150U) bitrate_kbps = 260U;
    if (bitrate_kbps > 20000U) bitrate_kbps = 20000U;

    const VenusTransportApi& api = GetVenusApi();
    if (!api.ready)
        return nullptr;

    uint32_t src_w = 0, src_h = 0;
    if (renku_cast_query_screen_size(&src_w, &src_h) != 0 || src_w < 64U || src_h < 64U)
        return nullptr;

    bool has_capture_flag = false;
    struct venus_client* client = ConnectBestChannel(api, &has_capture_flag);
    if (!client)
        return nullptr;

    const VenusRspHello* hello = api.info(client);
    VenusRspVideoEncQueryCaps caps;
    memset(&caps, 0, sizeof(caps));

    if (!hello || (hello->server_features & kVenusFeatVideoEncode) == 0
        || api.enc_query_caps(client, &caps) != 0
        || (caps.codec_mask & (1U << kVenusVideoCodecH264)) == 0) {
        api.disconnect(client);
        return nullptr;
    }

    caps.driver_name[sizeof(caps.driver_name) - 1] = '\0';
    uint32_t cap_max_w = (caps.max_width >= 64U) ? caps.max_width : 1920U;
    uint32_t cap_max_h = (caps.max_height >= 64U) ? caps.max_height : 1080U;
    if (strstr(caps.driver_name, "i965") != nullptr) {
        if (cap_max_w > 1920U) cap_max_w = 1920U;
        if (cap_max_h > 1080U) cap_max_h = 1080U;
    }
    uint32_t eff_max_w = (max_w < cap_max_w) ? max_w : cap_max_w;
    uint32_t eff_max_h = (max_h < cap_max_h) ? max_h : cap_max_h;

    uint32_t enc_w = 0, enc_h = 0;
    ComputeEncDims(src_w, src_h, eff_max_w, eff_max_h, &enc_w, &enc_h);

    auto* s = new (std::nothrow) RenkuVenusH264Session();
    if (!s) {
        api.disconnect(client);
        return nullptr;
    }
    memset(s, 0, sizeof(*s));
    s->client = client;
    s->src_w = src_w;
    s->src_h = src_h;
    s->enc_w = enc_w;
    s->enc_h = enc_h;

    if (api.ctx_create(client, kVenusCapsetIdVenus, "RenkuCast", &s->ctx_id) != 0 || s->ctx_id == 0) {
        destroy_session_inner(s);
        return nullptr;
    }

    bool try_kms = has_capture_flag
                   && (hello->server_features & kVenusFeatKmsCapture) != 0
                   && (caps.flags & kVenusEncCapKmsCapture) != 0;

    VenusCmdVideoEncSessionCreate cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.codec = kVenusVideoCodecH264;
    cmd.src_width = src_w;
    cmd.src_height = src_h;
    cmd.enc_width = enc_w;
    cmd.enc_height = enc_h;
    cmd.in_pixfmt = kVenusPixfmtBGRA32;
    cmd.bitrate_kbps = bitrate_kbps;
    cmd.fps_num = fps;
    cmd.fps_den = 1U;
    cmd.gop_size = fps; // 1.0s IDR cadence for independent HLS segments
    cmd.flags = kVenusEncFlagLowLatency | (try_kms ? kVenusEncFlagSourceKms : 0U);
    cmd.kms_output_id = 0U;

    VenusRspVideoEncSessionCreate rsp;
    memset(&rsp, 0, sizeof(rsp));
    int rc = api.enc_session_create(client, &cmd, &rsp);
    if (rc != 0 && try_kms) {
        try_kms = false;
        cmd.flags = kVenusEncFlagLowLatency;
        memset(&rsp, 0, sizeof(rsp));
        rc = api.enc_session_create(client, &cmd, &rsp);
    }
    if (rc != 0 || rsp.session_id == 0) {
        destroy_session_inner(s);
        return nullptr;
    }

    s->session_id = rsp.session_id;
    s->uses_kms = try_kms;
    s->hw_active = (rsp.hw_active != 0);

    if (api.blob_create(client, s->ctx_id, kVenusBlobMemGuest, kVenusBlobFlagMappable,
                        0, AlignPage(kVenusOutBlobBytes), &s->out_blob) != 0
        || !s->out_blob.host_ptr || s->out_blob.size < kVenusOutBlobBytes) {
        destroy_session_inner(s);
        return nullptr;
    }

    if (!s->uses_kms) {
        const size_t in_bytes = (size_t)src_w * (size_t)src_h * 4U;
        if (in_bytes == 0 || in_bytes > 256U * 1024U * 1024U) {
            destroy_session_inner(s);
            return nullptr;
        }
        if (api.blob_create(client, s->ctx_id, kVenusBlobMemGuest, kVenusBlobFlagMappable,
                            0, AlignPage(in_bytes), &s->in_blob) != 0
            || !s->in_blob.host_ptr || s->in_blob.size < in_bytes) {
            destroy_session_inner(s);
            return nullptr;
        }
    }

    if (out_info) {
        out_info->width = enc_w;
        out_info->height = enc_h;
        out_info->uses_kms = s->uses_kms ? 1 : 0;
        out_info->hw_active = s->hw_active ? 1 : 0;
        const char* label = s->hw_active
            ? (s->uses_kms ? "vaapi-kms" : "vaapi-shm")
            : (s->uses_kms ? "venus-kms" : "venus-sw");
        snprintf(out_info->backend, sizeof(out_info->backend), "%s", label);
        snprintf(out_info->driver, sizeof(out_info->driver), "%s", caps.driver_name);
    }
    return s;
}

// Returns:
//   0 = packet ready (out_pkt->data populated; free with renku_cast_free_screen_rgb)
//   1 = resize needed (caller should destroy and recreate session)
//   2 = need more data (no packet yet)
//  <0 = fatal encode error
int renku_cast_venus_h264_encode(
    RenkuVenusH264Session* s,
    int64_t pts_us,
    int32_t force_idr,
    VenusH264PacketC* out_pkt
) noexcept {
    if (out_pkt)
        memset(out_pkt, 0, sizeof(*out_pkt));
    if (!s || !s->client || s->session_id == 0 || !s->out_blob.host_ptr || !out_pkt)
        return -1;

    const VenusTransportApi& api = GetVenusApi();
    if (!api.ready)
        return -1;

    VenusCmdVideoEncEncode cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.session_id = s->session_id;
    cmd.flags = kVenusEncFlagLowLatency;
    if (force_idr != 0)
        cmd.flags |= kVenusEncFlagForceIdr;

    if (s->uses_kms) {
        cmd.flags |= kVenusEncFlagSourceKms;
    } else {
        const size_t row_bytes = (size_t)s->src_w * 4U;
        const size_t frame_bytes = row_bytes * (size_t)s->src_h;
        if (!s->in_blob.host_ptr || frame_bytes > s->in_blob.size)
            return -2;
        int cap_rc = renku_cast_capture_bgra32_into(
            static_cast<uint8_t*>(s->in_blob.host_ptr),
            s->in_blob.size,
            s->src_w,
            s->src_h,
            true
        );
        if (cap_rc == 1)
            return 1; // BScreen resized
        if (cap_rc != 0)
            return -3;
        cmd.in_shm_offset = s->in_blob.shm_offset;
        cmd.in_stride = (uint32_t)row_bytes;
        cmd.in_shm_size = (uint32_t)frame_bytes;
    }

    cmd.pts = pts_us;
    cmd.out_shm_offset = s->out_blob.shm_offset;
    cmd.out_shm_size = s->out_blob.size;

    VenusRspVideoEncEncode rsp;
    memset(&rsp, 0, sizeof(rsp));
    if (api.enc_encode(s->client, &cmd, &rsp) != 0)
        return -4;

    if (s->uses_kms && rsp.src_width > 0 && rsp.src_height > 0) {
        if (s->actual_kms_w == 0 || s->actual_kms_h == 0) {
            s->actual_kms_w = rsp.src_width;
            s->actual_kms_h = rsp.src_height;
        } else if (rsp.src_width != s->actual_kms_w || rsp.src_height != s->actual_kms_h) {
            s->actual_kms_w = rsp.src_width;
            s->actual_kms_h = rsp.src_height;
            return 1;
        }
    }

    if (rsp.encode_status == kVenusEncStatusNeedMoreData
        || rsp.encode_status == kVenusEncStatusUnchanged) {
        return 2;
    }
    if (rsp.encode_status != kVenusEncStatusPacketReady
        || rsp.packet_bytes == 0
        || rsp.packet_bytes > s->out_blob.size) {
        return -5;
    }

    uint8_t* copy = static_cast<uint8_t*>(malloc(rsp.packet_bytes));
    if (!copy)
        return -6;
    memcpy(copy, s->out_blob.host_ptr, rsp.packet_bytes);

    out_pkt->data = copy;
    out_pkt->len = rsp.packet_bytes;
    out_pkt->is_keyframe = (rsp.flags & kVenusEncPktFlagKeyframe) != 0 ? 1 : 0;
    return 0;
}

void renku_cast_venus_h264_destroy(RenkuVenusH264Session* s) noexcept {
    destroy_session_inner(s);
}

} // extern "C"
