#include "ipc_helpers.hpp"

#include <cstring>

namespace nxproxy::ipc {

namespace {

inline void DecodeStaticDescriptor(const HipcStaticDescriptor& desc, BufferSlice& out) {
    u32 w[2];
    std::memcpy(w, &desc, sizeof(w));
    u8  idx  = static_cast<u8>(w[0] & 0x3Fu);
    u64 hi   = static_cast<u64>((w[0] >> 6) & 0x3Fu);
    u64 mid  = static_cast<u64>((w[0] >> 12) & 0xFu);
    u16 size = static_cast<u16>((w[0] >> 16) & 0xFFFFu);
    u64 addr = static_cast<u64>(w[1]) | (mid << 32) | (hi << 36);

    out.ptr  = reinterpret_cast<void*>(static_cast<uintptr_t>(addr));
    out.size = size;
    out.is_static_or_c = true;
    out.slot_index = idx;
}

inline void DecodeBufferDescriptor(const HipcBufferDescriptor& desc, BufferSlice& out, u8 slot_idx) {
    u32 w[3];
    std::memcpy(w, &desc, sizeof(w));
    u64 sz_hi   = static_cast<u64>((w[2] >> 24) & 0xFu);
    u64 addr_md = static_cast<u64>((w[2] >> 28) & 0xFu);
    u64 addr_hi = static_cast<u64>((w[2] >> 2) & 0x3FFFFFu);

    u64 size = static_cast<u64>(w[0]) | (sz_hi << 32);
    u64 addr = static_cast<u64>(w[1]) | (addr_md << 32) | (addr_hi << 36);

    out.ptr  = reinterpret_cast<void*>(static_cast<uintptr_t>(addr));
    out.size = static_cast<size_t>(size);
    out.is_static_or_c = false;
    out.slot_index = slot_idx;
}

inline void DecodeRecvListEntry(const HipcRecvListEntry& entry, BufferSlice& out, u8 slot_idx) {
    u32 w[2];
    std::memcpy(w, &entry, sizeof(w));
    u64 addr = static_cast<u64>(w[0]) | (static_cast<u64>(w[1] & 0xFFFFu) << 32);
    u16 size = static_cast<u16>((w[1] >> 16) & 0xFFFFu);

    out.ptr  = reinterpret_cast<void*>(static_cast<uintptr_t>(addr));
    out.size = size;
    out.is_static_or_c = true;
    out.slot_index = slot_idx;
}

} // namespace

BufferSlice ParsedRequest::GetAutoSelectIn(u32 idx) const {
    if (idx < num_send_buffers && send_buffers[idx].ptr != nullptr && send_buffers[idx].size > 0) {
        return send_buffers[idx];
    }
    if (idx < num_send_statics && send_statics[idx].ptr != nullptr && send_statics[idx].size > 0) {
        return send_statics[idx];
    }
    return BufferSlice{};
}

BufferSlice ParsedRequest::GetAutoSelectOut(u32 idx) const {
    if (idx < num_recv_buffers && recv_buffers[idx].ptr != nullptr && recv_buffers[idx].size > 0) {
        return recv_buffers[idx];
    }
    if (idx < num_recv_list && recv_list[idx].size > 0) {
        return recv_list[idx];
    }
    return BufferSlice{};
}

void PrepareReceivePointerBuffer(void* pointer_buf, size_t pointer_buf_size) {
    u8* tls = static_cast<u8*>(armGetTls());
    std::memset(tls, 0, 0x20);
    HipcRequest r = hipcMakeRequestInline(tls,
        .type = 0,
        .num_recv_statics = HIPC_AUTO_RECV_STATIC
    );
    r.recv_list[0] = hipcMakeRecvStatic(pointer_buf, pointer_buf_size);
}

bool ParseIncomingTlsRequest(ParsedRequest& out) {
    out = ParsedRequest{};
    u8* tls = static_cast<u8*>(armGetTls());
    HipcParsedRequest parsed = hipcParseRequest(tls);

    out.type = parsed.meta.type;
    if (out.type == CmifCommandType_Close) {
        out.is_close = true;
        return true;
    }

    out.has_pid = parsed.meta.send_pid;
    if (out.has_pid) {
        // In Horizon OS HIPC wire format, PID (u64) immediately follows HipcHeader(8B) + HipcSpecialHeader(4B)
        std::memcpy(&out.pid, tls + 12, sizeof(u64));
    }

    out.num_copy_handles = (parsed.meta.num_copy_handles <= 8) ? parsed.meta.num_copy_handles : 8;
    for (u32 i = 0; i < out.num_copy_handles; ++i) {
        out.copy_handles[i] = parsed.data.copy_handles[i];
    }
    out.num_move_handles = (parsed.meta.num_move_handles <= 8) ? parsed.meta.num_move_handles : 8;
    for (u32 i = 0; i < out.num_move_handles; ++i) {
        out.move_handles[i] = parsed.data.move_handles[i];
    }

    out.num_send_statics = (parsed.meta.num_send_statics <= 8) ? parsed.meta.num_send_statics : 8;
    for (u32 i = 0; i < out.num_send_statics; ++i) {
        DecodeStaticDescriptor(parsed.data.send_statics[i], out.send_statics[i]);
    }
    out.num_send_buffers = (parsed.meta.num_send_buffers <= 8) ? parsed.meta.num_send_buffers : 8;
    for (u32 i = 0; i < out.num_send_buffers; ++i) {
        DecodeBufferDescriptor(parsed.data.send_buffers[i], out.send_buffers[i], static_cast<u8>(i));
    }
    out.num_recv_buffers = (parsed.meta.num_recv_buffers <= 8) ? parsed.meta.num_recv_buffers : 8;
    for (u32 i = 0; i < out.num_recv_buffers; ++i) {
        DecodeBufferDescriptor(parsed.data.recv_buffers[i], out.recv_buffers[i], static_cast<u8>(i));
    }
    out.num_exch_buffers = (parsed.meta.num_exch_buffers <= 8) ? parsed.meta.num_exch_buffers : 8;
    for (u32 i = 0; i < out.num_exch_buffers; ++i) {
        DecodeBufferDescriptor(parsed.data.exch_buffers[i], out.exch_buffers[i], static_cast<u8>(i));
    }

    u32 rsm = parsed.meta.num_recv_statics;
    out.raw_recv_static_mode = rsm;
    if (rsm == HIPC_AUTO_RECV_STATIC) {
        out.num_recv_list = 1;
    } else if (rsm > 0) {
        out.num_recv_list = (rsm <= 8) ? rsm : 8;
    }
    for (u32 i = 0; i < out.num_recv_list; ++i) {
        DecodeRecvListEntry(parsed.data.recv_list[i], out.recv_list[i], static_cast<u8>(i));
    }

    // Parse CMIF header (aligned to 16 bytes from TLS base)
    uintptr_t dptr = reinterpret_cast<uintptr_t>(parsed.data.data_words);
    uintptr_t aligned = (dptr + 15u) & ~static_cast<uintptr_t>(15u);
    size_t pad = aligned - dptr;
    size_t total_bytes = parsed.meta.num_data_words * sizeof(u32);
    if (total_bytes < pad + sizeof(CmifInHeader)) {
        return false;
    }

    const auto* hdr = reinterpret_cast<const CmifInHeader*>(aligned);
    if (hdr->magic != kCmifInMagic) {
        return false;
    }

    out.cmd_id   = hdr->command_id;
    out.raw_data = reinterpret_cast<const u8*>(aligned + sizeof(CmifInHeader));
    out.raw_size = total_bytes - pad - sizeof(CmifInHeader);

    if (out.type == CmifCommandType_Request || out.type == CmifCommandType_RequestWithContext) {
        out.is_cmif_request = true;
    } else if (out.type == CmifCommandType_Control || out.type == CmifCommandType_ControlWithContext) {
        out.is_cmif_control = true;
    }
    return true;
}

void WriteCmifReplyToTls(Result rc,
                         const void* raw_out,
                         size_t raw_out_size,
                         const OutStaticSlot* out_statics,
                         u32 num_out_statics,
                         const Handle* move_handles,
                         u32 num_move_handles) {
    u8* tls = static_cast<u8*>(armGetTls());
    std::memset(tls, 0, 0x100);

    u32 raw_words = static_cast<u32>((raw_out_size + 3) / 4);
    // 4 words for alignment headroom + 4 words CmifOutHeader + payload words
    u32 total_data_words = 4 + 4 + raw_words;

    HipcRequest r = hipcMakeRequestInline(tls,
        .type = CmifCommandType_Invalid,
        .num_send_statics = num_out_statics,
        .num_data_words = total_data_words,
        .num_move_handles = num_move_handles
    );

    for (u32 i = 0; i < num_out_statics; ++i) {
        r.send_statics[i] = hipcMakeSendStatic(out_statics[i].ptr, out_statics[i].size, out_statics[i].index);
    }
    for (u32 i = 0; i < num_move_handles; ++i) {
        r.move_handles[i] = move_handles[i];
    }

    uintptr_t dptr = reinterpret_cast<uintptr_t>(r.data_words);
    uintptr_t aligned = (dptr + 15u) & ~static_cast<uintptr_t>(15u);
    auto* ohdr = reinterpret_cast<CmifOutHeader*>(aligned);
    ohdr->magic   = kCmifOutMagic;
    ohdr->version = 0;
    ohdr->result  = rc;
    ohdr->token   = 0;

    if (raw_out && raw_out_size > 0) {
        std::memcpy(reinterpret_cast<u8*>(aligned + sizeof(CmifOutHeader)), raw_out, raw_out_size);
    }
}

bool HandleCmifControlInTls(const ParsedRequest& req) {
    // CMIF Control Cmd 3: QueryPointerBufferSize
    if (req.cmd_id == 3) {
        u16 ptr_sz = static_cast<u16>(kPointerBufSize);
        WriteCmifReplyToTls(0, &ptr_sz, sizeof(ptr_sz));
        return true;
    }
    // Other control commands (ConvertCurrentObjectToDomain, etc.): return unsupported cleanly
    WriteCmifReplyToTls(MAKERESULT(Module_Libnx, LibnxError_NotFound), nullptr, 0);
    return true;
}

bool ForwardParsedRequestToTarget(Handle forward_handle,
                                  const ParsedRequest& req,
                                  u8* scratch_buf,
                                  size_t scratch_cap) {
    // Stage incoming raw data on stack before overwriting TLS for the upstream call
    u8 saved_raw[0xD0] = {};
    size_t saved_raw_size = (req.raw_size <= sizeof(saved_raw)) ? req.raw_size : sizeof(saved_raw);
    if (saved_raw_size > 0 && req.raw_data) {
        std::memcpy(saved_raw, req.raw_data, saved_raw_size);
    }

    // Preserve exact Horizon OS HIPC descriptor counts for forward_handle:
    // - AutoSelect 0x21 has both send_buffers & send_statics -> put active data in A, zero-fill X
    // - Pure X (num_send_buffers == 0) -> forward directly in X
    // - AutoSelect 0x22 has both recv_buffers & recv_list -> put active target in B, zero-fill C
    // - Pure C (num_recv_buffers == 0) -> forward directly in C using scratch slices
    const bool pure_x_in  = (req.num_send_buffers == 0 && req.num_send_statics > 0);
    const bool pure_c_out = (req.num_recv_buffers == 0 && req.num_recv_list > 0);

    BufferSlice fwd_send[8] = {};
    u32 max_in = (req.num_send_buffers > req.num_send_statics) ? req.num_send_buffers : req.num_send_statics;
    if (max_in > 8) max_in = 8;
    for (u32 i = 0; i < max_in; ++i) {
        fwd_send[i] = req.GetAutoSelectIn(i);
    }

    BufferSlice fwd_recv[8] = {};
    OutStaticSlot reply_statics[8] = {};
    u32 reply_static_cnt = 0;
    size_t scratch_used = 0;

    u32 max_out = (req.num_recv_buffers > req.num_recv_list) ? req.num_recv_buffers : req.num_recv_list;
    if (max_out > 8) max_out = 8;
    for (u32 i = 0; i < max_out; ++i) {
        BufferSlice b = req.GetAutoSelectOut(i);
        if (b.is_static_or_c && b.size > 0) {
            if (scratch_used + b.size <= scratch_cap) {
                u8* slice = scratch_buf + scratch_used;
                std::memset(slice, 0, b.size);
                scratch_used += b.size;
                fwd_recv[i].ptr  = slice;
                fwd_recv[i].size = b.size;
                reply_statics[reply_static_cnt++] = OutStaticSlot{ slice, b.size, static_cast<u8>(i) };
            } else {
                fwd_recv[i] = BufferSlice{};
            }
        } else {
            fwd_recv[i] = b;
        }
    }

    // Build upstream CMIF request to forward_handle
    u8* tls = static_cast<u8*>(armGetTls());
    std::memset(tls, 0, 0x100);

    u32 raw_words = static_cast<u32>((saved_raw_size + 3) / 4);
    u32 total_data_words = 4 + 4 + raw_words;

    u32 fwd_num_send_statics = req.num_send_statics;
    u32 fwd_num_send_buffers = pure_x_in ? 0 : req.num_send_buffers;
    u32 fwd_num_recv_buffers = pure_c_out ? 0 : req.num_recv_buffers;
    u32 fwd_recv_static_mode = req.raw_recv_static_mode;

    HipcRequest fwd_req = hipcMakeRequestInline(tls,
        .type = req.type,
        .num_send_statics = fwd_num_send_statics,
        .num_send_buffers = fwd_num_send_buffers,
        .num_recv_buffers = fwd_num_recv_buffers,
        .num_exch_buffers = req.num_exch_buffers,
        .num_data_words = total_data_words,
        .num_recv_statics = fwd_recv_static_mode,
        .send_pid = req.has_pid,
        .num_copy_handles = req.num_copy_handles,
        .num_move_handles = req.num_move_handles
    );

    for (u32 i = 0; i < fwd_num_send_statics; ++i) {
        if (pure_x_in) {
            fwd_req.send_statics[i] = hipcMakeSendStatic(fwd_send[i].ptr, fwd_send[i].size, static_cast<u8>(i));
        } else {
            fwd_req.send_statics[i] = hipcMakeSendStatic(nullptr, 0, static_cast<u8>(i));
        }
    }
    for (u32 i = 0; i < fwd_num_send_buffers; ++i) {
        fwd_req.send_buffers[i] = hipcMakeBuffer(fwd_send[i].ptr, fwd_send[i].size, HipcBufferMode_Normal);
    }
    for (u32 i = 0; i < fwd_num_recv_buffers; ++i) {
        fwd_req.recv_buffers[i] = hipcMakeBuffer(fwd_recv[i].ptr, fwd_recv[i].size, HipcBufferMode_Normal);
    }
    for (u32 i = 0; i < req.num_exch_buffers; ++i) {
        fwd_req.exch_buffers[i] = hipcMakeBuffer(req.exch_buffers[i].ptr, req.exch_buffers[i].size, HipcBufferMode_Normal);
    }
    for (u32 i = 0; i < req.num_recv_list; ++i) {
        if (pure_c_out) {
            fwd_req.recv_list[i] = hipcMakeRecvStatic(fwd_recv[i].ptr, fwd_recv[i].size);
        } else {
            fwd_req.recv_list[i] = hipcMakeRecvStatic(nullptr, 0);
        }
    }
    for (u32 i = 0; i < req.num_copy_handles; ++i) {
        fwd_req.copy_handles[i] = req.copy_handles[i];
    }
    for (u32 i = 0; i < req.num_move_handles; ++i) {
        fwd_req.move_handles[i] = req.move_handles[i];
    }

    uintptr_t dptr = reinterpret_cast<uintptr_t>(fwd_req.data_words);
    uintptr_t aligned = (dptr + 15u) & ~static_cast<uintptr_t>(15u);
    auto* ihdr = reinterpret_cast<CmifInHeader*>(aligned);
    ihdr->magic      = kCmifInMagic;
    ihdr->version    = 0;
    ihdr->command_id = req.cmd_id;
    ihdr->token      = 0;
    if (saved_raw_size > 0) {
        std::memcpy(reinterpret_cast<u8*>(aligned + sizeof(CmifInHeader)), saved_raw, saved_raw_size);
    }

    Result ipc_rc = svcSendSyncRequest(forward_handle);

    // Close our local duplicates of client copy handles so we never leak handles
    for (u32 i = 0; i < req.num_copy_handles; ++i) {
        if (req.copy_handles[i] != INVALID_HANDLE) {
            svcCloseHandle(req.copy_handles[i]);
        }
    }

    if (R_FAILED(ipc_rc)) {
        WriteCmifReplyToTls(ipc_rc, nullptr, 0);
        return false;
    }

    // Parse upstream response from TLS
    HipcParsedRequest resp = hipcParseRequest(tls);
    uintptr_t rptr = reinterpret_cast<uintptr_t>(resp.data.data_words);
    uintptr_t raligned = (rptr + 15u) & ~static_cast<uintptr_t>(15u);
    size_t rpad = raligned - rptr;
    size_t rtotal = resp.meta.num_data_words * sizeof(u32);

    Result out_rc = 0;
    u8 out_raw[0xD0] = {};
    size_t out_raw_size = 0;
    Handle out_handles[8] = {};
    u32 out_handle_cnt = (resp.meta.num_move_handles <= 8) ? resp.meta.num_move_handles : 8;
    for (u32 i = 0; i < out_handle_cnt; ++i) {
        out_handles[i] = resp.data.move_handles[i];
    }

    if (rtotal >= rpad + sizeof(CmifOutHeader)) {
        const auto* ohdr = reinterpret_cast<const CmifOutHeader*>(raligned);
        out_rc = ohdr->result;
        size_t payload_len = rtotal - rpad - sizeof(CmifOutHeader);
        if (payload_len > sizeof(out_raw)) payload_len = sizeof(out_raw);
        if (payload_len > 0) {
            std::memcpy(out_raw, reinterpret_cast<const u8*>(raligned + sizeof(CmifOutHeader)), payload_len);
            out_raw_size = payload_len;
        }
    }

    WriteCmifReplyToTls(out_rc, out_raw, out_raw_size,
                        reply_statics, reply_static_cnt,
                        out_handles, out_handle_cnt);
    return true;
}

} // namespace nxproxy::ipc
