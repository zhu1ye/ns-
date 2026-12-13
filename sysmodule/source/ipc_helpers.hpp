#pragma once

#include <switch.h>
#include <cstddef>
#include <cstdint>

namespace nxproxy::ipc {

constexpr u32 kCmifInMagic        = 0x49434653u; // "SFCI"
constexpr u32 kCmifOutMagic       = 0x4F434653u; // "SFCO"
constexpr size_t kPointerBufSize  = 0x1000;      // 4 KB per session worker thread

struct BufferSlice {
    void*  ptr  = nullptr;
    size_t size = 0;
    bool   is_static_or_c = false; // True if came from X (in) or C RecvList (out)
    u8     slot_index     = 0;
};

struct OutStaticSlot {
    const void* ptr   = nullptr;
    size_t      size  = 0;
    u8          index = 0;
};

struct ParsedRequest {
    u16 type                = 0;
    u32 cmd_id              = 0;
    bool is_cmif_request    = false;
    bool is_cmif_control    = false;
    bool is_close           = false;

    const u8* raw_data      = nullptr;
    size_t    raw_size      = 0;

    bool      has_pid       = false;
    u64       pid           = 0;

    u32       num_copy_handles = 0;
    Handle    copy_handles[8]  = {};
    u32       num_move_handles = 0;
    Handle    move_handles[8]  = {};

    u32         num_send_statics = 0;
    BufferSlice send_statics[8]  = {};
    u32         num_send_buffers = 0;
    BufferSlice send_buffers[8]  = {};
    u32         num_recv_buffers = 0;
    BufferSlice recv_buffers[8]  = {};
    u32         num_exch_buffers = 0;
    BufferSlice exch_buffers[8]  = {};
    u32         raw_recv_static_mode = 0;
    u32         num_recv_list    = 0;
    BufferSlice recv_list[8]     = {};

    // Resolves AutoSelect 0x21 input buffer #idx (checks SendStatic X vs SendBuffer A)
    BufferSlice GetAutoSelectIn(u32 idx) const;

    // Resolves AutoSelect 0x22 output buffer #idx (checks RecvBuffer B vs RecvList C)
    BufferSlice GetAutoSelectOut(u32 idx) const;
};

// Must be called immediately before svcReplyAndReceive(receive) so Horizon OS kernel
// has a server-side pointer buffer for incoming X (SendStatic) buffers.
void PrepareReceivePointerBuffer(void* pointer_buf, size_t pointer_buf_size);

// Parses incoming CMIF/HIPC request currently residing in thread TLS.
bool ParseIncomingTlsRequest(ParsedRequest& out);

// Writes a CMIF SFCO reply into thread TLS (attaching any X static reply descriptors for C RecvList outputs).
void WriteCmifReplyToTls(Result rc,
                         const void* raw_out,
                         size_t raw_out_size,
                         const OutStaticSlot* out_statics = nullptr,
                         u32 num_out_statics = 0,
                         const Handle* move_handles = nullptr,
                         u32 num_move_handles = 0);

// Handles standard CMIF Control commands (QueryPointerBufferSize, etc.) and writes reply into TLS.
bool HandleCmifControlInTls(const ParsedRequest& req);

// Transparently forwards ANY unintercepted CMIF request to forward_handle and prepares the exact reply in TLS.
// Closes received copy handles after forwarding so no kernel handles are leaked.
bool ForwardParsedRequestToTarget(Handle forward_handle,
                                  const ParsedRequest& req,
                                  u8* scratch_buf,
                                  size_t scratch_cap);

} // namespace nxproxy::ipc
