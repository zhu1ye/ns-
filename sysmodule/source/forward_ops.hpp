#pragma once

#include "net_utils.hpp"
#include <switch.h>
#include <cstddef>
#include <cstdint>

namespace nxproxy {

// Lightweight result wrapper for Horizon OS bsd:u IPC calls
struct BsdCallResult {
    Result ipc_rc    = 0;
    s32    ret       = -1;
    u32    bsd_errno = 0;

    bool Ok() const { return R_SUCCEEDED(ipc_rc) && ret >= 0; }
};

// Direct client wrapper around the original bsd:u forward handle owned by a MITM session.
// All proxy TCP/UDP operations reuse the game's own real fd on forward_handle so Poll/Select
// and TransferMemory quotas remain 100% native.
class ForwardBsdClient {
public:
    explicit ForwardBsdClient(Handle forward_handle);

    Handle GetHandle() const { return m_handle; }

    BsdCallResult Connect(s32 fd, const BsdSockAddrIn& addr);
    BsdCallResult Send(s32 fd, const void* buf, size_t len, u32 flags);
    BsdCallResult SendTo(s32 fd, const void* buf, size_t len, u32 flags, const BsdSockAddrIn& addr);
    BsdCallResult Recv(s32 fd, void* buf, size_t len, u32 flags);
    BsdCallResult RecvFrom(s32 fd, void* buf, size_t len, u32 flags, BsdSockAddrIn& out_addr, u32& out_addrlen);
    BsdCallResult Fcntl(s32 fd, s32 cmd, s32 arg);
    BsdCallResult PollSingle(s32 fd, s16 events, s32 timeout_ms, s16& out_revents);

    // Timed helpers for proxy handshakes without hanging the IPC worker forever
    bool ConnectWithTimeout(s32 fd, const BsdSockAddrIn& addr, u32 timeout_ms, bool was_nonblock, u32& out_errno);
    bool SendAllWithTimeout(s32 fd, const u8* buf, size_t len, u32 timeout_ms, u32& out_errno);
    bool RecvExactWithTimeout(s32 fd, u8* buf, size_t len, u32 timeout_ms, u32& out_errno);

private:
    Service m_srv{};
    Handle  m_handle = INVALID_HANDLE;
};

} // namespace nxproxy
