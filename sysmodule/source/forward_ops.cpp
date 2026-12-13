#include "forward_ops.hpp"

#include <cstring>
#include <poll.h>
#include <sys/socket.h>

namespace nxproxy {

namespace {

struct BsdPollFd {
    s32 fd;
    s16 events;
    s16 revents;
};
static_assert(sizeof(BsdPollFd) == 8, "BsdPollFd must be 8 bytes");

} // namespace

ForwardBsdClient::ForwardBsdClient(Handle forward_handle) : m_handle(forward_handle) {
    m_srv.session = forward_handle;
    m_srv.own_handle = 0;
    m_srv.object_id = 0;
    m_srv.pointer_buffer_size = 0; // Use A/B mapped buffers for reliable AutoSelect forwarding
}

BsdCallResult ForwardBsdClient::Connect(s32 fd, const BsdSockAddrIn& addr) {
    BsdCallResult r{};
    struct {
        s32 fd;
    } in = { fd };
    struct {
        s32 ret;
        u32 bsd_errno;
    } out = { -1, 0 };

    r.ipc_rc = serviceDispatchInOut(&m_srv, 14, in, out,
        .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_In },
        .buffers = { { &addr, sizeof(addr) } }
    );
    if (R_SUCCEEDED(r.ipc_rc)) {
        r.ret = out.ret;
        r.bsd_errno = out.bsd_errno;
    }
    return r;
}

BsdCallResult ForwardBsdClient::Send(s32 fd, const void* buf, size_t len, u32 flags) {
    BsdCallResult r{};
    struct {
        s32 fd;
        u32 flags;
    } in = { fd, flags };
    struct {
        s32 ret;
        u32 bsd_errno;
    } out = { -1, 0 };

    r.ipc_rc = serviceDispatchInOut(&m_srv, 10, in, out,
        .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_In },
        .buffers = { { buf, len } }
    );
    if (R_SUCCEEDED(r.ipc_rc)) {
        r.ret = out.ret;
        r.bsd_errno = out.bsd_errno;
    }
    return r;
}

BsdCallResult ForwardBsdClient::SendTo(s32 fd, const void* buf, size_t len, u32 flags, const BsdSockAddrIn& addr) {
    BsdCallResult r{};
    struct {
        s32 fd;
        u32 flags;
    } in = { fd, flags };
    struct {
        s32 ret;
        u32 bsd_errno;
    } out = { -1, 0 };

    r.ipc_rc = serviceDispatchInOut(&m_srv, 11, in, out,
        .buffer_attrs = {
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
        },
        .buffers = {
            { buf, len },
            { &addr, sizeof(addr) },
        }
    );
    if (R_SUCCEEDED(r.ipc_rc)) {
        r.ret = out.ret;
        r.bsd_errno = out.bsd_errno;
    }
    return r;
}

BsdCallResult ForwardBsdClient::Recv(s32 fd, void* buf, size_t len, u32 flags) {
    BsdCallResult r{};
    struct {
        s32 fd;
        u32 flags;
    } in = { fd, flags };
    struct {
        s32 ret;
        u32 bsd_errno;
    } out = { -1, 0 };

    r.ipc_rc = serviceDispatchInOut(&m_srv, 8, in, out,
        .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
        .buffers = { { buf, len } }
    );
    if (R_SUCCEEDED(r.ipc_rc)) {
        r.ret = out.ret;
        r.bsd_errno = out.bsd_errno;
    }
    return r;
}

BsdCallResult ForwardBsdClient::RecvFrom(s32 fd, void* buf, size_t len, u32 flags, BsdSockAddrIn& out_addr, u32& out_addrlen) {
    BsdCallResult r{};
    struct {
        s32 fd;
        u32 flags;
    } in = { fd, flags };
    struct {
        s32 ret;
        u32 bsd_errno;
        u32 addrlen;
    } out = { -1, 0, 0 };

    std::memset(&out_addr, 0, sizeof(out_addr));
    r.ipc_rc = serviceDispatchInOut(&m_srv, 9, in, out,
        .buffer_attrs = {
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
        },
        .buffers = {
            { buf, len },
            { &out_addr, sizeof(out_addr) },
        }
    );
    if (R_SUCCEEDED(r.ipc_rc)) {
        r.ret = out.ret;
        r.bsd_errno = out.bsd_errno;
        out_addrlen = out.addrlen;
    }
    return r;
}

BsdCallResult ForwardBsdClient::Fcntl(s32 fd, s32 cmd, s32 arg) {
    BsdCallResult r{};
    struct {
        s32 fd;
        s32 cmd;
        s32 arg;
    } in = { fd, cmd, arg };
    struct {
        s32 ret;
        u32 bsd_errno;
    } out = { -1, 0 };

    r.ipc_rc = serviceDispatchInOut(&m_srv, 20, in, out);
    if (R_SUCCEEDED(r.ipc_rc)) {
        r.ret = out.ret;
        r.bsd_errno = out.bsd_errno;
    }
    return r;
}

BsdCallResult ForwardBsdClient::PollSingle(s32 fd, s16 events, s32 timeout_ms, s16& out_revents) {
    BsdCallResult r{};
    BsdPollFd pfd_in  = { fd, events, 0 };
    BsdPollFd pfd_out = { fd, events, 0 };
    struct {
        u32 nfds;
        s32 timeout;
    } in = { 1, timeout_ms };
    struct {
        s32 ret;
        u32 bsd_errno;
    } out = { -1, 0 };

    r.ipc_rc = serviceDispatchInOut(&m_srv, 6, in, out,
        .buffer_attrs = {
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_In,
            SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out,
        },
        .buffers = {
            { &pfd_in, sizeof(pfd_in) },
            { &pfd_out, sizeof(pfd_out) },
        }
    );
    if (R_SUCCEEDED(r.ipc_rc)) {
        r.ret = out.ret;
        r.bsd_errno = out.bsd_errno;
        out_revents = pfd_out.revents;
    } else {
        out_revents = 0;
    }
    return r;
}

bool ForwardBsdClient::ConnectWithTimeout(s32 fd, const BsdSockAddrIn& addr, u32 timeout_ms, bool was_nonblock, u32& out_errno) {
    out_errno = 0;

    // Ensure non-blocking during connect so we can enforce bounded timeout via Poll
    s32 orig_flags = 0;
    bool restore_flags = false;
    if (!was_nonblock) {
        auto fl = Fcntl(fd, kBsdFGetFl, 0);
        if (fl.Ok()) {
            orig_flags = fl.ret;
            Fcntl(fd, kBsdFSetFl, orig_flags | kBsdONonBlock);
            restore_flags = true;
        }
    }

    auto restore = [&]() {
        if (restore_flags) {
            Fcntl(fd, kBsdFSetFl, orig_flags);
        }
    };

    auto cr = Connect(fd, addr);
    if (cr.Ok()) {
        restore();
        return true;
    }
    if (R_FAILED(cr.ipc_rc) || cr.bsd_errno != kBsdEInProgress) {
        out_errno = R_FAILED(cr.ipc_rc) ? kBsdEConnRefused : cr.bsd_errno;
        restore();
        return false;
    }

    s16 revents = 0;
    auto pr = PollSingle(fd, POLLOUT, static_cast<s32>(timeout_ms), revents);
    if (!pr.Ok() || pr.ret == 0) {
        out_errno = (pr.Ok() && pr.ret == 0) ? kBsdETimedOut : (R_FAILED(pr.ipc_rc) ? kBsdEConnRefused : pr.bsd_errno);
        restore();
        return false;
    }

    // Check SO_ERROR via Cmd 17 GetSockOpt
    struct {
        s32 fd;
        s32 level;
        s32 optname;
    } gso_in = { fd, SOL_SOCKET, SO_ERROR };
    struct {
        s32 ret;
        u32 bsd_errno;
        u32 optlen;
    } gso_out = { -1, 0, 0 };
    s32 so_err = 0;
    Result rc = serviceDispatchInOut(&m_srv, 17, gso_in, gso_out,
        .buffer_attrs = { SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out },
        .buffers = { { &so_err, sizeof(so_err) } }
    );
    restore();

    if (R_FAILED(rc) || gso_out.ret < 0) {
        out_errno = kBsdEConnRefused;
        return false;
    }
    if (so_err != 0) {
        out_errno = static_cast<u32>(so_err);
        return false;
    }
    if (revents & (POLLERR | POLLHUP | POLLNVAL)) {
        out_errno = kBsdEConnRefused;
        return false;
    }
    return true;
}

bool ForwardBsdClient::SendAllWithTimeout(s32 fd, const u8* buf, size_t len, u32 timeout_ms, u32& out_errno) {
    out_errno = 0;
    size_t sent = 0;
    u64 deadline_ns = armTicksToNs(armGetSystemTick()) + static_cast<u64>(timeout_ms) * 1000000ULL;

    while (sent < len) {
        auto sr = Send(fd, buf + sent, len - sent, MSG_DONTWAIT);
        if (sr.Ok()) {
            if (sr.ret == 0) {
                out_errno = kBsdEConnReset;
                return false;
            }
            sent += static_cast<size_t>(sr.ret);
            continue;
        }
        if (R_SUCCEEDED(sr.ipc_rc) && sr.bsd_errno == kBsdEAgain) {
            u64 now_ns = armTicksToNs(armGetSystemTick());
            if (now_ns >= deadline_ns) {
                out_errno = kBsdETimedOut;
                return false;
            }
            s32 rem_ms = static_cast<s32>((deadline_ns - now_ns) / 1000000ULL);
            if (rem_ms < 1) rem_ms = 1;
            s16 revents = 0;
            auto pr = PollSingle(fd, POLLOUT, rem_ms, revents);
            if (!pr.Ok() || pr.ret == 0 || (revents & (POLLERR | POLLHUP))) {
                out_errno = (pr.Ok() && pr.ret == 0) ? kBsdETimedOut : kBsdEConnReset;
                return false;
            }
            continue;
        }
        out_errno = R_FAILED(sr.ipc_rc) ? kBsdEConnReset : sr.bsd_errno;
        return false;
    }
    return true;
}

bool ForwardBsdClient::RecvExactWithTimeout(s32 fd, u8* buf, size_t len, u32 timeout_ms, u32& out_errno) {
    out_errno = 0;
    size_t got = 0;
    u64 deadline_ns = armTicksToNs(armGetSystemTick()) + static_cast<u64>(timeout_ms) * 1000000ULL;

    while (got < len) {
        auto rr = Recv(fd, buf + got, len - got, MSG_DONTWAIT);
        if (rr.Ok()) {
            if (rr.ret == 0) {
                out_errno = kBsdEConnReset;
                return false;
            }
            got += static_cast<size_t>(rr.ret);
            continue;
        }
        if (R_SUCCEEDED(rr.ipc_rc) && rr.bsd_errno == kBsdEAgain) {
            u64 now_ns = armTicksToNs(armGetSystemTick());
            if (now_ns >= deadline_ns) {
                out_errno = kBsdETimedOut;
                return false;
            }
            s32 rem_ms = static_cast<s32>((deadline_ns - now_ns) / 1000000ULL);
            if (rem_ms < 1) rem_ms = 1;
            s16 revents = 0;
            auto pr = PollSingle(fd, POLLIN, rem_ms, revents);
            if (!pr.Ok() || pr.ret == 0 || (revents & (POLLERR | POLLNVAL))) {
                out_errno = (pr.Ok() && pr.ret == 0) ? kBsdETimedOut : kBsdEConnReset;
                return false;
            }
            continue;
        }
        out_errno = R_FAILED(rr.ipc_rc) ? kBsdEConnReset : rr.bsd_errno;
        return false;
    }
    return true;
}

} // namespace nxproxy
