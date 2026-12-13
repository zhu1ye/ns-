#include "bsd_mitm.hpp"
#include "forward_ops.hpp"
#include "ipc_helpers.hpp"
#include "log.hpp"
#include "net_utils.hpp"
#include "proxy_socks5.hpp"
#include "proxy_ss.hpp"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>

namespace nxproxy {

namespace {

constexpr const char* kTargetServiceName = "bsd:u";
constexpr size_t kMaxConcurrentSessions  = 16;
constexpr size_t kMaxTrackedSockets      = 64;
constexpr size_t kSessionStackSize       = 0x8000;  // 32 KB per active session worker
constexpr size_t kManagerStackSize       = 0x6000;  // 24 KB for accept/query loop
constexpr size_t kUdpScratchSize         = 4096;
constexpr size_t kForwardScratchSize     = 4096;

// Horizon OS bsd:u IPC command IDs
enum BsdCmd : u32 {
    BsdCmd_RegisterClient     = 0,
    BsdCmd_StartMonitoring    = 1,
    BsdCmd_Socket             = 2,
    BsdCmd_SocketExempt       = 3,
    BsdCmd_Poll               = 6,
    BsdCmd_Recv               = 8,
    BsdCmd_RecvFrom           = 9,
    BsdCmd_Send               = 10,
    BsdCmd_SendTo             = 11,
    BsdCmd_Bind               = 13,
    BsdCmd_Connect            = 14,
    BsdCmd_GetPeerName        = 15,
    BsdCmd_Fcntl              = 20,
    BsdCmd_ShutdownAllSockets = 23,
    BsdCmd_Write              = 24,
    BsdCmd_Read               = 25,
    BsdCmd_Close              = 26,
    BsdCmd_DuplicateSocket    = 27,
};

struct BsdPollFd {
    s32 fd;
    s16 events;
    s16 revents;
};

struct SocketEntry {
    bool in_use            = false;
    s32  fd                = -1;
    u32  domain            = 0;
    u32  sock_type         = 0;
    bool non_blocking      = false;

    bool          is_proxied_tcp = false;
    ProxyProtocol tcp_protocol   = ProxyProtocol::Socks5;
    BsdSockAddrIn virtual_peer{};
    ss::TcpTunnel* ss_tcp        = nullptr;

    bool                   udp_connected      = false;
    BsdSockAddrIn          udp_connected_peer{};
    bool                   udp_proxy_attached = false;
    ProxyProtocol          udp_protocol       = ProxyProtocol::Socks5;
    ProxyProfile           udp_profile{};
    u32                    udp_server_ip_be   = 0;
    socks5::UdpAssociation* socks5_udp        = nullptr;

    void ClearProxyState() {
        is_proxied_tcp = false;
        udp_connected = false;
        udp_proxy_attached = false;
        if (ss_tcp) {
            delete ss_tcp;
            ss_tcp = nullptr;
        }
        if (socks5_udp) {
            delete socks5_udp;
            socks5_udp = nullptr;
        }
    }

    void Reset() {
        ClearProxyState();
        in_use = false;
        fd = -1;
        domain = 0;
        sock_type = 0;
        non_blocking = false;
    }
};

class BsdMitmSession {
public:
    BsdMitmSession(Handle client_handle, Handle forward_handle, const MitmProcessInfo& info)
        : m_client(client_handle), m_fwd(forward_handle), m_info(info) {}

    ~BsdMitmSession() {
        ClearAllSockets();
        if (m_client != INVALID_HANDLE) svcCloseHandle(m_client);
        if (m_fwd.GetHandle() != INVALID_HANDLE) svcCloseHandle(m_fwd.GetHandle());
    }

    void RunLoop() {
        LOG_INFO("MITM", "Session start pid=%llu tid=%016llX",
                 static_cast<unsigned long long>(m_info.process_id),
                 static_cast<unsigned long long>(m_info.program_id));

        while (true) {
            // Always load server-side pointer buffer into TLS before receiving any client message
            ipc::PrepareReceivePointerBuffer(m_pointer_buf, sizeof(m_pointer_buf));

            s32 index = 0;
            Result rc = svcReplyAndReceive(&index, &m_client, 1, INVALID_HANDLE, UINT64_MAX);
            if (R_FAILED(rc)) {
                break;
            }

            ipc::ParsedRequest req{};
            if (!ipc::ParseIncomingTlsRequest(req)) {
                ipc::WriteCmifReplyToTls(MAKERESULT(Module_Libnx, LibnxError_BadInput), nullptr, 0);
            } else if (req.is_close) {
                break;
            } else if (req.is_cmif_control) {
                ipc::HandleCmifControlInTls(req);
            } else if (req.is_cmif_request) {
                DispatchCommand(req);
            } else {
                ipc::WriteCmifReplyToTls(MAKERESULT(Module_Libnx, LibnxError_BadInput), nullptr, 0);
            }

            // Reply immediately (timeout = 0, wait_count = 0), then loop to reload pointer buffer
            s32 dummy = 0;
            Result send_rc = svcReplyAndReceive(&dummy, &m_client, 0, m_client, 0);
            if (R_FAILED(send_rc) && send_rc != KERNELRESULT(TimedOut)) {
                break;
            }
        }

        LOG_VERBOSE("MITM", "Session ended pid=%llu tid=%016llX",
                    static_cast<unsigned long long>(m_info.process_id),
                    static_cast<unsigned long long>(m_info.program_id));
    }

private:
    SocketEntry* FindSocket(s32 fd) {
        if (fd < 0) return nullptr;
        for (size_t i = 0; i < kMaxTrackedSockets; ++i) {
            if (m_sockets[i].in_use && m_sockets[i].fd == fd) {
                return &m_sockets[i];
            }
        }
        return nullptr;
    }

    SocketEntry* TrackSocket(s32 fd, u32 domain, u32 type, bool non_blocking) {
        if (fd < 0) return nullptr;
        if (SocketEntry* existing = FindSocket(fd)) {
            existing->Reset();
            existing->in_use       = true;
            existing->fd           = fd;
            existing->domain       = domain;
            existing->sock_type    = type;
            existing->non_blocking = non_blocking;
            return existing;
        }
        for (size_t i = 0; i < kMaxTrackedSockets; ++i) {
            if (!m_sockets[i].in_use) {
                m_sockets[i].Reset();
                m_sockets[i].in_use       = true;
                m_sockets[i].fd           = fd;
                m_sockets[i].domain       = domain;
                m_sockets[i].sock_type    = type;
                m_sockets[i].non_blocking = non_blocking;
                return &m_sockets[i];
            }
        }
        return nullptr;
    }

    void UntrackSocket(s32 fd) {
        if (SocketEntry* e = FindSocket(fd)) {
            e->Reset();
        }
    }

    void ClearAllSockets() {
        for (size_t i = 0; i < kMaxTrackedSockets; ++i) {
            if (m_sockets[i].in_use) {
                m_sockets[i].Reset();
            }
        }
    }

    // Helper: write data to an AutoSelect 0x22 output slice (either mapped B buffer or C RecvList via reply X static)
    void StageOutSlice(const ipc::BufferSlice& slice,
                       const void* src,
                       size_t len,
                       u8* staging_buf,
                       size_t& staging_used,
                       size_t staging_cap,
                       ipc::OutStaticSlot* out_statics,
                       u32& out_static_cnt) {
        if (slice.size == 0 || len == 0) return;
        size_t to_copy = (len < slice.size) ? len : slice.size;
        if (!slice.is_static_or_c && slice.ptr != nullptr) {
            std::memcpy(slice.ptr, src, to_copy);
        } else if (slice.is_static_or_c && staging_used + to_copy <= staging_cap && out_static_cnt < 8) {
            u8* dst = staging_buf + staging_used;
            std::memcpy(dst, src, to_copy);
            staging_used += to_copy;
            out_statics[out_static_cnt++] = ipc::OutStaticSlot{ dst, to_copy, slice.slot_index };
        }
    }

    // Reads ret (i32) from the CmifOutHeader currently sitting in TLS after a forwarded call
    bool PeekForwardedRet(s32& out_ret) {
        u8* tls = static_cast<u8*>(armGetTls());
        HipcParsedRequest resp = hipcParseRequest(tls);
        uintptr_t rptr = reinterpret_cast<uintptr_t>(resp.data.data_words);
        uintptr_t aligned = (rptr + 15u) & ~static_cast<uintptr_t>(15u);
        size_t pad = aligned - rptr;
        size_t total = resp.meta.num_data_words * sizeof(u32);
        if (total < pad + sizeof(CmifOutHeader) + sizeof(s32)) return false;
        const auto* ohdr = reinterpret_cast<const CmifOutHeader*>(aligned);
        if (R_FAILED(ohdr->result)) return false;
        std::memcpy(&out_ret, reinterpret_cast<const u8*>(aligned + sizeof(CmifOutHeader)), sizeof(s32));
        return true;
    }

    bool EnsureUdpProxyAttached(SocketEntry* entry,
                                const ProxyConfig& cfg,
                                const ProxyProfile& prof,
                                u32 proxy_ip_be) {
        // Re-associate if profile changed, or SOCKS5 TCP control channel died/timed out
        bool profile_changed =
            !entry->udp_proxy_attached ||
            entry->udp_protocol != prof.type ||
            entry->udp_server_ip_be != proxy_ip_be ||
            entry->udp_profile.port != prof.port ||
            std::strcmp(entry->udp_profile.name, prof.name) != 0;

        if (!profile_changed && prof.type == ProxyProtocol::Socks5) {
            if (!entry->socks5_udp || !entry->socks5_udp->CheckControlAlive()) {
                profile_changed = true;
            } else {
                u64 now_ns = armTicksToNs(armGetSystemTick());
                u64 idle_sec = (now_ns - entry->socks5_udp->GetLastActivityNs()) / 1000000000ULL;
                if (idle_sec > cfg.udp_session_timeout_sec) {
                    profile_changed = true;
                }
            }
        }

        if (!profile_changed) {
            if (entry->socks5_udp) entry->socks5_udp->TouchActivity();
            return true;
        }

        // Clean old UDP association before opening new one
        if (entry->socks5_udp) {
            delete entry->socks5_udp;
            entry->socks5_udp = nullptr;
        }
        entry->udp_proxy_attached = false;

        if (prof.type == ProxyProtocol::Socks5) {
            auto* assoc = new socks5::UdpAssociation();
            if (!assoc || !assoc->Open(proxy_ip_be, prof.port, prof, cfg.connect_timeout_ms)) {
                delete assoc;
                ConfigManager::Instance().Stats().errors.fetch_add(1, std::memory_order_relaxed);
                return false;
            }
            entry->socks5_udp = assoc;
        }

        entry->udp_protocol       = prof.type;
        entry->udp_profile        = prof;
        entry->udp_server_ip_be   = proxy_ip_be;
        entry->udp_proxy_attached = true;
        return true;
    }

    void ReplyRetErrno(s32 ret, u32 bsd_errno,
                       const ipc::OutStaticSlot* statics = nullptr,
                       u32 static_cnt = 0) {
        struct {
            s32 ret;
            u32 bsd_errno;
        } out = { ret, bsd_errno };
        ipc::WriteCmifReplyToTls(0, &out, sizeof(out), statics, static_cnt);
    }

    void ReplyRetErrnoAddrLen(s32 ret, u32 bsd_errno, u32 addrlen,
                              const ipc::OutStaticSlot* statics = nullptr,
                              u32 static_cnt = 0) {
        struct {
            s32 ret;
            u32 bsd_errno;
            u32 addrlen;
        } out = { ret, bsd_errno, addrlen };
        ipc::WriteCmifReplyToTls(0, &out, sizeof(out), statics, static_cnt);
    }

    void DispatchCommand(const ipc::ParsedRequest& req) {
        switch (req.cmd_id) {
            case BsdCmd_Socket:
            case BsdCmd_SocketExempt:
                HandleSocket(req);
                return;
            case BsdCmd_Close:
                HandleClose(req);
                return;
            case BsdCmd_ShutdownAllSockets:
                ClearAllSockets();
                ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
                return;
            case BsdCmd_DuplicateSocket:
                HandleDuplicateSocket(req);
                return;
            case BsdCmd_Fcntl:
                HandleFcntl(req);
                return;
            case BsdCmd_Connect:
                HandleConnect(req);
                return;
            case BsdCmd_GetPeerName:
                HandleGetPeerName(req);
                return;
            case BsdCmd_SendTo:
                HandleSendTo(req);
                return;
            case BsdCmd_RecvFrom:
                HandleRecvFrom(req);
                return;
            case BsdCmd_Send:
            case BsdCmd_Write:
                HandleSendOrWrite(req, req.cmd_id == BsdCmd_Send);
                return;
            case BsdCmd_Recv:
            case BsdCmd_Read:
                HandleRecvOrRead(req, req.cmd_id == BsdCmd_Recv);
                return;
            case BsdCmd_Poll:
                HandlePoll(req);
                return;
            default:
                // Transparently forward RegisterClient, StartMonitoring, Bind, Select,
                // GetSockName, GetSockOpt, SetSockOpt, Ioctl, Shutdown, and any newer HOS commands!
                ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
                return;
        }
    }

    void HandleSocket(const ipc::ParsedRequest& req) {
        u32 domain = 0, type = 0, protocol = 0;
        if (req.raw_size >= 12) {
            std::memcpy(&domain, req.raw_data + 0, 4);
            std::memcpy(&type, req.raw_data + 4, 4);
            std::memcpy(&protocol, req.raw_data + 8, 4);
        }
        ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
        s32 new_fd = -1;
        if (PeekForwardedRet(new_fd) && new_fd >= 0) {
            bool nonblock = (type & SOCK_NONBLOCK) != 0;
            TrackSocket(new_fd, domain, type & kSockTypeMask, nonblock);
        }
    }

    void HandleClose(const ipc::ParsedRequest& req) {
        if (req.raw_size >= 4) {
            s32 fd = -1;
            std::memcpy(&fd, req.raw_data, 4);
            UntrackSocket(fd);
        }
        ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
    }

    void HandleDuplicateSocket(const ipc::ParsedRequest& req) {
        s32 orig_fd = -1;
        if (req.raw_size >= 4) std::memcpy(&orig_fd, req.raw_data, 4);
        SocketEntry* orig = FindSocket(orig_fd);
        u32 dom = orig ? orig->domain : 0;
        u32 st  = orig ? orig->sock_type : 0;
        bool nb = orig ? orig->non_blocking : false;

        ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
        s32 dup_fd = -1;
        if (orig && PeekForwardedRet(dup_fd) && dup_fd >= 0) {
            TrackSocket(dup_fd, dom, st, nb);
        }
    }

    void HandleFcntl(const ipc::ParsedRequest& req) {
        if (req.raw_size >= 12) {
            s32 fd = -1, cmd = 0, arg = 0;
            std::memcpy(&fd, req.raw_data + 0, 4);
            std::memcpy(&cmd, req.raw_data + 4, 4);
            std::memcpy(&arg, req.raw_data + 8, 4);
            if (cmd == kBsdFSetFl) {
                if (SocketEntry* e = FindSocket(fd)) {
                    e->non_blocking = (arg & kBsdONonBlock) != 0;
                }
            }
        }
        ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
    }

    void HandleConnect(const ipc::ParsedRequest& req) {
        if (req.raw_size < 4) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }
        s32 fd = -1;
        std::memcpy(&fd, req.raw_data, 4);
        SocketEntry* entry = FindSocket(fd);
        ipc::BufferSlice addr_buf = req.GetAutoSelectIn(0);

        ProxyConfig cfg = ConfigManager::Instance().GetSnapshot();
        if (!cfg.enabled || !entry || entry->domain != kAfInet ||
            !addr_buf.ptr || addr_buf.size < sizeof(BsdSockAddrIn)) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        BsdSockAddrIn dst{};
        std::memcpy(&dst, addr_buf.ptr, sizeof(dst));
        if (dst.sin_family != kAfInet) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        ProxyProfile prof{};
        if (!ConfigManager::Instance().GetActiveProfile(prof)) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        u32 proxy_ip_be = 0;
        if (!ResolveProxyHostIpv4(prof.name, prof.host, prof.cached_ip_be, prof.resolved_ns, proxy_ip_be)) {
            ConfigManager::Instance().Stats().errors.fetch_add(1, std::memory_order_relaxed);
            ReplyRetErrno(-1, kBsdEConnRefused);
            return;
        }

        if (ShouldBypassIpv4(dst.sin_addr, proxy_ip_be, cfg.bypass_lan)) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        // TCP Connect via active proxy
        if (entry->sock_type == kSockStream) {
            u32 err = 0;
            bool ok = false;
            if (prof.type == ProxyProtocol::Socks5) {
                ok = socks5::TcpConnect(m_fwd, fd, proxy_ip_be, prof.port, prof,
                                        dst.sin_addr, dst.sin_port,
                                        cfg.connect_timeout_ms, entry->non_blocking, err);
            } else {
                entry->ClearProxyState();
                entry->ss_tcp = new ss::TcpTunnel();
                if (entry->ss_tcp) {
                    ok = entry->ss_tcp->Connect(m_fwd, fd, proxy_ip_be, prof.port, prof,
                                                dst.sin_addr, dst.sin_port,
                                                cfg.connect_timeout_ms, entry->non_blocking, err);
                    if (!ok) {
                        delete entry->ss_tcp;
                        entry->ss_tcp = nullptr;
                    }
                } else {
                    err = kBsdEConnRefused;
                }
            }

            if (ok) {
                entry->is_proxied_tcp = true;
                entry->tcp_protocol   = prof.type;
                entry->virtual_peer   = dst;
                ConfigManager::Instance().Stats().tcp_connections.fetch_add(1, std::memory_order_relaxed);
                char dst_str[20];
                FormatIpv4Be(dst.sin_addr, dst_str, sizeof(dst_str));
                LOG_VERBOSE("TCP", "Proxied fd=%d -> %s:%u via %s",
                            fd, dst_str, NetToHost16(dst.sin_port), prof.name);
                ReplyRetErrno(0, 0);
            } else {
                ConfigManager::Instance().Stats().errors.fetch_add(1, std::memory_order_relaxed);
                LOG_INFO("TCP", "Proxy connect failed fd=%d via %s (errno=%u)", fd, prof.name, err);
                ReplyRetErrno(-1, err ? err : kBsdEConnRefused);
            }
            return;
        }

        // Connected UDP socket: keep real fd unconnected so Send/Recv can relay via proxy_addr
        if (entry->sock_type == kSockDgram && cfg.udp_enabled) {
            if (!EnsureUdpProxyAttached(entry, cfg, prof, proxy_ip_be)) {
                ReplyRetErrno(-1, kBsdEConnRefused);
                return;
            }
            entry->udp_connected      = true;
            entry->udp_connected_peer = dst;
            entry->virtual_peer       = dst;
            ReplyRetErrno(0, 0);
            return;
        }

        ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
    }

    void HandleGetPeerName(const ipc::ParsedRequest& req) {
        if (req.raw_size >= 4) {
            s32 fd = -1;
            std::memcpy(&fd, req.raw_data, 4);
            SocketEntry* entry = FindSocket(fd);
            if (entry && (entry->is_proxied_tcp || entry->udp_connected)) {
                ipc::BufferSlice out_addr = req.GetAutoSelectOut(0);
                ipc::OutStaticSlot statics[2] = {};
                u32 static_cnt = 0;
                size_t staging_used = 0;
                StageOutSlice(out_addr, &entry->virtual_peer, sizeof(BsdSockAddrIn),
                              m_fwd_scratch, staging_used, sizeof(m_fwd_scratch),
                              statics, static_cnt);
                ReplyRetErrnoAddrLen(0, 0, sizeof(BsdSockAddrIn), statics, static_cnt);
                return;
            }
        }
        ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
    }

    void HandleSendTo(const ipc::ParsedRequest& req) {
        if (req.raw_size < 8) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }
        s32 fd = -1;
        u32 flags = 0;
        std::memcpy(&fd, req.raw_data + 0, 4);
        std::memcpy(&flags, req.raw_data + 4, 4);

        SocketEntry* entry = FindSocket(fd);
        ProxyConfig cfg = ConfigManager::Instance().GetSnapshot();
        if (!cfg.enabled || !cfg.udp_enabled || !entry ||
            entry->domain != kAfInet || entry->sock_type != kSockDgram) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        ipc::BufferSlice data_buf = req.GetAutoSelectIn(0);
        ipc::BufferSlice addr_buf = req.GetAutoSelectIn(1);

        BsdSockAddrIn dst{};
        if (addr_buf.ptr && addr_buf.size >= sizeof(BsdSockAddrIn)) {
            std::memcpy(&dst, addr_buf.ptr, sizeof(dst));
        } else if (entry->udp_connected) {
            dst = entry->udp_connected_peer;
        } else {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        if (dst.sin_family != kAfInet) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        ProxyProfile prof{};
        if (!ConfigManager::Instance().GetActiveProfile(prof)) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        u32 proxy_ip_be = 0;
        if (!ResolveProxyHostIpv4(prof.name, prof.host, prof.cached_ip_be, prof.resolved_ns, proxy_ip_be)) {
            ConfigManager::Instance().Stats().errors.fetch_add(1, std::memory_order_relaxed);
            ReplyRetErrno(-1, kBsdEConnRefused);
            return;
        }

        if (ShouldBypassIpv4(dst.sin_addr, proxy_ip_be, cfg.bypass_lan)) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        if (!EnsureUdpProxyAttached(entry, cfg, prof, proxy_ip_be)) {
            ReplyRetErrno(-1, kBsdEConnRefused);
            return;
        }

        SendProxiedUdpDatagram(entry, fd,
                               static_cast<const u8*>(data_buf.ptr), data_buf.size,
                               flags, dst.sin_addr, dst.sin_port);
    }

    void SendProxiedUdpDatagram(SocketEntry* entry, s32 fd,
                                const u8* payload, size_t payload_len,
                                u32 flags, u32 dst_ip_be, u16 dst_port_be) {
        size_t wrapped_len = 0;
        BsdSockAddrIn relay_addr{};

        if (entry->udp_protocol == ProxyProtocol::Socks5) {
            if (!entry->socks5_udp || !entry->socks5_udp->IsActive()) {
                ReplyRetErrno(-1, kBsdENotConn);
                return;
            }
            wrapped_len = socks5::WrapUdpDatagram(dst_ip_be, dst_port_be,
                                                  payload, payload_len,
                                                  m_udp_tx_buf, sizeof(m_udp_tx_buf));
            relay_addr = entry->socks5_udp->GetRelayAddr();
        } else {
            wrapped_len = ss::WrapUdpPacket(entry->udp_profile, dst_ip_be, dst_port_be,
                                            payload, payload_len,
                                            m_udp_tx_buf, sizeof(m_udp_tx_buf));
            relay_addr = MakeBsdSockAddrIn(entry->udp_server_ip_be, HostToNet16(entry->udp_profile.port));
        }

        if (wrapped_len == 0) {
            ReplyRetErrno(-1, kBsdEInval);
            return;
        }

        auto sr = m_fwd.SendTo(fd, m_udp_tx_buf, wrapped_len, flags, relay_addr);
        if (sr.Ok()) {
            ConfigManager::Instance().Stats().udp_tx_packets.fetch_add(1, std::memory_order_relaxed);
            ReplyRetErrno(static_cast<s32>(payload_len), 0);
        } else {
            ReplyRetErrno(-1, R_FAILED(sr.ipc_rc) ? kBsdEConnReset : sr.bsd_errno);
        }
    }

    void HandleRecvFrom(const ipc::ParsedRequest& req) {
        if (req.raw_size < 8) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }
        s32 fd = -1;
        u32 flags = 0;
        std::memcpy(&fd, req.raw_data + 0, 4);
        std::memcpy(&flags, req.raw_data + 4, 4);

        SocketEntry* entry = FindSocket(fd);
        if (!entry || entry->sock_type != kSockDgram || !entry->udp_proxy_attached) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        ipc::BufferSlice out_data = req.GetAutoSelectOut(0);
        ipc::BufferSlice out_addr = req.GetAutoSelectOut(1);

        BsdSockAddrIn raw_src{};
        u32 raw_addrlen = 0;
        auto rr = m_fwd.RecvFrom(fd, m_udp_rx_buf, sizeof(m_udp_rx_buf), flags, raw_src, raw_addrlen);
        if (!rr.Ok()) {
            ReplyRetErrnoAddrLen(rr.ret, R_FAILED(rr.ipc_rc) ? kBsdEConnReset : rr.bsd_errno, 0);
            return;
        }

        size_t rx_len = static_cast<size_t>(rr.ret);
        const u8* deliver_ptr = m_udp_rx_buf;
        size_t deliver_len = rx_len;
        BsdSockAddrIn deliver_src = raw_src;
        u32 deliver_addrlen = raw_addrlen;

        bool from_proxy = false;
        if (entry->udp_protocol == ProxyProtocol::Socks5 && entry->socks5_udp && entry->socks5_udp->IsActive()) {
            from_proxy = (raw_src.sin_addr == entry->socks5_udp->GetRelayIpBe() &&
                          raw_src.sin_port == entry->socks5_udp->GetRelayPortBe());
            if (from_proxy) {
                u32 orig_ip = 0;
                u16 orig_port = 0;
                const u8* payload = nullptr;
                size_t payload_len = 0;
                if (socks5::UnwrapUdpDatagram(m_udp_rx_buf, rx_len, orig_ip, orig_port, payload, payload_len)) {
                    deliver_ptr     = payload;
                    deliver_len     = payload_len;
                    deliver_src     = MakeBsdSockAddrIn(orig_ip, orig_port);
                    deliver_addrlen = sizeof(BsdSockAddrIn);
                    entry->socks5_udp->TouchActivity();
                    ConfigManager::Instance().Stats().udp_rx_packets.fetch_add(1, std::memory_order_relaxed);
                } else {
                    // Malformed or IPv6 relay packet -> tell caller EAGAIN instead of corrupting game state
                    ReplyRetErrnoAddrLen(-1, kBsdEAgain, 0);
                    return;
                }
            }
        } else if (entry->udp_protocol == ProxyProtocol::Shadowsocks) {
            from_proxy = (raw_src.sin_addr == entry->udp_server_ip_be &&
                          raw_src.sin_port == HostToNet16(entry->udp_profile.port));
            if (from_proxy) {
                u32 orig_ip = 0;
                u16 orig_port = 0;
                size_t payload_len = 0;
                if (ss::UnwrapUdpPacket(entry->udp_profile, m_udp_rx_buf, rx_len,
                                        orig_ip, orig_port,
                                        m_udp_tx_buf, sizeof(m_udp_tx_buf), payload_len)) {
                    deliver_ptr     = m_udp_tx_buf;
                    deliver_len     = payload_len;
                    deliver_src     = MakeBsdSockAddrIn(orig_ip, orig_port);
                    deliver_addrlen = sizeof(BsdSockAddrIn);
                    ConfigManager::Instance().Stats().udp_rx_packets.fetch_add(1, std::memory_order_relaxed);
                } else {
                    ReplyRetErrnoAddrLen(-1, kBsdEAgain, 0);
                    return;
                }
            }
        }

        size_t copied = (deliver_len < out_data.size) ? deliver_len : out_data.size;
        ipc::OutStaticSlot statics[4] = {};
        u32 static_cnt = 0;
        size_t staging_used = 0;

        StageOutSlice(out_data, deliver_ptr, copied,
                      m_fwd_scratch, staging_used, sizeof(m_fwd_scratch),
                      statics, static_cnt);
        StageOutSlice(out_addr, &deliver_src, sizeof(BsdSockAddrIn),
                      m_fwd_scratch, staging_used, sizeof(m_fwd_scratch),
                      statics, static_cnt);

        ReplyRetErrnoAddrLen(static_cast<s32>(copied), 0, deliver_addrlen, statics, static_cnt);
    }

    void HandleSendOrWrite(const ipc::ParsedRequest& req, bool has_flags) {
        size_t min_raw = has_flags ? 8 : 4;
        if (req.raw_size < min_raw) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }
        s32 fd = -1;
        u32 flags = 0;
        std::memcpy(&fd, req.raw_data, 4);
        if (has_flags) std::memcpy(&flags, req.raw_data + 4, 4);

        SocketEntry* entry = FindSocket(fd);
        if (!entry) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        ipc::BufferSlice in_buf = req.GetAutoSelectIn(0);

        // Shadowsocks AEAD TCP send
        if (entry->is_proxied_tcp && entry->tcp_protocol == ProxyProtocol::Shadowsocks && entry->ss_tcp) {
            u32 err = 0;
            s32 sent = entry->ss_tcp->SendEncrypted(m_fwd, fd,
                                                    static_cast<const u8*>(in_buf.ptr), in_buf.size,
                                                    flags, err);
            if (sent > 0) {
                ConfigManager::Instance().Stats().tcp_tx_bytes.fetch_add(static_cast<u64>(sent), std::memory_order_relaxed);
            }
            ReplyRetErrno(sent, err);
            return;
        }

        // Connected UDP Send -> relay through attached UDP proxy
        if (entry->sock_type == kSockDgram && entry->udp_connected && entry->udp_proxy_attached) {
            SendProxiedUdpDatagram(entry, fd,
                                   static_cast<const u8*>(in_buf.ptr), in_buf.size,
                                   flags,
                                   entry->udp_connected_peer.sin_addr,
                                   entry->udp_connected_peer.sin_port);
            return;
        }

        // SOCKS5 TCP or direct socket: zero-copy native forward
        ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
        if (entry->is_proxied_tcp) {
            s32 sent = 0;
            if (PeekForwardedRet(sent) && sent > 0) {
                ConfigManager::Instance().Stats().tcp_tx_bytes.fetch_add(static_cast<u64>(sent), std::memory_order_relaxed);
            }
        }
    }

    void HandleRecvOrRead(const ipc::ParsedRequest& req, bool has_flags) {
        size_t min_raw = has_flags ? 8 : 4;
        if (req.raw_size < min_raw) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }
        s32 fd = -1;
        u32 flags = 0;
        std::memcpy(&fd, req.raw_data, 4);
        if (has_flags) std::memcpy(&flags, req.raw_data + 4, 4);

        SocketEntry* entry = FindSocket(fd);
        if (!entry) {
            ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
            return;
        }

        ipc::BufferSlice out_buf = req.GetAutoSelectOut(0);

        // Shadowsocks AEAD TCP recv
        if (entry->is_proxied_tcp && entry->tcp_protocol == ProxyProtocol::Shadowsocks && entry->ss_tcp) {
            u32 effective_flags = flags | (entry->non_blocking ? MSG_DONTWAIT : 0);
            u32 err = 0;
            u8* dst = nullptr;
            bool need_stage = false;
            size_t cap = out_buf.size;

            if (!out_buf.is_static_or_c && out_buf.ptr != nullptr) {
                dst = static_cast<u8*>(out_buf.ptr);
            } else {
                need_stage = true;
                if (cap > sizeof(m_fwd_scratch)) cap = sizeof(m_fwd_scratch);
                dst = m_fwd_scratch;
            }

            s32 got = entry->ss_tcp->RecvDecrypted(m_fwd, fd, dst, cap, effective_flags, err);
            if (got > 0) {
                ConfigManager::Instance().Stats().tcp_rx_bytes.fetch_add(static_cast<u64>(got), std::memory_order_relaxed);
            }
            if (got > 0 && need_stage) {
                ipc::OutStaticSlot slot{ m_fwd_scratch, static_cast<size_t>(got), out_buf.slot_index };
                ReplyRetErrno(got, 0, &slot, 1);
            } else {
                ReplyRetErrno(got, err);
            }
            return;
        }

        // Connected UDP Recv
        if (entry->sock_type == kSockDgram && entry->udp_connected && entry->udp_proxy_attached) {
            BsdSockAddrIn raw_src{};
            u32 raw_addrlen = 0;
            auto rr = m_fwd.RecvFrom(fd, m_udp_rx_buf, sizeof(m_udp_rx_buf), flags, raw_src, raw_addrlen);
            if (!rr.Ok()) {
                ReplyRetErrno(rr.ret, R_FAILED(rr.ipc_rc) ? kBsdEConnReset : rr.bsd_errno);
                return;
            }

            const u8* payload = m_udp_rx_buf;
            size_t payload_len = static_cast<size_t>(rr.ret);
            u32 orig_ip = 0;
            u16 orig_port = 0;

            if (entry->udp_protocol == ProxyProtocol::Socks5) {
                if (!socks5::UnwrapUdpDatagram(m_udp_rx_buf, payload_len, orig_ip, orig_port, payload, payload_len)) {
                    ReplyRetErrno(-1, kBsdEAgain);
                    return;
                }
                if (entry->socks5_udp) entry->socks5_udp->TouchActivity();
            } else {
                if (!ss::UnwrapUdpPacket(entry->udp_profile, m_udp_rx_buf, payload_len,
                                         orig_ip, orig_port,
                                         m_udp_tx_buf, sizeof(m_udp_tx_buf), payload_len)) {
                    ReplyRetErrno(-1, kBsdEAgain);
                    return;
                }
                payload = m_udp_tx_buf;
            }

            ConfigManager::Instance().Stats().udp_rx_packets.fetch_add(1, std::memory_order_relaxed);
            size_t copied = (payload_len < out_buf.size) ? payload_len : out_buf.size;
            ipc::OutStaticSlot statics[2] = {};
            u32 static_cnt = 0;
            size_t staging_used = 0;
            StageOutSlice(out_buf, payload, copied,
                          m_fwd_scratch, staging_used, sizeof(m_fwd_scratch),
                          statics, static_cnt);
            ReplyRetErrno(static_cast<s32>(copied), 0, statics, static_cnt);
            return;
        }

        // SOCKS5 TCP or direct socket: zero-copy native forward
        ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
        if (entry->is_proxied_tcp) {
            s32 got = 0;
            if (PeekForwardedRet(got) && got > 0) {
                ConfigManager::Instance().Stats().tcp_rx_bytes.fetch_add(static_cast<u64>(got), std::memory_order_relaxed);
            }
        }
    }

    void HandlePoll(const ipc::ParsedRequest& req) {
        // Fast path: check if any polled fd is a Shadowsocks TCP socket with already-decrypted bytes ready
        if (req.raw_size >= 8) {
            u32 nfds = 0;
            std::memcpy(&nfds, req.raw_data, 4);
            ipc::BufferSlice in_pfds  = req.GetAutoSelectIn(0);
            ipc::BufferSlice out_pfds = req.GetAutoSelectOut(0);
            if (nfds > 0 && nfds <= 64 && in_pfds.ptr && in_pfds.size >= nfds * sizeof(BsdPollFd)) {
                const auto* pfds = static_cast<const BsdPollFd*>(in_pfds.ptr);
                BsdPollFd ready_out[64];
                s32 ready_count = 0;
                for (u32 i = 0; i < nfds; ++i) {
                    ready_out[i] = pfds[i];
                    ready_out[i].revents = 0;
                    if (pfds[i].events & POLLIN) {
                        SocketEntry* e = FindSocket(pfds[i].fd);
                        if (e && e->ss_tcp && e->ss_tcp->HasBufferedPlaintext()) {
                            ready_out[i].revents |= POLLIN;
                            ++ready_count;
                        }
                    }
                }
                if (ready_count > 0) {
                    ipc::OutStaticSlot statics[2] = {};
                    u32 static_cnt = 0;
                    size_t staging_used = 0;
                    StageOutSlice(out_pfds, ready_out, nfds * sizeof(BsdPollFd),
                                  m_fwd_scratch, staging_used, sizeof(m_fwd_scratch),
                                  statics, static_cnt);
                    ReplyRetErrno(ready_count, 0, statics, static_cnt);
                    return;
                }
            }
        }
        // Native forward handles all SOCKS5 TCP, all UDP sockets, and unbuffered SS sockets seamlessly
        ipc::ForwardParsedRequestToTarget(m_fwd.GetHandle(), req, m_fwd_scratch, sizeof(m_fwd_scratch));
    }

    Handle           m_client = INVALID_HANDLE;
    ForwardBsdClient m_fwd;
    MitmProcessInfo  m_info{};
    SocketEntry      m_sockets[kMaxTrackedSockets]{};

    alignas(16) u8 m_pointer_buf[ipc::kPointerBufSize]{};
    alignas(16) u8 m_fwd_scratch[kForwardScratchSize]{};
    alignas(16) u8 m_udp_tx_buf[kUdpScratchSize]{};
    alignas(16) u8 m_udp_rx_buf[kUdpScratchSize]{};
};

// Bounded worker slot pool (max 16 concurrent bsd:u sessions)
struct WorkerSlot {
    std::atomic<bool> in_use{false};
    bool              join_needed = false;
    Thread            thread{};
    Handle            client_h  = INVALID_HANDLE;
    Handle            forward_h = INVALID_HANDLE;
    MitmProcessInfo   info{};
};

WorkerSlot g_workers[kMaxConcurrentSessions]{};
Thread     g_manager_thread{};
Handle     g_mitm_server_port   = INVALID_HANDLE;
Handle     g_mitm_query_session = INVALID_HANDLE;
std::atomic<bool> g_running{false};

bool ShouldMitmCallback(const MitmProcessInfo& info) {
    return ConfigManager::Instance().ShouldMitmProgram(info.program_id);
}

void SessionWorkerEntry(void* arg) {
    auto* slot = static_cast<WorkerSlot*>(arg);
    auto* session = new BsdMitmSession(slot->client_h, slot->forward_h, slot->info);
    if (session) {
        slot->client_h  = INVALID_HANDLE;
        slot->forward_h = INVALID_HANDLE;
        session->RunLoop();
        delete session;
    } else {
        if (slot->client_h != INVALID_HANDLE) svcCloseHandle(slot->client_h);
        if (slot->forward_h != INVALID_HANDLE) svcCloseHandle(slot->forward_h);
        slot->client_h  = INVALID_HANDLE;
        slot->forward_h = INVALID_HANDLE;
    }
    slot->in_use.store(false, std::memory_order_release);
}

bool SpawnSessionWorker(Handle client_h, Handle forward_h, const MitmProcessInfo& info) {
    for (size_t i = 0; i < kMaxConcurrentSessions; ++i) {
        bool expected = false;
        if (g_workers[i].in_use.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
            if (g_workers[i].join_needed) {
                threadWaitForExit(&g_workers[i].thread);
                threadClose(&g_workers[i].thread);
                g_workers[i].join_needed = false;
            }
            g_workers[i].client_h  = client_h;
            g_workers[i].forward_h = forward_h;
            g_workers[i].info      = info;

            Result rc = threadCreate(&g_workers[i].thread, SessionWorkerEntry, &g_workers[i],
                                     nullptr, kSessionStackSize, 45, 3);
            if (R_FAILED(rc)) {
                g_workers[i].in_use.store(false, std::memory_order_release);
                return false;
            }
            rc = threadStart(&g_workers[i].thread);
            if (R_FAILED(rc)) {
                threadClose(&g_workers[i].thread);
                g_workers[i].in_use.store(false, std::memory_order_release);
                return false;
            }
            g_workers[i].join_needed = true;
            return true;
        }
    }
    LOG_INFO("MITM", "Worker pool full (%zu sessions)!", kMaxConcurrentSessions);
    return false;
}

void ManagerThreadEntry(void* /*arg*/) {
    Handle handles[2] = { g_mitm_server_port, g_mitm_query_session };

    while (g_running.load(std::memory_order_acquire)) {
        s32 idx = -1;
        Result rc = svcWaitSynchronization(&idx, handles, 2, 1000000000ULL); // 1s wakeup check
        if (rc == KERNELRESULT(TimedOut)) {
            continue;
        }
        if (R_FAILED(rc)) {
            LOG_INFO("MITM", "Manager wait failed: 0x%x", rc);
            break;
        }

        if (idx == 0) {
            // New intercepted client connecting to bsd:u
            Handle client_h = INVALID_HANDLE;
            if (R_FAILED(svcAcceptSession(&client_h, g_mitm_server_port))) {
                continue;
            }
            MitmProcessInfo info{};
            Handle forward_h = INVALID_HANDLE;
            Result ack_rc = SmAcknowledgeMitmSession(kTargetServiceName, info, forward_h);
            if (R_FAILED(ack_rc)) {
                LOG_INFO("MITM", "AcknowledgeMitmSession failed: 0x%x", ack_rc);
                svcCloseHandle(client_h);
                continue;
            }
            if (!SpawnSessionWorker(client_h, forward_h, info)) {
                svcCloseHandle(client_h);
                svcCloseHandle(forward_h);
            }
        } else if (idx == 1) {
            // Atmosphère sm: querying ShouldMitm / AssociatePidToMitm on qry_h
            std::memset(armGetTls(), 0, 0x20);
            s32 dummy = 0;
            Result recv_rc = svcReplyAndReceive(&dummy, &g_mitm_query_session, 1, INVALID_HANDLE, 0);
            if (R_SUCCEEDED(recv_rc)) {
                HandleMitmQueryRequest(g_mitm_query_session, ShouldMitmCallback);
            } else if (recv_rc != KERNELRESULT(TimedOut)) {
                LOG_INFO("MITM", "Query recv failed: 0x%x", recv_rc);
            }
        }
    }
}

} // namespace

bool StartBsdMitmServer() {
    Result rc = SmInstallMitm(kTargetServiceName, g_mitm_server_port, g_mitm_query_session);
    if (R_FAILED(rc)) {
        // sm::ResultAlreadyRegistered = Module 21 (Sm), desc 4 -> 0x815 (or 0x415 depending on version)
        if (R_MODULE(rc) == 21) {
            ConfigManager::Instance().Stats().mitm_state.store(
                static_cast<u32>(MitmState::ConflictBsdHooked), std::memory_order_release);
            LOG_INFO("MITM", "CONFLICT: bsd:u is already hooked by another sysmodule (rc=0x%x)!", rc);
        } else {
            ConfigManager::Instance().Stats().mitm_state.store(
                static_cast<u32>(MitmState::InstallFailed), std::memory_order_release);
            LOG_INFO("MITM", "Failed to install bsd:u MITM (rc=0x%x)", rc);
        }
        return false;
    }

    g_running.store(true, std::memory_order_release);
    Result trc = threadCreate(&g_manager_thread, ManagerThreadEntry, nullptr,
                              nullptr, kManagerStackSize, 43, 3);
    if (R_FAILED(trc) || R_FAILED(threadStart(&g_manager_thread))) {
        g_running.store(false, std::memory_order_release);
        SmUninstallMitm(kTargetServiceName);
        svcCloseHandle(g_mitm_server_port);
        svcCloseHandle(g_mitm_query_session);
        g_mitm_server_port = g_mitm_query_session = INVALID_HANDLE;
        ConfigManager::Instance().Stats().mitm_state.store(
            static_cast<u32>(MitmState::InstallFailed), std::memory_order_release);
        return false;
    }

    ConfigManager::Instance().Stats().mitm_state.store(
        static_cast<u32>(MitmState::Active), std::memory_order_release);
    LOG_INFO("MITM", "bsd:u MITM installed and active! Ready for Nextendo TCP+UDP proxying.");
    return true;
}

void StopBsdMitmServer() {
    if (!g_running.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    threadWaitForExit(&g_manager_thread);
    threadClose(&g_manager_thread);

    for (size_t i = 0; i < kMaxConcurrentSessions; ++i) {
        if (g_workers[i].join_needed) {
            threadWaitForExit(&g_workers[i].thread);
            threadClose(&g_workers[i].thread);
            g_workers[i].join_needed = false;
        }
    }

    SmUninstallMitm(kTargetServiceName);
    if (g_mitm_server_port != INVALID_HANDLE) {
        svcCloseHandle(g_mitm_server_port);
        g_mitm_server_port = INVALID_HANDLE;
    }
    if (g_mitm_query_session != INVALID_HANDLE) {
        svcCloseHandle(g_mitm_query_session);
        g_mitm_query_session = INVALID_HANDLE;
    }
}

} // namespace nxproxy
