#include "control_service.hpp"
#include "ipc_helpers.hpp"
#include "log.hpp"
#include "net_utils.hpp"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nxproxy {

namespace {

constexpr size_t kControlStackSize = 0x6000; // 24 KB
constexpr size_t kMaxCtrlClients   = 4;

Thread g_ctrl_thread{};
Handle g_ctrl_port = INVALID_HANDLE;
std::atomic<bool> g_ctrl_running{false};

s32 MeasureActiveProxyLatencyMs() {
    ProxyProfile prof{};
    if (!ConfigManager::Instance().GetActiveProfile(prof)) {
        return -1;
    }

    u32 ip_be = 0;
    if (!ResolveProxyHostIpv4(prof.name, prof.host, prof.cached_ip_be, prof.resolved_ns, ip_be)) {
        return -2;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -3;

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_in sa{};
    sa.sin_len         = sizeof(sa);
    sa.sin_family      = AF_INET;
    sa.sin_port        = HostToNet16(prof.port);
    sa.sin_addr.s_addr = ip_be;

    u64 start_ns = armTicksToNs(armGetSystemTick());
    int rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa));
    bool ok = (rc == 0);
    if (rc < 0 && errno == EINPROGRESS) {
        struct pollfd pfd{};
        pfd.fd     = fd;
        pfd.events = POLLOUT;
        if (poll(&pfd, 1, 3000) > 0) {
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                ok = true;
            }
        }
    }
    u64 end_ns = armTicksToNs(armGetSystemTick());
    close(fd);

    if (!ok) return -4;
    s32 ms = static_cast<s32>((end_ns - start_ns) / 1000000ULL);
    return (ms < 1) ? 1 : ms;
}

void HandleControlRequest(const ipc::ParsedRequest& req, u8* staging_buf, size_t staging_cap) {
    auto& cfg = ConfigManager::Instance();

    switch (req.cmd_id) {
        case ControlCmd_GetStatus: {
            ControlStatus st = cfg.BuildStatus();
            ipc::BufferSlice out_buf = req.GetAutoSelectOut(0);
            ipc::OutStaticSlot slot{};
            u32 static_cnt = 0;
            if (!out_buf.is_static_or_c && out_buf.ptr && out_buf.size >= sizeof(st)) {
                std::memcpy(out_buf.ptr, &st, sizeof(st));
            } else if (out_buf.is_static_or_c && sizeof(st) <= staging_cap) {
                std::memcpy(staging_buf, &st, sizeof(st));
                slot = ipc::OutStaticSlot{ staging_buf, sizeof(st), out_buf.slot_index };
                static_cnt = 1;
            }
            ipc::WriteCmifReplyToTls(0, nullptr, 0, &slot, static_cnt);
            return;
        }
        case ControlCmd_SetEnabled: {
            u32 val = 0;
            if (req.raw_size >= 4) std::memcpy(&val, req.raw_data, 4);
            u32 ok = cfg.SetEnabled(val != 0) ? 1u : 0u;
            ipc::WriteCmifReplyToTls(0, &ok, sizeof(ok));
            return;
        }
        case ControlCmd_SetActiveProfile: {
            u32 idx = 0;
            if (req.raw_size >= 4) std::memcpy(&idx, req.raw_data, 4);
            u32 ok = cfg.SetActiveProfile(idx) ? 1u : 0u;
            ipc::WriteCmifReplyToTls(0, &ok, sizeof(ok));
            return;
        }
        case ControlCmd_SetUdpEnabled: {
            u32 val = 0;
            if (req.raw_size >= 4) std::memcpy(&val, req.raw_data, 4);
            u32 ok = cfg.SetUdpEnabled(val != 0) ? 1u : 0u;
            ipc::WriteCmifReplyToTls(0, &ok, sizeof(ok));
            return;
        }
        case ControlCmd_ReloadConfig: {
            u32 ok = cfg.Reload() ? 1u : 0u;
            ipc::WriteCmifReplyToTls(0, &ok, sizeof(ok));
            return;
        }
        case ControlCmd_GetProfileSummary: {
            u32 idx = 0;
            if (req.raw_size >= 4) std::memcpy(&idx, req.raw_data, 4);
            ControlProfileSummary sum{};
            u32 ok = cfg.GetProfileSummary(idx, sum) ? 1u : 0u;
            ipc::BufferSlice out_buf = req.GetAutoSelectOut(0);
            ipc::OutStaticSlot slot{};
            u32 static_cnt = 0;
            if (!out_buf.is_static_or_c && out_buf.ptr && out_buf.size >= sizeof(sum)) {
                std::memcpy(out_buf.ptr, &sum, sizeof(sum));
            } else if (out_buf.is_static_or_c && sizeof(sum) <= staging_cap) {
                std::memcpy(staging_buf, &sum, sizeof(sum));
                slot = ipc::OutStaticSlot{ staging_buf, sizeof(sum), out_buf.slot_index };
                static_cnt = 1;
            }
            ipc::WriteCmifReplyToTls(0, &ok, sizeof(ok), &slot, static_cnt);
            return;
        }
        case ControlCmd_TestProxyLatency: {
            s32 rtt_ms = MeasureActiveProxyLatencyMs();
            ipc::WriteCmifReplyToTls(0, &rtt_ms, sizeof(rtt_ms));
            return;
        }
        default:
            ipc::WriteCmifReplyToTls(MAKERESULT(Module_Libnx, LibnxError_NotFound), nullptr, 0);
            return;
    }
}

void ControlThreadEntry(void* /*arg*/) {
    alignas(16) u8 ptr_buf[0x400]{};
    alignas(16) u8 staging[0x400]{};

    Handle handles[1 + kMaxCtrlClients];
    handles[0] = g_ctrl_port;
    s32 count = 1;

    while (g_ctrl_running.load(std::memory_order_acquire)) {
        ipc::PrepareReceivePointerBuffer(ptr_buf, sizeof(ptr_buf));

        s32 idx = -1;
        Result rc = svcReplyAndReceive(&idx, handles, count, INVALID_HANDLE, 1000000000ULL);
        if (rc == KERNELRESULT(TimedOut)) {
            continue;
        }
        if (R_FAILED(rc)) {
            if (idx > 0 && idx < count) {
                svcCloseHandle(handles[idx]);
                handles[idx] = handles[count - 1];
                --count;
            }
            continue;
        }

        if (idx == 0) {
            Handle client = INVALID_HANDLE;
            if (R_SUCCEEDED(svcAcceptSession(&client, g_ctrl_port))) {
                if (count < static_cast<s32>(1 + kMaxCtrlClients)) {
                    handles[count++] = client;
                } else {
                    svcCloseHandle(client);
                }
            }
            continue;
        }

        Handle session = handles[idx];
        ipc::ParsedRequest req{};
        if (!ipc::ParseIncomingTlsRequest(req) || req.is_close) {
            svcCloseHandle(session);
            handles[idx] = handles[count - 1];
            --count;
            continue;
        }

        if (req.is_cmif_control) {
            ipc::HandleCmifControlInTls(req);
        } else if (req.is_cmif_request) {
            HandleControlRequest(req, staging, sizeof(staging));
        } else {
            ipc::WriteCmifReplyToTls(MAKERESULT(Module_Libnx, LibnxError_BadInput), nullptr, 0);
        }

        s32 dummy = 0;
        Result s_rc = svcReplyAndReceive(&dummy, &session, 0, session, 0);
        if (R_FAILED(s_rc) && s_rc != KERNELRESULT(TimedOut)) {
            svcCloseHandle(session);
            handles[idx] = handles[count - 1];
            --count;
        }
    }

    for (s32 i = 1; i < count; ++i) {
        svcCloseHandle(handles[i]);
    }
}

} // namespace

bool StartControlService() {
    Result rc = smRegisterService(&g_ctrl_port, smEncodeName(kControlServiceName), false, kMaxCtrlClients);
    if (R_FAILED(rc)) {
        LOG_INFO("CTRL", "Failed to register '%s' service (rc=0x%x)", kControlServiceName, rc);
        return false;
    }

    g_ctrl_running.store(true, std::memory_order_release);
    Result trc = threadCreate(&g_ctrl_thread, ControlThreadEntry, nullptr,
                              nullptr, kControlStackSize, 46, 3);
    if (R_FAILED(trc) || R_FAILED(threadStart(&g_ctrl_thread))) {
        g_ctrl_running.store(false, std::memory_order_release);
        smUnregisterService(smEncodeName(kControlServiceName));
        svcCloseHandle(g_ctrl_port);
        g_ctrl_port = INVALID_HANDLE;
        return false;
    }
    LOG_INFO("CTRL", "Control service '%s' registered for Tesla/Ultrahand overlay", kControlServiceName);
    return true;
}

void StopControlService() {
    if (!g_ctrl_running.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    threadWaitForExit(&g_ctrl_thread);
    threadClose(&g_ctrl_thread);
    smUnregisterService(smEncodeName(kControlServiceName));
    if (g_ctrl_port != INVALID_HANDLE) {
        svcCloseHandle(g_ctrl_port);
        g_ctrl_port = INVALID_HANDLE;
    }
}

} // namespace nxproxy
