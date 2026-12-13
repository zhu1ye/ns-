#include <switch.h>

#include "bsd_mitm.hpp"
#include "config.hpp"
#include "control_service.hpp"
#include "log.hpp"

extern "C" {

// Compact heap for Atmosphère sysmodule memory budget (2.5 MB)
#define INNER_HEAP_SIZE 0x280000

u32 __nx_applet_type = AppletType_None;
u32 __nx_fs_num_sessions = 1;

void __libnx_initheap(void) {
    static u8 inner_heap[INNER_HEAP_SIZE];
    extern void* fake_heap_start;
    extern void* fake_heap_end;

    fake_heap_start = inner_heap;
    fake_heap_end   = inner_heap + sizeof(inner_heap);
}

static SocketInitConfig BuildSysmoduleSocketConfig(void) {
    SocketInitConfig cfg = *socketGetDefaultInitConfig();
    cfg.tcp_tx_buf_size     = 0x4000;
    cfg.tcp_rx_buf_size     = 0x4000;
    cfg.tcp_tx_buf_max_size = 0x8000;
    cfg.tcp_rx_buf_max_size = 0x8000;
    cfg.udp_tx_buf_size     = 0x2400;
    cfg.udp_rx_buf_size     = 0xA500;
    cfg.sb_efficiency       = 2;
    cfg.bsd_service_type    = BsdServiceType_System; // Use bsd:s so our own sockets never recurse into bsd:u MITM!
    return cfg;
}

void __appInit(void) {
    Result rc = smInitialize();
    if (R_FAILED(rc)) fatalThrow(rc);

    // Crucial for HOS 12+ TIPC sm: detection inside sysmodules
    if (R_SUCCEEDED(setsysInitialize())) {
        SetSysFirmwareVersion fw{};
        if (R_SUCCEEDED(setsysGetFirmwareVersion(&fw))) {
            hosversionSet(MAKEHOSVERSION(fw.major, fw.minor, fw.micro));
        }
        setsysExit();
    }

    rc = fsInitialize();
    if (R_FAILED(rc)) fatalThrow(rc);

    rc = fsdevMountSdmc();
    if (R_FAILED(rc)) fatalThrow(rc);

    // Wait briefly for bsdsockets to finish booting during early boot2 startup
    SocketInitConfig sock_cfg = BuildSysmoduleSocketConfig();
    for (int attempt = 0; attempt < 40; ++attempt) {
        rc = socketInitialize(&sock_cfg);
        if (R_SUCCEEDED(rc)) break;
        svcSleepThread(250000000ULL); // 250 ms
    }
}

void __appExit(void) {
    socketExit();
    fsdevUnmountAll();
    fsExit();
    smExit();
}

} // extern "C"

int main(int /*argc*/, char* /*argv*/[]) {
    nxproxy::LogInitialize(nxproxy::LogLevel::Info);
    LOG_INFO("MAIN", "NX-Proxy sysmodule starting (TitleID=%016llX, HOS=%u.%u.%u)",
             static_cast<unsigned long long>(nxproxy::kOurProgramId),
             HOSVER_MAJOR(hosversionGet()),
             HOSVER_MINOR(hosversionGet()),
             HOSVER_MICRO(hosversionGet()));

    nxproxy::ConfigManager::Instance().Initialize();

    // Start overlay control IPC first so user can inspect status/conflicts even if bsd:u MITM conflicts
    nxproxy::StartControlService();

    // Retry installing bsd:u MITM briefly if bsdsockets is still registering at early boot
    bool mitm_ok = false;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (nxproxy::StartBsdMitmServer()) {
            mitm_ok = true;
            break;
        }
        auto state = static_cast<nxproxy::MitmState>(
            nxproxy::ConfigManager::Instance().Stats().mitm_state.load(std::memory_order_acquire));
        if (state == nxproxy::MitmState::ConflictBsdHooked) {
            break; // Another sysmodule already owns bsd:u; stop retrying and report conflict via overlay
        }
        svcSleepThread(500000000ULL); // 500 ms
    }

    if (!mitm_ok) {
        LOG_INFO("MAIN", "Running in standby/diagnostic mode (control service still active).");
    }

    // Main background loop stays alive with zero CPU usage
    while (true) {
        svcSleepThread(5000000000ULL); // 5 seconds
    }

    nxproxy::StopBsdMitmServer();
    nxproxy::StopControlService();
    nxproxy::LogFinalize();
    return 0;
}
