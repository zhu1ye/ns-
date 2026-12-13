#pragma once

#include <switch.h>
#include <atomic>
#include <cstddef>
#include <cstdint>

namespace nxproxy {

constexpr u64 kOurProgramId = 0x4200000000000509ULL;
constexpr const char* kConfigPath = "sdmc:/config/nx-proxy/config.ini";

constexpr size_t kMaxProfiles      = 16;
constexpr size_t kMaxTitleFilters  = 16;

enum class ProxyProtocol : u32 {
    Socks5      = 0,
    Shadowsocks = 1,
};

enum class SsMethod : u32 {
    ChaCha20IetfPoly1305 = 0,
    Aes256Gcm            = 1,
    Aes128Gcm            = 2,
};

enum class MitmScope : u32 {
    GamesOnly   = 0,
    GamesAndSsl = 1,
    AllSafe     = 2,
};

enum class MitmState : u32 {
    Starting          = 0,
    Active            = 1,
    ConflictBsdHooked = 2,
    InstallFailed     = 3,
};

struct ProxyProfile {
    char name[32]      = {};
    ProxyProtocol type = ProxyProtocol::Socks5;
    char host[128]     = {};
    u16 port           = 7890;
    char username[64]  = {};
    char password[128] = {};
    SsMethod ss_method = SsMethod::ChaCha20IetfPoly1305;

    // Cached resolved IPv4 in network byte order (0 = unresolved)
    u32 cached_ip_be   = 0;
    u64 resolved_ns    = 0;
};

struct ProxyConfig {
    bool enabled                = true;
    u32 active_profile_index    = 0;
    MitmScope scope             = MitmScope::GamesAndSsl;
    bool udp_enabled            = true;
    u32 udp_session_timeout_sec = 180;
    u32 connect_timeout_ms      = 5000;
    bool bypass_lan             = true;
    u32 log_level               = 1;

    u64 include_titles[kMaxTitleFilters] = {};
    u32 include_title_count              = 0;
    u64 exclude_titles[kMaxTitleFilters] = {};
    u32 exclude_title_count              = 0;

    ProxyProfile profiles[kMaxProfiles]  = {};
    u32 profile_count                    = 0;
};

struct RuntimeStats {
    std::atomic<u64> tcp_connections{0};
    std::atomic<u64> udp_sessions_active{0};
    std::atomic<u64> udp_tx_packets{0};
    std::atomic<u64> udp_rx_packets{0};
    std::atomic<u64> tcp_tx_bytes{0};
    std::atomic<u64> tcp_rx_bytes{0};
    std::atomic<u64> errors{0};
    std::atomic<u32> mitm_state{static_cast<u32>(MitmState::Starting)};
};

// Wire-shared inline status payload for IPC control service ("nxproxy") & Tesla Overlay
// Kept <= 160 bytes so it fits safely inside Horizon OS 256-byte TLS without buffer descriptors
struct ControlStatus {
    u32 enabled;
    u32 mitm_state;
    u32 active_profile_index;
    u32 profile_count;
    u32 udp_enabled;
    u32 scope;
    u64 tcp_connections;
    u64 udp_sessions_active;
    u64 udp_tx_packets;
    u64 udp_rx_packets;
    u64 tcp_tx_bytes;
    u64 tcp_rx_bytes;
    u64 errors;
    char active_profile_name[24];
    char active_host[40];
    u16 active_port;
    u16 active_protocol;
    u32 reserved;
};
static_assert(sizeof(ControlStatus) <= 176, "ControlStatus must fit inline in CMIF TLS");

struct ControlProfileSummary {
    char name[24];
    char host[40];
    u16 port;
    u16 protocol; // 0 = SOCKS5, 1 = SS
    u32 ss_method;
    u32 ok;
    u32 reserved;
};
static_assert(sizeof(ControlProfileSummary) <= 176, "ControlProfileSummary must fit inline in CMIF TLS");

class ConfigManager {
public:
    static ConfigManager& Instance();

    void Initialize();
    bool Reload();

    ProxyConfig GetSnapshot() const;
    bool GetActiveProfile(ProxyProfile& out_profile) const;
    void UpdateProfileCachedIp(const char* name, u32 ip_be, u64 now_ns);

    bool SetEnabled(bool enabled);
    bool SetActiveProfile(u32 index);
    bool SetUdpEnabled(bool udp_enabled);

    bool ShouldMitmProgram(u64 program_id) const;

    RuntimeStats& Stats() { return m_stats; }
    const RuntimeStats& Stats() const { return m_stats; }

    ControlStatus BuildStatus() const;
    bool GetProfileSummary(u32 index, ControlProfileSummary& out) const;

private:
    ConfigManager() = default;
    void LoadDefaultsLocked();
    bool ParseIniFileLocked(const char* path);
    static void ParseTitleList(const char* value, u64* out_arr, u32& out_count);

    mutable Mutex m_mutex{};
    ProxyConfig m_config{};
    RuntimeStats m_stats{};
    bool m_initialized = false;
};

} // namespace nxproxy
