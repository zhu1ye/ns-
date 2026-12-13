#include "config.hpp"
#include "log.hpp"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace nxproxy {

namespace {

// Critical Horizon OS system program IDs that must NEVER be MITM'd
constexpr u64 kProgIdBsdSockets = 0x0100000000000012ULL;
constexpr u64 kProgIdNifm       = 0x010000000000000FULL;
constexpr u64 kProgIdWlan       = 0x0100000000000011ULL;
constexpr u64 kProgIdNsd        = 0x0100000000000015ULL;
constexpr u64 kProgIdSsl        = 0x0100000000000024ULL;
constexpr u64 kProgIdLdn        = 0x010000000000002BULL;
constexpr u64 kProgIdAppMin     = 0x0100000000010000ULL;

char* TrimInPlace(char* s) {
    while (*s && std::isspace(static_cast<unsigned char>(*s))) ++s;
    size_t len = std::strlen(s);
    while (len > 0 && std::isspace(static_cast<unsigned char>(s[len - 1]))) {
        s[--len] = '\0';
    }
    return s;
}

bool StrEqCaseInsensitive(const char* a, const char* b) {
    while (*a && *b) {
        if (std::tolower(static_cast<unsigned char>(*a)) !=
            std::tolower(static_cast<unsigned char>(*b))) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

bool ParseBool(const char* v) {
    return std::strcmp(v, "1") == 0 ||
           StrEqCaseInsensitive(v, "true") ||
           StrEqCaseInsensitive(v, "yes") ||
           StrEqCaseInsensitive(v, "on");
}

} // namespace

ConfigManager& ConfigManager::Instance() {
    static ConfigManager inst;
    return inst;
}

void ConfigManager::Initialize() {
    if (m_initialized) return;
    mutexInit(&m_mutex);
    mutexLock(&m_mutex);
    LoadDefaultsLocked();
    ParseIniFileLocked(kConfigPath);
    m_initialized = true;
    u32 lvl = m_config.log_level;
    mutexUnlock(&m_mutex);
    LogSetLevel(static_cast<LogLevel>(lvl));
}

bool ConfigManager::Reload() {
    mutexLock(&m_mutex);
    ProxyConfig backup = m_config;
    LoadDefaultsLocked();
    bool ok = ParseIniFileLocked(kConfigPath);
    if (!ok) {
        m_config = backup;
    }
    u32 lvl = m_config.log_level;
    mutexUnlock(&m_mutex);
    LogSetLevel(static_cast<LogLevel>(lvl));
    LOG_INFO("CFG", "Reload %s (profiles=%u active=%u enabled=%d)",
             ok ? "OK" : "FAILED(kept previous)",
             m_config.profile_count,
             m_config.active_profile_index,
             m_config.enabled ? 1 : 0);
    return ok;
}

void ConfigManager::LoadDefaultsLocked() {
    m_config = ProxyConfig{};
    m_config.enabled = true;
    m_config.scope = MitmScope::GamesAndSsl;
    m_config.udp_enabled = true;
    m_config.udp_session_timeout_sec = 180;
    m_config.connect_timeout_ms = 5000;
    m_config.bypass_lan = true;
    m_config.log_level = 1;
    m_config.profile_count = 0;
    m_config.active_profile_index = 0;
}

void ConfigManager::ParseTitleList(const char* value, u64* out_arr, u32& out_count) {
    out_count = 0;
    if (!value || !*value) return;
    char copy[512];
    std::strncpy(copy, value, sizeof(copy) - 1);
    copy[sizeof(copy) - 1] = '\0';

    char* saveptr = nullptr;
    for (char* tok = strtok_r(copy, ",; ", &saveptr);
         tok != nullptr && out_count < kMaxTitleFilters;
         tok = strtok_r(nullptr, ",; ", &saveptr)) {
        char* end = nullptr;
        unsigned long long tid = std::strtoull(tok, &end, 16);
        if (end != tok && tid != 0) {
            out_arr[out_count++] = static_cast<u64>(tid);
        }
    }
}

bool ConfigManager::ParseIniFileLocked(const char* path) {
    FILE* f = std::fopen(path, "rb");
    if (!f) {
        // Fallback default profile so system remains sane even without config file
        ProxyProfile def{};
        std::strncpy(def.name, "pc_clash", sizeof(def.name) - 1);
        def.type = ProxyProtocol::Socks5;
        std::strncpy(def.host, "192.168.1.100", sizeof(def.host) - 1);
        def.port = 7890;
        m_config.profiles[0] = def;
        m_config.profile_count = 1;
        m_config.active_profile_index = 0;
        m_config.enabled = false; // Stay direct until user drops config.ini
        return false;
    }

    char active_name[32] = {};
    char line[512];
    int cur_profile = -1;
    bool in_global = false;

    while (std::fgets(line, sizeof(line), f)) {
        // Strip inline comments starting with '#' or ';'
        char* comment = std::strpbrk(line, "#;");
        if (comment) *comment = '\0';

        char* trimmed = TrimInPlace(line);
        if (*trimmed == '\0') continue;

        if (*trimmed == '[') {
            char* close = std::strchr(trimmed, ']');
            if (!close) continue;
            *close = '\0';
            char* sec = TrimInPlace(trimmed + 1);
            if (StrEqCaseInsensitive(sec, "global")) {
                in_global = true;
                cur_profile = -1;
            } else if (std::strncmp(sec, "profile.", 8) == 0 && sec[8] != '\0') {
                in_global = false;
                if (m_config.profile_count < kMaxProfiles) {
                    cur_profile = static_cast<int>(m_config.profile_count++);
                    m_config.profiles[cur_profile] = ProxyProfile{};
                    std::strncpy(m_config.profiles[cur_profile].name,
                                 sec + 8,
                                 sizeof(m_config.profiles[cur_profile].name) - 1);
                } else {
                    cur_profile = -1;
                }
            } else {
                in_global = false;
                cur_profile = -1;
            }
            continue;
        }

        char* eq = std::strchr(trimmed, '=');
        if (!eq) continue;
        *eq = '\0';
        char* key = TrimInPlace(trimmed);
        char* val = TrimInPlace(eq + 1);

        if (in_global) {
            if (StrEqCaseInsensitive(key, "enabled")) {
                m_config.enabled = ParseBool(val);
            } else if (StrEqCaseInsensitive(key, "active_profile")) {
                std::strncpy(active_name, val, sizeof(active_name) - 1);
            } else if (StrEqCaseInsensitive(key, "mitm_scope")) {
                if (StrEqCaseInsensitive(val, "games")) {
                    m_config.scope = MitmScope::GamesOnly;
                } else if (StrEqCaseInsensitive(val, "all_safe")) {
                    m_config.scope = MitmScope::AllSafe;
                } else {
                    m_config.scope = MitmScope::GamesAndSsl;
                }
            } else if (StrEqCaseInsensitive(key, "udp_enabled")) {
                m_config.udp_enabled = ParseBool(val);
            } else if (StrEqCaseInsensitive(key, "udp_session_timeout_sec")) {
                u32 v = static_cast<u32>(std::strtoul(val, nullptr, 10));
                if (v >= 15 && v <= 3600) m_config.udp_session_timeout_sec = v;
            } else if (StrEqCaseInsensitive(key, "connect_timeout_ms")) {
                u32 v = static_cast<u32>(std::strtoul(val, nullptr, 10));
                if (v >= 500 && v <= 30000) m_config.connect_timeout_ms = v;
            } else if (StrEqCaseInsensitive(key, "bypass_lan")) {
                m_config.bypass_lan = ParseBool(val);
            } else if (StrEqCaseInsensitive(key, "log_level")) {
                u32 v = static_cast<u32>(std::strtoul(val, nullptr, 10));
                m_config.log_level = (v > 2) ? 2 : v;
            } else if (StrEqCaseInsensitive(key, "include_titles")) {
                ParseTitleList(val, m_config.include_titles, m_config.include_title_count);
            } else if (StrEqCaseInsensitive(key, "exclude_titles")) {
                ParseTitleList(val, m_config.exclude_titles, m_config.exclude_title_count);
            }
        } else if (cur_profile >= 0) {
            ProxyProfile& p = m_config.profiles[cur_profile];
            if (StrEqCaseInsensitive(key, "type")) {
                if (StrEqCaseInsensitive(val, "ss") || StrEqCaseInsensitive(val, "shadowsocks")) {
                    p.type = ProxyProtocol::Shadowsocks;
                } else {
                    p.type = ProxyProtocol::Socks5;
                }
            } else if (StrEqCaseInsensitive(key, "host")) {
                std::strncpy(p.host, val, sizeof(p.host) - 1);
            } else if (StrEqCaseInsensitive(key, "port")) {
                u32 port = static_cast<u32>(std::strtoul(val, nullptr, 10));
                if (port > 0 && port <= 65535) p.port = static_cast<u16>(port);
            } else if (StrEqCaseInsensitive(key, "username")) {
                std::strncpy(p.username, val, sizeof(p.username) - 1);
            } else if (StrEqCaseInsensitive(key, "password")) {
                std::strncpy(p.password, val, sizeof(p.password) - 1);
            } else if (StrEqCaseInsensitive(key, "method")) {
                if (StrEqCaseInsensitive(val, "aes-256-gcm")) {
                    p.ss_method = SsMethod::Aes256Gcm;
                } else if (StrEqCaseInsensitive(val, "aes-128-gcm")) {
                    p.ss_method = SsMethod::Aes128Gcm;
                } else {
                    p.ss_method = SsMethod::ChaCha20IetfPoly1305;
                }
            }
        }
    }

    std::fclose(f);

    if (m_config.profile_count == 0) {
        m_config.enabled = false;
        return false;
    }

    m_config.active_profile_index = 0;
    if (active_name[0] != '\0') {
        for (u32 i = 0; i < m_config.profile_count; ++i) {
            if (StrEqCaseInsensitive(m_config.profiles[i].name, active_name)) {
                m_config.active_profile_index = i;
                break;
            }
        }
    }
    return true;
}

ProxyConfig ConfigManager::GetSnapshot() const {
    mutexLock(&m_mutex);
    ProxyConfig copy = m_config;
    mutexUnlock(&m_mutex);
    return copy;
}

bool ConfigManager::GetActiveProfile(ProxyProfile& out_profile) const {
    mutexLock(&m_mutex);
    bool ok = false;
    if (m_config.profile_count > 0 && m_config.active_profile_index < m_config.profile_count) {
        out_profile = m_config.profiles[m_config.active_profile_index];
        ok = true;
    }
    mutexUnlock(&m_mutex);
    return ok;
}

void ConfigManager::UpdateProfileCachedIp(const char* name, u32 ip_be, u64 now_ns) {
    mutexLock(&m_mutex);
    for (u32 i = 0; i < m_config.profile_count; ++i) {
        if (std::strcmp(m_config.profiles[i].name, name) == 0) {
            m_config.profiles[i].cached_ip_be = ip_be;
            m_config.profiles[i].resolved_ns  = now_ns;
            break;
        }
    }
    mutexUnlock(&m_mutex);
}

bool ConfigManager::SetEnabled(bool enabled) {
    mutexLock(&m_mutex);
    m_config.enabled = enabled;
    mutexUnlock(&m_mutex);
    LOG_INFO("CFG", "Proxy %s", enabled ? "ENABLED" : "DISABLED");
    return true;
}

bool ConfigManager::SetActiveProfile(u32 index) {
    mutexLock(&m_mutex);
    if (index >= m_config.profile_count) {
        mutexUnlock(&m_mutex);
        return false;
    }
    m_config.active_profile_index = index;
    char pname[32];
    std::strncpy(pname, m_config.profiles[index].name, sizeof(pname) - 1);
    pname[sizeof(pname) - 1] = '\0';
    mutexUnlock(&m_mutex);
    LOG_INFO("CFG", "Switched active profile to [%u] %s", index, pname);
    return true;
}

bool ConfigManager::SetUdpEnabled(bool udp_enabled) {
    mutexLock(&m_mutex);
    m_config.udp_enabled = udp_enabled;
    mutexUnlock(&m_mutex);
    LOG_INFO("CFG", "UDP relay %s", udp_enabled ? "ENABLED" : "DISABLED");
    return true;
}

bool ConfigManager::ShouldMitmProgram(u64 program_id) const {
    // Hard safety exclusions: never hook ourselves or core networking stack
    if (program_id == 0 || program_id == kOurProgramId) return false;
    if (program_id == kProgIdBsdSockets || program_id == kProgIdWlan ||
        program_id == kProgIdNsd || program_id == kProgIdLdn) {
        return false;
    }
    // Never hook other Atmosphère/homebrew sysmodules (0x4200... - 0x43FF...)
    if ((program_id & 0xFE00000000000000ULL) == 0x4200000000000000ULL) {
        return false;
    }

    mutexLock(&m_mutex);

    // Explicit exclude list takes precedence
    for (u32 i = 0; i < m_config.exclude_title_count; ++i) {
        if (m_config.exclude_titles[i] == program_id) {
            mutexUnlock(&m_mutex);
            return false;
        }
    }

    // Explicit include list overrides scope for non-critical titles
    if (m_config.include_title_count > 0) {
        bool matched = false;
        for (u32 i = 0; i < m_config.include_title_count; ++i) {
            if (m_config.include_titles[i] == program_id) {
                matched = true;
                break;
            }
        }
        // Still allow ssl if scope includes SSL so Nextendo HTTPS matches the game
        if (!matched && program_id == kProgIdSsl && m_config.scope != MitmScope::GamesOnly) {
            matched = true;
        }
        mutexUnlock(&m_mutex);
        return matched;
    }

    MitmScope scope = m_config.scope;
    mutexUnlock(&m_mutex);

    if (program_id >= kProgIdAppMin) {
        return true; // Retail games, Nextendo games, and homebrew applets
    }
    if (program_id == kProgIdSsl) {
        return scope == MitmScope::GamesAndSsl || scope == MitmScope::AllSafe;
    }
    if (program_id == kProgIdNifm) {
        return scope == MitmScope::AllSafe;
    }
    return false;
}

ControlStatus ConfigManager::BuildStatus() const {
    ControlStatus st{};
    mutexLock(&m_mutex);
    st.enabled              = m_config.enabled ? 1 : 0;
    st.mitm_state           = m_stats.mitm_state.load(std::memory_order_relaxed);
    st.active_profile_index = m_config.active_profile_index;
    st.profile_count        = m_config.profile_count;
    st.udp_enabled          = m_config.udp_enabled ? 1 : 0;
    st.scope                = static_cast<u32>(m_config.scope);
    if (m_config.profile_count > 0 && m_config.active_profile_index < m_config.profile_count) {
        const ProxyProfile& p = m_config.profiles[m_config.active_profile_index];
        std::strncpy(st.active_profile_name, p.name, sizeof(st.active_profile_name) - 1);
        std::strncpy(st.active_host, p.host, sizeof(st.active_host) - 1);
        st.active_port     = p.port;
        st.active_protocol = static_cast<u16>(p.type);
    }
    mutexUnlock(&m_mutex);

    st.tcp_connections     = m_stats.tcp_connections.load(std::memory_order_relaxed);
    st.udp_sessions_active = m_stats.udp_sessions_active.load(std::memory_order_relaxed);
    st.udp_tx_packets      = m_stats.udp_tx_packets.load(std::memory_order_relaxed);
    st.udp_rx_packets      = m_stats.udp_rx_packets.load(std::memory_order_relaxed);
    st.tcp_tx_bytes        = m_stats.tcp_tx_bytes.load(std::memory_order_relaxed);
    st.tcp_rx_bytes        = m_stats.tcp_rx_bytes.load(std::memory_order_relaxed);
    st.errors              = m_stats.errors.load(std::memory_order_relaxed);
    return st;
}

bool ConfigManager::GetProfileSummary(u32 index, ControlProfileSummary& out) const {
    out = ControlProfileSummary{};
    mutexLock(&m_mutex);
    if (index >= m_config.profile_count) {
        mutexUnlock(&m_mutex);
        return false;
    }
    const ProxyProfile& p = m_config.profiles[index];
    std::strncpy(out.name, p.name, sizeof(out.name) - 1);
    std::strncpy(out.host, p.host, sizeof(out.host) - 1);
    out.port      = p.port;
    out.protocol  = static_cast<u16>(p.type);
    out.ss_method = static_cast<u32>(p.ss_method);
    out.ok        = 1;
    mutexUnlock(&m_mutex);
    return true;
}

} // namespace nxproxy
