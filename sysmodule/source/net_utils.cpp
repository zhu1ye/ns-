#include "net_utils.hpp"
#include "config.hpp"
#include "log.hpp"

#include <cstdio>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <arpa/inet.h>

namespace nxproxy {

namespace {

constexpr u64 kDnsCacheTtlNs = 300ULL * 1000ULL * 1000ULL * 1000ULL; // 5 minutes

} // namespace

bool ParseIpv4Be(const char* host, u32& out_ip_be) {
    if (!host || !*host) return false;
    unsigned int a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (std::sscanf(host, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) {
        return false;
    }
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    u32 host_order = (a << 24) | (b << 16) | (c << 8) | d;
    out_ip_be = HostToNet32(host_order);
    return true;
}

void FormatIpv4Be(u32 ip_be, char* out_buf, size_t out_size) {
    u32 h = NetToHost32(ip_be);
    std::snprintf(out_buf, out_size, "%u.%u.%u.%u",
                  (h >> 24) & 0xFFu,
                  (h >> 16) & 0xFFu,
                  (h >> 8) & 0xFFu,
                  h & 0xFFu);
}

bool ResolveProxyHostIpv4(const char* profile_name, const char* host, u32 cached_ip_be, u64 cached_ns, u32& out_ip_be) {
    if (ParseIpv4Be(host, out_ip_be)) {
        return true;
    }

    u64 now_ns = armTicksToNs(armGetSystemTick());
    if (cached_ip_be != 0 && (now_ns - cached_ns) < kDnsCacheTtlNs) {
        out_ip_be = cached_ip_be;
        return true;
    }

    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* res = nullptr;
    int gai_err = getaddrinfo(host, nullptr, &hints, &res);
    if (gai_err != 0 || !res) {
        LOG_INFO("NET", "DNS resolve failed for '%s' (err=%d)", host, gai_err);
        if (cached_ip_be != 0) {
            // Fallback to stale cache rather than dropping multiplayer session
            out_ip_be = cached_ip_be;
            return true;
        }
        return false;
    }

    bool found = false;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(struct sockaddr_in)) {
            const auto* sin = reinterpret_cast<const struct sockaddr_in*>(p->ai_addr);
            out_ip_be = sin->sin_addr.s_addr;
            found = true;
            break;
        }
    }
    freeaddrinfo(res);

    if (found) {
        ConfigManager::Instance().UpdateProfileCachedIp(profile_name, out_ip_be, now_ns);
        char ip_str[20];
        FormatIpv4Be(out_ip_be, ip_str, sizeof(ip_str));
        LOG_INFO("NET", "Resolved proxy host '%s' -> %s", host, ip_str);
    }
    return found;
}

bool ShouldBypassIpv4(u32 dst_ip_be, u32 proxy_ip_be, bool bypass_lan) {
    if (dst_ip_be == 0) return true;
    if (proxy_ip_be != 0 && dst_ip_be == proxy_ip_be) return true;

    u32 h = NetToHost32(dst_ip_be);
    u8 o1 = static_cast<u8>((h >> 24) & 0xFFu);
    u8 o2 = static_cast<u8>((h >> 16) & 0xFFu);

    // Loopback (127.0.0.0/8), Multicast (224.0.0.0/4), Reserved/Broadcast (240.0.0.0/4)
    if (o1 == 0 || o1 == 127 || o1 >= 224) return true;

    if (bypass_lan) {
        // 10.0.0.0/8
        if (o1 == 10) return true;
        // 172.16.0.0/12
        if (o1 == 172 && (o2 >= 16 && o2 <= 31)) return true;
        // 192.168.0.0/16
        if (o1 == 192 && o2 == 168) return true;
        // Link-local 169.254.0.0/16
        if (o1 == 169 && o2 == 254) return true;
    }
    return false;
}

} // namespace nxproxy
