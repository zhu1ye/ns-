#pragma once

#include <switch.h>
#include <cstddef>
#include <cstdint>

namespace nxproxy {

// Horizon OS FreeBSD-style IPv4 sockaddr_in (must populate sin_len = 16)
struct BsdSockAddrIn {
    u8  sin_len;
    u8  sin_family;
    u16 sin_port;      // Big-endian (network byte order)
    u32 sin_addr;      // Big-endian (network byte order)
    u8  sin_zero[8];
};
static_assert(sizeof(BsdSockAddrIn) == 16, "BsdSockAddrIn must be 16 bytes");

constexpr u8 kAfInet       = 2;
constexpr u32 kSockStream  = 1;
constexpr u32 kSockDgram   = 2;
constexpr u32 kSockTypeMask = 0xFF;

// Horizon OS bsd:u Linux-mapped errno constants
constexpr u32 kBsdEAgain       = 11;
constexpr u32 kBsdEInval       = 22;
constexpr u32 kBsdEConnReset   = 104;
constexpr u32 kBsdENotConn     = 107;
constexpr u32 kBsdETimedOut    = 110;
constexpr u32 kBsdEConnRefused = 111;
constexpr u32 kBsdEInProgress  = 115;

// Horizon OS fcntl constants (FreeBSD/libnx)
constexpr s32 kBsdFGetFl     = 3;
constexpr s32 kBsdFSetFl     = 4;
constexpr s32 kBsdONonBlock  = 0x800; // Horizon OS O_NONBLOCK (newlib/libnx)

inline u16 HostToNet16(u16 v) {
    return static_cast<u16>((v >> 8) | (v << 8));
}

inline u16 NetToHost16(u16 v) {
    return HostToNet16(v);
}

inline u32 HostToNet32(u32 v) {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

inline u32 NetToHost32(u32 v) {
    return HostToNet32(v);
}

inline BsdSockAddrIn MakeBsdSockAddrIn(u32 ip_be, u16 port_be) {
    BsdSockAddrIn sa{};
    sa.sin_len    = sizeof(BsdSockAddrIn);
    sa.sin_family = kAfInet;
    sa.sin_port   = port_be;
    sa.sin_addr   = ip_be;
    return sa;
}

bool ParseIpv4Be(const char* host, u32& out_ip_be);
void FormatIpv4Be(u32 ip_be, char* out_buf, size_t out_size);

// Resolves IPv4 literal or hostname via Horizon OS sfdnsres (with 5-min profile cache)
bool ResolveProxyHostIpv4(const char* profile_name, const char* host, u32 cached_ip_be, u64 cached_ns, u32& out_ip_be);

// Returns true if destination should bypass proxy (loopback, LAN, multicast, broadcast, or proxy itself)
bool ShouldBypassIpv4(u32 dst_ip_be, u32 proxy_ip_be, bool bypass_lan);

} // namespace nxproxy
