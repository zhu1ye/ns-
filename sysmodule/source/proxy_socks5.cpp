#include "proxy_socks5.hpp"
#include "log.hpp"

#include <cstring>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace nxproxy::socks5 {

namespace {

bool SendAllLocal(int fd, const u8* buf, size_t len, u32 timeout_ms) {
    size_t sent = 0;
    u64 deadline = armTicksToNs(armGetSystemTick()) + static_cast<u64>(timeout_ms) * 1000000ULL;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_DONTWAIT);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            u64 now = armTicksToNs(armGetSystemTick());
            if (now >= deadline) return false;
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLOUT;
            int rem = static_cast<int>((deadline - now) / 1000000ULL);
            if (rem < 1) rem = 1;
            if (poll(&pfd, 1, rem) <= 0 || (pfd.revents & (POLLERR | POLLHUP))) return false;
            continue;
        }
        return false;
    }
    return true;
}

bool RecvExactLocal(int fd, u8* buf, size_t len, u32 timeout_ms) {
    size_t got = 0;
    u64 deadline = armTicksToNs(armGetSystemTick()) + static_cast<u64>(timeout_ms) * 1000000ULL;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, MSG_DONTWAIT);
        if (n > 0) {
            got += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) return false;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            u64 now = armTicksToNs(armGetSystemTick());
            if (now >= deadline) return false;
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;
            int rem = static_cast<int>((deadline - now) / 1000000ULL);
            if (rem < 1) rem = 1;
            if (poll(&pfd, 1, rem) <= 0 || (pfd.revents & (POLLERR | POLLNVAL))) return false;
            continue;
        }
        return false;
    }
    return true;
}

} // namespace

bool TcpConnect(ForwardBsdClient& fwd,
                s32 fd,
                u32 proxy_ip_be,
                u16 proxy_port,
                const ProxyProfile& profile,
                u32 dst_ip_be,
                u16 dst_port_be,
                u32 timeout_ms,
                bool was_nonblock,
                u32& out_errno) {
    BsdSockAddrIn proxy_addr = MakeBsdSockAddrIn(proxy_ip_be, HostToNet16(proxy_port));
    if (!fwd.ConnectWithTimeout(fd, proxy_addr, timeout_ms, was_nonblock, out_errno)) {
        return false;
    }

    // Step 1: Greeting (offer No-Auth, plus User/Pass if configured)
    bool has_auth = (profile.username[0] != '\0');
    u8 greeting[4];
    size_t greeting_len = 0;
    greeting[0] = 0x05;
    if (has_auth) {
        greeting[1] = 0x02;
        greeting[2] = 0x00;
        greeting[3] = 0x02;
        greeting_len = 4;
    } else {
        greeting[1] = 0x01;
        greeting[2] = 0x00;
        greeting_len = 3;
    }

    if (!fwd.SendAllWithTimeout(fd, greeting, greeting_len, timeout_ms, out_errno)) {
        return false;
    }

    u8 method_resp[2] = {};
    if (!fwd.RecvExactWithTimeout(fd, method_resp, 2, timeout_ms, out_errno)) {
        return false;
    }
    if (method_resp[0] != 0x05 || method_resp[1] == 0xFF) {
        out_errno = kBsdEConnRefused;
        return false;
    }

    // Step 2: RFC 1929 Username/Password authentication if requested
    if (method_resp[1] == 0x02) {
        if (!has_auth) {
            out_errno = kBsdEConnRefused;
            return false;
        }
        size_t ulen = std::strlen(profile.username);
        size_t plen = std::strlen(profile.password);
        if (ulen > 255 || plen > 255) {
            out_errno = kBsdEInval;
            return false;
        }
        u8 auth_req[3 + 255 + 255];
        size_t pos = 0;
        auth_req[pos++] = 0x01;
        auth_req[pos++] = static_cast<u8>(ulen);
        std::memcpy(auth_req + pos, profile.username, ulen);
        pos += ulen;
        auth_req[pos++] = static_cast<u8>(plen);
        std::memcpy(auth_req + pos, profile.password, plen);
        pos += plen;

        if (!fwd.SendAllWithTimeout(fd, auth_req, pos, timeout_ms, out_errno)) {
            return false;
        }
        u8 auth_resp[2] = {};
        if (!fwd.RecvExactWithTimeout(fd, auth_resp, 2, timeout_ms, out_errno)) {
            return false;
        }
        if (auth_resp[1] != 0x00) {
            out_errno = kBsdEConnRefused;
            return false;
        }
    } else if (method_resp[1] != 0x00) {
        out_errno = kBsdEConnRefused;
        return false;
    }

    // Step 3: CONNECT IPv4 request
    u8 req[10];
    req[0] = 0x05; // VER
    req[1] = 0x01; // CMD = CONNECT
    req[2] = 0x00; // RSV
    req[3] = 0x01; // ATYP = IPv4
    std::memcpy(req + 4, &dst_ip_be, 4);
    std::memcpy(req + 8, &dst_port_be, 2);

    if (!fwd.SendAllWithTimeout(fd, req, sizeof(req), timeout_ms, out_errno)) {
        return false;
    }

    u8 hdr[4] = {};
    if (!fwd.RecvExactWithTimeout(fd, hdr, sizeof(hdr), timeout_ms, out_errno)) {
        return false;
    }
    if (hdr[0] != 0x05 || hdr[1] != 0x00) {
        out_errno = kBsdEConnRefused;
        return false;
    }

    // Drain BND.ADDR + BND.PORT according to ATYP
    u8 discard[260];
    if (hdr[3] == 0x01) {
        if (!fwd.RecvExactWithTimeout(fd, discard, 6, timeout_ms, out_errno)) return false;
    } else if (hdr[3] == 0x04) {
        if (!fwd.RecvExactWithTimeout(fd, discard, 18, timeout_ms, out_errno)) return false;
    } else if (hdr[3] == 0x03) {
        u8 dlen = 0;
        if (!fwd.RecvExactWithTimeout(fd, &dlen, 1, timeout_ms, out_errno)) return false;
        if (!fwd.RecvExactWithTimeout(fd, discard, static_cast<size_t>(dlen) + 2, timeout_ms, out_errno)) return false;
    } else {
        out_errno = kBsdEConnRefused;
        return false;
    }
    return true;
}

UdpAssociation::~UdpAssociation() {
    Close();
}

void UdpAssociation::Close() {
    if (m_ctrl_fd >= 0) {
        close(m_ctrl_fd);
        m_ctrl_fd = -1;
        ConfigManager::Instance().Stats().udp_sessions_active.fetch_sub(1, std::memory_order_relaxed);
    }
    m_relay_ip_be = 0;
    m_relay_port_be = 0;
}

bool UdpAssociation::Open(u32 proxy_ip_be, u16 proxy_port, const ProxyProfile& profile, u32 timeout_ms) {
    Close();

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));

    // Non-blocking connect with bounded timeout
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_in sa{};
    sa.sin_len    = sizeof(sa);
    sa.sin_family = AF_INET;
    sa.sin_port   = HostToNet16(proxy_port);
    sa.sin_addr.s_addr = proxy_ip_be;

    int rc = connect(fd, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa));
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return false;
        }
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        if (poll(&pfd, 1, static_cast<int>(timeout_ms)) <= 0) {
            close(fd);
            return false;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0 || so_err != 0) {
            close(fd);
            return false;
        }
    }

    // SOCKS5 Greeting
    bool has_auth = (profile.username[0] != '\0');
    u8 greeting[4];
    size_t glen = 0;
    greeting[0] = 0x05;
    if (has_auth) {
        greeting[1] = 0x02; greeting[2] = 0x00; greeting[3] = 0x02;
        glen = 4;
    } else {
        greeting[1] = 0x01; greeting[2] = 0x00;
        glen = 3;
    }

    u8 mresp[2] = {};
    if (!SendAllLocal(fd, greeting, glen, timeout_ms) ||
        !RecvExactLocal(fd, mresp, 2, timeout_ms) ||
        mresp[0] != 0x05 || mresp[1] == 0xFF) {
        close(fd);
        return false;
    }

    if (mresp[1] == 0x02) {
        if (!has_auth) {
            close(fd);
            return false;
        }
        size_t ulen = std::strlen(profile.username);
        size_t plen = std::strlen(profile.password);
        u8 auth_req[3 + 255 + 255];
        size_t pos = 0;
        auth_req[pos++] = 0x01;
        auth_req[pos++] = static_cast<u8>(ulen);
        std::memcpy(auth_req + pos, profile.username, ulen);
        pos += ulen;
        auth_req[pos++] = static_cast<u8>(plen);
        std::memcpy(auth_req + pos, profile.password, plen);
        pos += plen;

        u8 aresp[2] = {};
        if (!SendAllLocal(fd, auth_req, pos, timeout_ms) ||
            !RecvExactLocal(fd, aresp, 2, timeout_ms) ||
            aresp[1] != 0x00) {
            close(fd);
            return false;
        }
    } else if (mresp[1] != 0x00) {
        close(fd);
        return false;
    }

    // UDP ASSOCIATE (0.0.0.0:0 tells proxy we accept from any bound client port -> Full-Cone friendly)
    u8 ureq[10] = { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    u8 uhdr[4] = {};
    if (!SendAllLocal(fd, ureq, sizeof(ureq), timeout_ms) ||
        !RecvExactLocal(fd, uhdr, sizeof(uhdr), timeout_ms) ||
        uhdr[0] != 0x05 || uhdr[1] != 0x00) {
        LOG_INFO("S5UDP", "UDP ASSOCIATE rejected by proxy (rep=0x%02x) - check proxy UDP setting!", uhdr[1]);
        close(fd);
        return false;
    }

    u32 bnd_ip_be = 0;
    u16 bnd_port_be = 0;
    if (uhdr[3] == 0x01) {
        u8 bnd[6] = {};
        if (!RecvExactLocal(fd, bnd, 6, timeout_ms)) {
            close(fd);
            return false;
        }
        std::memcpy(&bnd_ip_be, bnd, 4);
        std::memcpy(&bnd_port_be, bnd + 4, 2);
    } else if (uhdr[3] == 0x03) {
        u8 dlen = 0;
        u8 dbuf[260] = {};
        if (!RecvExactLocal(fd, &dlen, 1, timeout_ms) ||
            !RecvExactLocal(fd, dbuf, static_cast<size_t>(dlen) + 2, timeout_ms)) {
            close(fd);
            return false;
        }
        std::memcpy(&bnd_port_be, dbuf + dlen, 2);
        bnd_ip_be = proxy_ip_be; // Use already-resolved proxy IP
    } else {
        close(fd);
        return false;
    }

    // Clash / Mihomo / v2rayN / sing-box often reply BND.ADDR = 0.0.0.0 or 127.0.0.1;
    // per RFC 1928 practice, substitute the actual proxy server IP.
    u32 bnd_host = NetToHost32(bnd_ip_be);
    if (bnd_ip_be == 0 || ((bnd_host >> 24) & 0xFFu) == 127) {
        bnd_ip_be = proxy_ip_be;
    }
    if (bnd_port_be == 0) {
        close(fd);
        return false;
    }

    m_ctrl_fd          = fd;
    m_relay_ip_be      = bnd_ip_be;
    m_relay_port_be    = bnd_port_be;
    m_last_activity_ns = armTicksToNs(armGetSystemTick());
    ConfigManager::Instance().Stats().udp_sessions_active.fetch_add(1, std::memory_order_relaxed);

    char ip_str[20];
    FormatIpv4Be(m_relay_ip_be, ip_str, sizeof(ip_str));
    LOG_VERBOSE("S5UDP", "UDP ASSOCIATE active -> relay %s:%u (ctrl_fd=%d)",
                ip_str, NetToHost16(m_relay_port_be), m_ctrl_fd);
    return true;
}

bool UdpAssociation::CheckControlAlive() {
    if (m_ctrl_fd < 0) return false;
    struct pollfd pfd{};
    pfd.fd = m_ctrl_fd;
    pfd.events = POLLIN | POLLERR | POLLHUP;
    int r = poll(&pfd, 1, 0);
    if (r > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
        Close();
        return false;
    }
    if (r > 0 && (pfd.revents & POLLIN)) {
        u8 tmp = 0;
        ssize_t n = recv(m_ctrl_fd, &tmp, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n <= 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            Close();
            return false;
        }
    }
    return true;
}

size_t WrapUdpDatagram(u32 dst_ip_be, u16 dst_port_be,
                       const u8* payload, size_t payload_len,
                       u8* out_buf, size_t out_cap) {
    if (kUdpIpv4HeaderSize + payload_len > out_cap) return 0;
    out_buf[0] = 0x00; // RSV
    out_buf[1] = 0x00; // RSV
    out_buf[2] = 0x00; // FRAG = 0 (no fragmentation)
    out_buf[3] = 0x01; // ATYP = IPv4
    std::memcpy(out_buf + 4, &dst_ip_be, 4);
    std::memcpy(out_buf + 8, &dst_port_be, 2);
    if (payload_len > 0) {
        std::memcpy(out_buf + kUdpIpv4HeaderSize, payload, payload_len);
    }
    return kUdpIpv4HeaderSize + payload_len;
}

bool UnwrapUdpDatagram(const u8* packet, size_t packet_len,
                       u32& out_src_ip_be, u16& out_src_port_be,
                       const u8*& out_payload, size_t& out_payload_len) {
    if (packet_len < 4) return false;
    if (packet[0] != 0x00 || packet[1] != 0x00) return false;
    if (packet[2] != 0x00) return false; // Fragmented SOCKS5 UDP unsupported

    u8 atyp = packet[3];
    if (atyp == 0x01) {
        if (packet_len < kUdpIpv4HeaderSize) return false;
        std::memcpy(&out_src_ip_be, packet + 4, 4);
        std::memcpy(&out_src_port_be, packet + 8, 2);
        out_payload = packet + kUdpIpv4HeaderSize;
        out_payload_len = packet_len - kUdpIpv4HeaderSize;
        return true;
    }
    // IPv6 or domain replies are not representable in AF_INET sockaddr_in
    return false;
}

} // namespace nxproxy::socks5
