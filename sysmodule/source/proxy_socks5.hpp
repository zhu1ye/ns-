#pragma once

#include "config.hpp"
#include "forward_ops.hpp"
#include "net_utils.hpp"
#include <cstddef>
#include <cstdint>

namespace nxproxy::socks5 {

constexpr size_t kUdpIpv4HeaderSize = 10; // RSV(2) + FRAG(1) + ATYP(1) + IPv4(4) + PORT(2)

// Performs SOCKS5 TCP CONNECT on the game's real fd (via ForwardBsdClient).
// On success, fd is transparently tunneled to dst_ip_be:dst_port_be.
bool TcpConnect(ForwardBsdClient& fwd,
                s32 fd,
                u32 proxy_ip_be,
                u16 proxy_port,
                const ProxyProfile& profile,
                u32 dst_ip_be,
                u16 dst_port_be,
                u32 timeout_ms,
                bool was_nonblock,
                u32& out_errno);

// Maintains one persistent RFC 1928 UDP ASSOCIATE TCP control connection on our sysmodule's
// own bsd:s socket so the upstream proxy keeps a single persistent Full-Cone UDP relay port
// for the entire multiplayer session.
class UdpAssociation {
public:
    UdpAssociation() = default;
    ~UdpAssociation();

    UdpAssociation(const UdpAssociation&) = delete;
    UdpAssociation& operator=(const UdpAssociation&) = delete;

    bool Open(u32 proxy_ip_be, u16 proxy_port, const ProxyProfile& profile, u32 timeout_ms);
    void Close();

    bool IsActive() const { return m_ctrl_fd >= 0 && m_relay_ip_be != 0 && m_relay_port_be != 0; }
    bool CheckControlAlive(); // Non-blocking check whether proxy closed TCP control channel

    BsdSockAddrIn GetRelayAddr() const { return MakeBsdSockAddrIn(m_relay_ip_be, m_relay_port_be); }
    u32 GetRelayIpBe() const { return m_relay_ip_be; }
    u16 GetRelayPortBe() const { return m_relay_port_be; }
    u64 GetLastActivityNs() const { return m_last_activity_ns; }
    void TouchActivity() { m_last_activity_ns = armTicksToNs(armGetSystemTick()); }

private:
    int m_ctrl_fd        = -1;
    u32 m_relay_ip_be    = 0;
    u16 m_relay_port_be  = 0;
    u64 m_last_activity_ns = 0;
};

// RFC 1928 UDP datagram encapsulation / decapsulation
size_t WrapUdpDatagram(u32 dst_ip_be, u16 dst_port_be,
                       const u8* payload, size_t payload_len,
                       u8* out_buf, size_t out_cap);

bool UnwrapUdpDatagram(const u8* packet, size_t packet_len,
                       u32& out_src_ip_be, u16& out_src_port_be,
                       const u8*& out_payload, size_t& out_payload_len);

} // namespace nxproxy::socks5
