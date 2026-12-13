#pragma once

#include "config.hpp"
#include "crypto_aead.hpp"
#include "forward_ops.hpp"
#include "net_utils.hpp"
#include <cstddef>
#include <cstdint>

namespace nxproxy::ss {

constexpr size_t kMaxAeadChunkPayload = 0x3FFF; // 16383 bytes (Shadowsocks AEAD spec)
constexpr size_t kMaxUdpPayload       = 2048;

// Per-socket Shadowsocks AEAD TCP stream state (supports chacha20-ietf-poly1305 / aes-256-gcm / aes-128-gcm)
class TcpTunnel {
public:
    TcpTunnel() = default;
    ~TcpTunnel();

    TcpTunnel(const TcpTunnel&) = delete;
    TcpTunnel& operator=(const TcpTunnel&) = delete;

    // Connects underlying fd to SS server and initializes TX crypto state (target address header queued)
    bool Connect(ForwardBsdClient& fwd,
                 s32 fd,
                 u32 server_ip_be,
                 u16 server_port,
                 const ProxyProfile& profile,
                 u32 dst_ip_be,
                 u16 dst_port_be,
                 u32 timeout_ms,
                 bool was_nonblock,
                 u32& out_errno);

    void Reset();

    bool IsActive() const { return m_active; }
    bool HasBufferedPlaintext() const { return m_plain_pos < m_plain_len; }

    s32 SendEncrypted(ForwardBsdClient& fwd, s32 fd, const u8* data, size_t len, u32 flags, u32& out_errno);
    s32 RecvDecrypted(ForwardBsdClient& fwd, s32 fd, u8* out_buf, size_t max_len, u32 flags, u32& out_errno);

private:
    bool SendAeadChunk(ForwardBsdClient& fwd, s32 fd, const u8* pt, size_t pt_len, u32 flags, u32& out_errno);
    bool RecvRawExact(ForwardBsdClient& fwd, s32 fd, u8* dst, size_t len, u32 flags, u32& out_errno);

    bool     m_active        = false;
    SsMethod m_method        = SsMethod::ChaCha20IetfPoly1305;
    size_t   m_key_len       = 32;
    u8       m_master_key[32] = {};

    u8       m_tx_subkey[32]  = {};
    u8       m_tx_nonce[crypto::kAeadNonceSize] = {};
    bool     m_tx_salt_sent   = false;
    u8       m_tx_salt[32]    = {};

    u8       m_rx_subkey[32]  = {};
    u8       m_rx_nonce[crypto::kAeadNonceSize] = {};
    bool     m_rx_salt_got    = false;

    u32      m_dst_ip_be      = 0;
    u16      m_dst_port_be    = 0;
    bool     m_addr_sent      = false;

    // Heap-allocated only when an SS TCP socket is actually active (keeps idle RAM near 0)
    u8*      m_plain_buf      = nullptr;
    size_t   m_plain_cap      = 0;
    size_t   m_plain_pos      = 0;
    size_t   m_plain_len      = 0;
};

// Stateless Full-Cone Shadowsocks AEAD UDP encapsulation / decapsulation
size_t WrapUdpPacket(const ProxyProfile& profile,
                     u32 dst_ip_be, u16 dst_port_be,
                     const u8* payload, size_t payload_len,
                     u8* out_buf, size_t out_cap);

bool UnwrapUdpPacket(const ProxyProfile& profile,
                     const u8* packet, size_t packet_len,
                     u32& out_src_ip_be, u16& out_src_port_be,
                     u8* out_payload, size_t out_cap, size_t& out_payload_len);

} // namespace nxproxy::ss
