#include "proxy_ss.hpp"

#include <cstdlib>
#include <cstring>
#include <sys/socket.h>

namespace nxproxy::ss {

namespace {

constexpr size_t kSsIpv4HeaderSize = 7; // ATYP(1) + IPv4(4) + PORT(2)
constexpr size_t kPlainBufCap      = 16384;

} // namespace

TcpTunnel::~TcpTunnel() {
    Reset();
}

void TcpTunnel::Reset() {
    m_active = false;
    m_tx_salt_sent = false;
    m_rx_salt_got = false;
    m_addr_sent = false;
    m_plain_pos = 0;
    m_plain_len = 0;
    if (m_plain_buf) {
        std::free(m_plain_buf);
        m_plain_buf = nullptr;
        m_plain_cap = 0;
    }
}

bool TcpTunnel::Connect(ForwardBsdClient& fwd,
                        s32 fd,
                        u32 server_ip_be,
                        u16 server_port,
                        const ProxyProfile& profile,
                        u32 dst_ip_be,
                        u16 dst_port_be,
                        u32 timeout_ms,
                        bool was_nonblock,
                        u32& out_errno) {
    Reset();

    BsdSockAddrIn srv_addr = MakeBsdSockAddrIn(server_ip_be, HostToNet16(server_port));
    if (!fwd.ConnectWithTimeout(fd, srv_addr, timeout_ms, was_nonblock, out_errno)) {
        return false;
    }

    m_method  = profile.ss_method;
    m_key_len = crypto::GetSsKeySize(m_method);
    crypto::EvpBytesToKeyMd5(reinterpret_cast<const u8*>(profile.password),
                             std::strlen(profile.password),
                             m_master_key,
                             m_key_len);

    randomGet(m_tx_salt, m_key_len);
    crypto::DeriveSsSubkey(m_master_key, m_key_len, m_tx_salt, m_tx_subkey);
    std::memset(m_tx_nonce, 0, sizeof(m_tx_nonce));
    std::memset(m_rx_nonce, 0, sizeof(m_rx_nonce));

    m_dst_ip_be   = dst_ip_be;
    m_dst_port_be = dst_port_be;

    m_plain_buf = static_cast<u8*>(std::malloc(kPlainBufCap));
    if (!m_plain_buf) {
        out_errno = kBsdEConnRefused;
        return false;
    }
    m_plain_cap = kPlainBufCap;
    m_active = true;

    // Immediately transmit salt + target address header so server opens upstream TCP right away
    u8 addr_hdr[kSsIpv4HeaderSize];
    addr_hdr[0] = 0x01; // ATYP = IPv4
    std::memcpy(addr_hdr + 1, &m_dst_ip_be, 4);
    std::memcpy(addr_hdr + 5, &m_dst_port_be, 2);

    if (!fwd.SendAllWithTimeout(fd, m_tx_salt, m_key_len, timeout_ms, out_errno)) {
        Reset();
        return false;
    }
    m_tx_salt_sent = true;

    // Encrypt and send the 7-byte target address chunk
    u8 len_pt[2] = { 0x00, static_cast<u8>(kSsIpv4HeaderSize) };
    u8 frame[2 + crypto::kAeadTagSize + kSsIpv4HeaderSize + crypto::kAeadTagSize];
    crypto::AeadEncrypt(m_method, m_tx_subkey, m_tx_nonce, nullptr, 0, len_pt, 2, frame);
    crypto::IncrementNonceLe(m_tx_nonce);
    crypto::AeadEncrypt(m_method, m_tx_subkey, m_tx_nonce, nullptr, 0,
                        addr_hdr, kSsIpv4HeaderSize, frame + 2 + crypto::kAeadTagSize);
    crypto::IncrementNonceLe(m_tx_nonce);

    if (!fwd.SendAllWithTimeout(fd, frame, sizeof(frame), timeout_ms, out_errno)) {
        Reset();
        return false;
    }
    m_addr_sent = true;
    return true;
}

bool TcpTunnel::SendAeadChunk(ForwardBsdClient& fwd, s32 fd, const u8* pt, size_t pt_len, u32 /*flags*/, u32& out_errno) {
    // Allocate frame on stack for small writes, heap for large writes (up to 16KB)
    const size_t total = 2 + crypto::kAeadTagSize + pt_len + crypto::kAeadTagSize;
    u8 stack_buf[1536];
    u8* frame = stack_buf;
    bool heap = false;
    if (total > sizeof(stack_buf)) {
        frame = static_cast<u8*>(std::malloc(total));
        if (!frame) {
            out_errno = kBsdEAgain;
            return false;
        }
        heap = true;
    }

    u8 len_pt[2] = {
        static_cast<u8>((pt_len >> 8) & 0x3Fu),
        static_cast<u8>(pt_len & 0xFFu),
    };
    crypto::AeadEncrypt(m_method, m_tx_subkey, m_tx_nonce, nullptr, 0, len_pt, 2, frame);
    crypto::IncrementNonceLe(m_tx_nonce);
    crypto::AeadEncrypt(m_method, m_tx_subkey, m_tx_nonce, nullptr, 0,
                        pt, pt_len, frame + 2 + crypto::kAeadTagSize);
    crypto::IncrementNonceLe(m_tx_nonce);

    bool ok = fwd.SendAllWithTimeout(fd, frame, total, 5000, out_errno);
    if (heap) std::free(frame);
    return ok;
}

s32 TcpTunnel::SendEncrypted(ForwardBsdClient& fwd, s32 fd, const u8* data, size_t len, u32 flags, u32& out_errno) {
    out_errno = 0;
    if (!m_active) {
        out_errno = kBsdENotConn;
        return -1;
    }
    if (len == 0) return 0;

    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
        if (chunk > kMaxAeadChunkPayload) chunk = kMaxAeadChunkPayload;
        if (!SendAeadChunk(fwd, fd, data + sent, chunk, flags, out_errno)) {
            return (sent > 0) ? static_cast<s32>(sent) : -1;
        }
        sent += chunk;
    }
    return static_cast<s32>(sent);
}

bool TcpTunnel::RecvRawExact(ForwardBsdClient& fwd, s32 fd, u8* dst, size_t len, u32 flags, u32& out_errno) {
    size_t got = 0;
    bool nonblock = (flags & MSG_DONTWAIT) != 0;
    while (got < len) {
        // After receiving the first byte of an AEAD box, wait up to 5s for the rest of the frame
        // so we never leave the AEAD stream misaligned on a partial non-blocking read.
        if (got == 0 && nonblock) {
            auto r = fwd.Recv(fd, dst, len, flags);
            if (R_FAILED(r.ipc_rc)) {
                out_errno = kBsdEConnReset;
                return false;
            }
            if (r.ret < 0) {
                out_errno = r.bsd_errno;
                return false;
            }
            if (r.ret == 0) {
                out_errno = 0; // Clean EOF
                return false;
            }
            got += static_cast<size_t>(r.ret);
        } else {
            if (!fwd.RecvExactWithTimeout(fd, dst + got, len - got, 5000, out_errno)) {
                return false;
            }
            got = len;
        }
    }
    return true;
}

s32 TcpTunnel::RecvDecrypted(ForwardBsdClient& fwd, s32 fd, u8* out_buf, size_t max_len, u32 flags, u32& out_errno) {
    out_errno = 0;
    if (!m_active || !m_plain_buf) {
        out_errno = kBsdENotConn;
        return -1;
    }
    if (max_len == 0) return 0;

    // Serve already-decrypted bytes first
    if (m_plain_pos < m_plain_len) {
        size_t avail = m_plain_len - m_plain_pos;
        size_t take = (avail < max_len) ? avail : max_len;
        std::memcpy(out_buf, m_plain_buf + m_plain_pos, take);
        if ((flags & MSG_PEEK) == 0) {
            m_plain_pos += take;
            if (m_plain_pos == m_plain_len) {
                m_plain_pos = m_plain_len = 0;
            }
        }
        return static_cast<s32>(take);
    }

    // Receive server's salt once at start of RX stream
    if (!m_rx_salt_got) {
        u8 rx_salt[32] = {};
        if (!RecvRawExact(fwd, fd, rx_salt, m_key_len, flags, out_errno)) {
            return (out_errno == 0) ? 0 : -1;
        }
        crypto::DeriveSsSubkey(m_master_key, m_key_len, rx_salt, m_rx_subkey);
        std::memset(m_rx_nonce, 0, sizeof(m_rx_nonce));
        m_rx_salt_got = true;
    }

    // Read encrypted 2-byte length + 16-byte tag
    u8 enc_len[2 + crypto::kAeadTagSize];
    if (!RecvRawExact(fwd, fd, enc_len, sizeof(enc_len), flags, out_errno)) {
        return (out_errno == 0) ? 0 : -1;
    }

    u8 len_pt[2] = {};
    if (!crypto::AeadDecrypt(m_method, m_rx_subkey, m_rx_nonce, nullptr, 0,
                             enc_len, sizeof(enc_len), len_pt)) {
        out_errno = kBsdEConnReset;
        return -1;
    }
    crypto::IncrementNonceLe(m_rx_nonce);

    size_t payload_len = (static_cast<size_t>(len_pt[0] & 0x3Fu) << 8) | static_cast<size_t>(len_pt[1]);
    if (payload_len == 0 || payload_len > kMaxAeadChunkPayload || payload_len > m_plain_cap) {
        out_errno = kBsdEConnReset;
        return -1;
    }

    size_t enc_payload_len = payload_len + crypto::kAeadTagSize;
    u8* enc_payload = static_cast<u8*>(std::malloc(enc_payload_len));
    if (!enc_payload) {
        out_errno = kBsdEConnReset;
        return -1;
    }

    bool ok = fwd.RecvExactWithTimeout(fd, enc_payload, enc_payload_len, 5000, out_errno);
    if (!ok) {
        std::free(enc_payload);
        return -1;
    }

    bool dec_ok = crypto::AeadDecrypt(m_method, m_rx_subkey, m_rx_nonce, nullptr, 0,
                                      enc_payload, enc_payload_len, m_plain_buf);
    std::free(enc_payload);
    if (!dec_ok) {
        out_errno = kBsdEConnReset;
        return -1;
    }
    crypto::IncrementNonceLe(m_rx_nonce);

    m_plain_pos = 0;
    m_plain_len = payload_len;

    size_t take = (m_plain_len < max_len) ? m_plain_len : max_len;
    std::memcpy(out_buf, m_plain_buf, take);
    if ((flags & MSG_PEEK) == 0) {
        m_plain_pos = take;
        if (m_plain_pos == m_plain_len) {
            m_plain_pos = m_plain_len = 0;
        }
    }
    return static_cast<s32>(take);
}

size_t WrapUdpPacket(const ProxyProfile& profile,
                     u32 dst_ip_be, u16 dst_port_be,
                     const u8* payload, size_t payload_len,
                     u8* out_buf, size_t out_cap) {
    size_t key_len = crypto::GetSsKeySize(profile.ss_method);
    size_t pt_len  = kSsIpv4HeaderSize + payload_len;
    size_t total   = key_len + pt_len + crypto::kAeadTagSize;
    if (total > out_cap || pt_len > kMaxUdpPayload + kSsIpv4HeaderSize) {
        return 0;
    }

    u8 master_key[32];
    crypto::EvpBytesToKeyMd5(reinterpret_cast<const u8*>(profile.password),
                             std::strlen(profile.password),
                             master_key, key_len);

    // Fresh random salt per UDP packet -> zero state desync on packet loss!
    u8* salt = out_buf;
    randomGet(salt, key_len);

    u8 subkey[32];
    crypto::DeriveSsSubkey(master_key, key_len, salt, subkey);

    u8 pt[kSsIpv4HeaderSize + kMaxUdpPayload];
    pt[0] = 0x01; // ATYP = IPv4
    std::memcpy(pt + 1, &dst_ip_be, 4);
    std::memcpy(pt + 5, &dst_port_be, 2);
    if (payload_len > 0) {
        std::memcpy(pt + kSsIpv4HeaderSize, payload, payload_len);
    }

    static constexpr u8 kZeroNonce[crypto::kAeadNonceSize] = {};
    crypto::AeadEncrypt(profile.ss_method, subkey, kZeroNonce, nullptr, 0,
                        pt, pt_len, out_buf + key_len);
    return total;
}

bool UnwrapUdpPacket(const ProxyProfile& profile,
                     const u8* packet, size_t packet_len,
                     u32& out_src_ip_be, u16& out_src_port_be,
                     u8* out_payload, size_t out_cap, size_t& out_payload_len) {
    size_t key_len = crypto::GetSsKeySize(profile.ss_method);
    if (packet_len < key_len + crypto::kAeadTagSize + kSsIpv4HeaderSize) {
        return false;
    }
    size_t ct_and_tag_len = packet_len - key_len;
    size_t pt_len = ct_and_tag_len - crypto::kAeadTagSize;
    if (pt_len > kSsIpv4HeaderSize + kMaxUdpPayload) {
        return false;
    }

    u8 master_key[32];
    crypto::EvpBytesToKeyMd5(reinterpret_cast<const u8*>(profile.password),
                             std::strlen(profile.password),
                             master_key, key_len);

    u8 subkey[32];
    crypto::DeriveSsSubkey(master_key, key_len, packet, subkey);

    u8 pt[kSsIpv4HeaderSize + kMaxUdpPayload];
    static constexpr u8 kZeroNonce[crypto::kAeadNonceSize] = {};
    if (!crypto::AeadDecrypt(profile.ss_method, subkey, kZeroNonce, nullptr, 0,
                             packet + key_len, ct_and_tag_len, pt)) {
        return false;
    }

    if (pt[0] != 0x01 || pt_len < kSsIpv4HeaderSize) {
        return false;
    }

    std::memcpy(&out_src_ip_be, pt + 1, 4);
    std::memcpy(&out_src_port_be, pt + 5, 2);
    size_t data_len = pt_len - kSsIpv4HeaderSize;
    if (data_len > out_cap) {
        data_len = out_cap;
    }
    if (data_len > 0) {
        std::memcpy(out_payload, pt + kSsIpv4HeaderSize, data_len);
    }
    out_payload_len = data_len;
    return true;
}

} // namespace nxproxy::ss
