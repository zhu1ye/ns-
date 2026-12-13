#include "crypto_aead.hpp"

#include <cstring>

namespace nxproxy::crypto {

namespace {

inline u32 Load32Le(const u8* p) {
    return static_cast<u32>(p[0]) |
           (static_cast<u32>(p[1]) << 8) |
           (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline void Store32Le(u8* p, u32 v) {
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

inline void Store64Le(u8* p, u64 v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
    }
}

inline u32 Load32Be(const u8* p) {
    return (static_cast<u32>(p[0]) << 24) |
           (static_cast<u32>(p[1]) << 16) |
           (static_cast<u32>(p[2]) << 8) |
           static_cast<u32>(p[3]);
}

inline void Store32Be(u8* p, u32 v) {
    p[0] = static_cast<u8>((v >> 24) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

inline u64 Load64Be(const u8* p) {
    return (static_cast<u64>(Load32Be(p)) << 32) | static_cast<u64>(Load32Be(p + 4));
}

inline void Store64Be(u8* p, u64 v) {
    Store32Be(p, static_cast<u32>(v >> 32));
    Store32Be(p + 4, static_cast<u32>(v & 0xFFFFFFFFu));
}

inline u32 Rotl32(u32 v, unsigned int n) {
    return (v << n) | (v >> (32u - n));
}

// ============================================================================
// MD5 (RFC 1321) — used solely for Shadowsocks EVP_BytesToKey
// ============================================================================
struct Md5Ctx {
    u32 state[4];
    u64 count_bytes;
    u8  buf[64];
};

constexpr u32 kMd5K[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
};

constexpr u8 kMd5S[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
};

void Md5Transform(u32 state[4], const u8 block[64]) {
    u32 M[16];
    for (int i = 0; i < 16; ++i) M[i] = Load32Le(block + i * 4);
    u32 A = state[0], B = state[1], C = state[2], D = state[3];
    for (int i = 0; i < 64; ++i) {
        u32 F = 0;
        int g = 0;
        if (i < 16) {
            F = (B & C) | ((~B) & D);
            g = i;
        } else if (i < 32) {
            F = (D & B) | ((~D) & C);
            g = (5 * i + 1) & 15;
        } else if (i < 48) {
            F = B ^ C ^ D;
            g = (3 * i + 5) & 15;
        } else {
            F = C ^ (B | (~D));
            g = (7 * i) & 15;
        }
        u32 tmp = D;
        D = C;
        C = B;
        B = B + Rotl32(A + F + kMd5K[i] + M[g], kMd5S[i]);
        A = tmp;
    }
    state[0] += A;
    state[1] += B;
    state[2] += C;
    state[3] += D;
}

void Md5Init(Md5Ctx& ctx) {
    ctx.state[0] = 0x67452301u;
    ctx.state[1] = 0xefcdab89u;
    ctx.state[2] = 0x98badcfeu;
    ctx.state[3] = 0x10325476u;
    ctx.count_bytes = 0;
}

void Md5Update(Md5Ctx& ctx, const u8* data, size_t len) {
    size_t idx = static_cast<size_t>(ctx.count_bytes & 63u);
    ctx.count_bytes += len;
    size_t i = 0;
    if (idx > 0) {
        size_t take = 64 - idx;
        if (take > len) take = len;
        std::memcpy(ctx.buf + idx, data, take);
        idx += take;
        i += take;
        if (idx == 64) {
            Md5Transform(ctx.state, ctx.buf);
            idx = 0;
        }
    }
    while (i + 64 <= len) {
        Md5Transform(ctx.state, data + i);
        i += 64;
    }
    if (i < len) {
        std::memcpy(ctx.buf, data + i, len - i);
    }
}

void Md5Final(Md5Ctx& ctx, u8 out[16]) {
    u64 bit_len = ctx.count_bytes * 8ULL;
    u8 pad = 0x80;
    Md5Update(ctx, &pad, 1);
    u8 zero = 0x00;
    while ((ctx.count_bytes & 63u) != 56u) {
        Md5Update(ctx, &zero, 1);
    }
    u8 len_le[8];
    Store64Le(len_le, bit_len);
    Md5Update(ctx, len_le, 8);
    for (int i = 0; i < 4; ++i) Store32Le(out + i * 4, ctx.state[i]);
}

// ============================================================================
// SHA-1 (FIPS 180-4) & HMAC-SHA1
// ============================================================================
struct Sha1Ctx {
    u32 state[5];
    u64 count_bytes;
    u8  buf[64];
};

void Sha1Transform(u32 state[5], const u8 block[64]) {
    u32 w[80];
    for (int i = 0; i < 16; ++i) w[i] = Load32Be(block + i * 4);
    for (int i = 16; i < 80; ++i) w[i] = Rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    u32 a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; ++i) {
        u32 f = 0, k = 0;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        u32 tmp = Rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = Rotl32(b, 30);
        b = a;
        a = tmp;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

void Sha1Init(Sha1Ctx& ctx) {
    ctx.state[0] = 0x67452301u;
    ctx.state[1] = 0xEFCDAB89u;
    ctx.state[2] = 0x98BADCFEu;
    ctx.state[3] = 0x10325476u;
    ctx.state[4] = 0xC3D2E1F0u;
    ctx.count_bytes = 0;
}

void Sha1Update(Sha1Ctx& ctx, const u8* data, size_t len) {
    size_t idx = static_cast<size_t>(ctx.count_bytes & 63u);
    ctx.count_bytes += len;
    size_t i = 0;
    if (idx > 0) {
        size_t take = 64 - idx;
        if (take > len) take = len;
        std::memcpy(ctx.buf + idx, data, take);
        idx += take;
        i += take;
        if (idx == 64) {
            Sha1Transform(ctx.state, ctx.buf);
            idx = 0;
        }
    }
    while (i + 64 <= len) {
        Sha1Transform(ctx.state, data + i);
        i += 64;
    }
    if (i < len) {
        std::memcpy(ctx.buf, data + i, len - i);
    }
}

void Sha1Final(Sha1Ctx& ctx, u8 out[20]) {
    u64 bit_len = ctx.count_bytes * 8ULL;
    u8 pad = 0x80;
    Sha1Update(ctx, &pad, 1);
    u8 zero = 0x00;
    while ((ctx.count_bytes & 63u) != 56u) {
        Sha1Update(ctx, &zero, 1);
    }
    u8 len_be[8];
    Store64Be(len_be, bit_len);
    Sha1Update(ctx, len_be, 8);
    for (int i = 0; i < 5; ++i) Store32Be(out + i * 4, ctx.state[i]);
}

void HmacSha1(const u8* key, size_t key_len,
              const u8* data, size_t data_len,
              u8 out[20]) {
    u8 k_pad[64] = {};
    if (key_len > 64) {
        Sha1Ctx c;
        Sha1Init(c);
        Sha1Update(c, key, key_len);
        Sha1Final(c, k_pad);
    } else if (key_len > 0) {
        std::memcpy(k_pad, key, key_len);
    }

    u8 i_pad[64], o_pad[64];
    for (int i = 0; i < 64; ++i) {
        i_pad[i] = static_cast<u8>(k_pad[i] ^ 0x36u);
        o_pad[i] = static_cast<u8>(k_pad[i] ^ 0x5Cu);
    }

    u8 inner[20];
    Sha1Ctx ci;
    Sha1Init(ci);
    Sha1Update(ci, i_pad, 64);
    if (data_len > 0) Sha1Update(ci, data, data_len);
    Sha1Final(ci, inner);

    Sha1Ctx co;
    Sha1Init(co);
    Sha1Update(co, o_pad, 64);
    Sha1Update(co, inner, 20);
    Sha1Final(co, out);
}

// ============================================================================
// ChaCha20-IETF & Poly1305 (RFC 8439)
// ============================================================================
inline void QuarterRound(u32& a, u32& b, u32& c, u32& d) {
    a += b; d ^= a; d = Rotl32(d, 16);
    c += d; b ^= c; b = Rotl32(b, 12);
    a += b; d ^= a; d = Rotl32(d, 8);
    c += d; b ^= c; b = Rotl32(b, 7);
}

void ChaCha20Block(const u8 key[32], u32 counter, const u8 nonce[12], u8 out[64]) {
    u32 state[16];
    state[0]  = 0x61707865u;
    state[1]  = 0x3320646eu;
    state[2]  = 0x79622d32u;
    state[3]  = 0x6b206574u;
    for (int i = 0; i < 8; ++i) state[4 + i] = Load32Le(key + i * 4);
    state[12] = counter;
    state[13] = Load32Le(nonce + 0);
    state[14] = Load32Le(nonce + 4);
    state[15] = Load32Le(nonce + 8);

    u32 x[16];
    std::memcpy(x, state, sizeof(x));

    for (int i = 0; i < 10; ++i) {
        QuarterRound(x[0], x[4], x[8],  x[12]);
        QuarterRound(x[1], x[5], x[9],  x[13]);
        QuarterRound(x[2], x[6], x[10], x[14]);
        QuarterRound(x[3], x[7], x[11], x[15]);
        QuarterRound(x[0], x[5], x[10], x[15]);
        QuarterRound(x[1], x[6], x[11], x[12]);
        QuarterRound(x[2], x[7], x[8],  x[13]);
        QuarterRound(x[3], x[4], x[9],  x[14]);
    }

    for (int i = 0; i < 16; ++i) {
        Store32Le(out + i * 4, x[i] + state[i]);
    }
}

void ChaCha20Xor(const u8 key[32], u32 counter, const u8 nonce[12],
                 const u8* in, u8* out, size_t len) {
    u8 keystream[64];
    size_t offset = 0;
    while (offset < len) {
        ChaCha20Block(key, counter++, nonce, keystream);
        size_t chunk = len - offset;
        if (chunk > 64) chunk = 64;
        for (size_t i = 0; i < chunk; ++i) {
            out[offset + i] = static_cast<u8>(in[offset + i] ^ keystream[i]);
        }
        offset += chunk;
    }
}

struct Poly1305Ctx {
    u32 r[5];
    u32 h[5];
    u32 pad[4];
    u8  buf[16];
    size_t leftover;
};

void Poly1305Init(Poly1305Ctx& st, const u8 key[32]) {
    st.r[0] = (Load32Le(key + 0)     ) & 0x3ffffffu;
    st.r[1] = (Load32Le(key + 3) >> 2) & 0x3ffff03u;
    st.r[2] = (Load32Le(key + 6) >> 4) & 0x3ffc0ffu;
    st.r[3] = (Load32Le(key + 9) >> 6) & 0x3f03fffu;
    st.r[4] = (Load32Le(key + 12)>> 8) & 0x00fffffu;

    st.h[0] = st.h[1] = st.h[2] = st.h[3] = st.h[4] = 0;

    st.pad[0] = Load32Le(key + 16);
    st.pad[1] = Load32Le(key + 20);
    st.pad[2] = Load32Le(key + 24);
    st.pad[3] = Load32Le(key + 28);
    st.leftover = 0;
}

void Poly1305Blocks(Poly1305Ctx& st, const u8* m, size_t bytes, bool is_final) {
    const u32 hibit = is_final ? 0u : (1u << 24);
    u32 r0 = st.r[0], r1 = st.r[1], r2 = st.r[2], r3 = st.r[3], r4 = st.r[4];
    u32 s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
    u32 h0 = st.h[0], h1 = st.h[1], h2 = st.h[2], h3 = st.h[3], h4 = st.h[4];

    while (bytes >= 16) {
        h0 += (Load32Le(m + 0)     ) & 0x3ffffffu;
        h1 += (Load32Le(m + 3) >> 2) & 0x3ffffffu;
        h2 += (Load32Le(m + 6) >> 4) & 0x3ffffffu;
        h3 += (Load32Le(m + 9) >> 6) & 0x3ffffffu;
        h4 += (Load32Le(m + 12)>> 8) | hibit;

        u64 d0 = static_cast<u64>(h0) * r0 + static_cast<u64>(h1) * s4 + static_cast<u64>(h2) * s3 + static_cast<u64>(h3) * s2 + static_cast<u64>(h4) * s1;
        u64 d1 = static_cast<u64>(h0) * r1 + static_cast<u64>(h1) * r0 + static_cast<u64>(h2) * s4 + static_cast<u64>(h3) * s3 + static_cast<u64>(h4) * s2;
        u64 d2 = static_cast<u64>(h0) * r2 + static_cast<u64>(h1) * r1 + static_cast<u64>(h2) * r0 + static_cast<u64>(h3) * s4 + static_cast<u64>(h4) * s3;
        u64 d3 = static_cast<u64>(h0) * r3 + static_cast<u64>(h1) * r2 + static_cast<u64>(h2) * r1 + static_cast<u64>(h3) * r0 + static_cast<u64>(h4) * s4;
        u64 d4 = static_cast<u64>(h0) * r4 + static_cast<u64>(h1) * r3 + static_cast<u64>(h2) * r2 + static_cast<u64>(h3) * r1 + static_cast<u64>(h4) * r0;

        u32 c;
        c = static_cast<u32>(d0 >> 26); h0 = static_cast<u32>(d0) & 0x3ffffffu;
        d1 += c; c = static_cast<u32>(d1 >> 26); h1 = static_cast<u32>(d1) & 0x3ffffffu;
        d2 += c; c = static_cast<u32>(d2 >> 26); h2 = static_cast<u32>(d2) & 0x3ffffffu;
        d3 += c; c = static_cast<u32>(d3 >> 26); h3 = static_cast<u32>(d3) & 0x3ffffffu;
        d4 += c; c = static_cast<u32>(d4 >> 26); h4 = static_cast<u32>(d4) & 0x3ffffffu;
        h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
        h1 += c;

        m += 16;
        bytes -= 16;
    }

    st.h[0] = h0; st.h[1] = h1; st.h[2] = h2; st.h[3] = h3; st.h[4] = h4;
}

void Poly1305Update(Poly1305Ctx& st, const u8* m, size_t bytes) {
    if (st.leftover > 0) {
        size_t want = 16 - st.leftover;
        if (want > bytes) want = bytes;
        std::memcpy(st.buf + st.leftover, m, want);
        bytes -= want;
        m += want;
        st.leftover += want;
        if (st.leftover < 16) return;
        Poly1305Blocks(st, st.buf, 16, false);
        st.leftover = 0;
    }
    if (bytes >= 16) {
        size_t want = bytes & ~static_cast<size_t>(15);
        Poly1305Blocks(st, m, want, false);
        m += want;
        bytes -= want;
    }
    if (bytes > 0) {
        std::memcpy(st.buf, m, bytes);
        st.leftover = bytes;
    }
}

void Poly1305Finish(Poly1305Ctx& st, u8 mac[16]) {
    if (st.leftover > 0) {
        size_t i = st.leftover;
        st.buf[i++] = 1;
        while (i < 16) st.buf[i++] = 0;
        Poly1305Blocks(st, st.buf, 16, true);
    }

    u32 h0 = st.h[0], h1 = st.h[1], h2 = st.h[2], h3 = st.h[3], h4 = st.h[4];
    u32 c;
    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    // Compute h - (2^130 - 5) = h + 5 - 2^130
    u32 g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    u32 g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    u32 g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    u32 g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    u32 g4 = h4 + c - (1u << 26);

    u32 mask = (g4 >> 31) - 1u; // 0xFFFFFFFF if h >= p else 0
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    // Pack to 32-bit words and add pad
    u64 f;
    u32 w0 = (h0      ) | (h1 << 26);
    u32 w1 = (h1 >>  6) | (h2 << 20);
    u32 w2 = (h2 >> 12) | (h3 << 14);
    u32 w3 = (h3 >> 18) | (h4 <<  8);

    f = static_cast<u64>(w0) + st.pad[0];                w0 = static_cast<u32>(f);
    f = static_cast<u64>(w1) + st.pad[1] + (f >> 32);    w1 = static_cast<u32>(f);
    f = static_cast<u64>(w2) + st.pad[2] + (f >> 32);    w2 = static_cast<u32>(f);
    f = static_cast<u64>(w3) + st.pad[3] + (f >> 32);    w3 = static_cast<u32>(f);

    Store32Le(mac +  0, w0);
    Store32Le(mac +  4, w1);
    Store32Le(mac +  8, w2);
    Store32Le(mac + 12, w3);
}

void ComputeChaChaPolyTag(const u8 key[32], const u8 nonce[12],
                          const u8* aad, size_t aad_len,
                          const u8* ct, size_t ct_len,
                          u8 tag_out[16]) {
    u8 otk[64];
    ChaCha20Block(key, 0, nonce, otk);

    Poly1305Ctx p;
    Poly1305Init(p, otk);

    static constexpr u8 kZeros[16] = {};
    if (aad_len > 0) {
        Poly1305Update(p, aad, aad_len);
        size_t rem = aad_len & 15u;
        if (rem) Poly1305Update(p, kZeros, 16 - rem);
    }
    if (ct_len > 0) {
        Poly1305Update(p, ct, ct_len);
        size_t rem = ct_len & 15u;
        if (rem) Poly1305Update(p, kZeros, 16 - rem);
    }
    u8 lens[16];
    Store64Le(lens + 0, static_cast<u64>(aad_len));
    Store64Le(lens + 8, static_cast<u64>(ct_len));
    Poly1305Update(p, lens, 16);
    Poly1305Finish(p, tag_out);
}

// ============================================================================
// AES-128 / AES-256 + GCM (FIPS 197 + NIST SP 800-38D)
// ============================================================================
constexpr u8 kAesSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

constexpr u8 kAesRcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
};

struct AesKeySchedule {
    u32 rk[60];
    int nr;
};

inline u32 AesSubWord(u32 w) {
    return (static_cast<u32>(kAesSbox[(w >> 24) & 0xFFu]) << 24) |
           (static_cast<u32>(kAesSbox[(w >> 16) & 0xFFu]) << 16) |
           (static_cast<u32>(kAesSbox[(w >> 8)  & 0xFFu]) << 8)  |
           (static_cast<u32>(kAesSbox[ w        & 0xFFu]));
}

inline u8 Xtime(u8 x) {
    return static_cast<u8>((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

void AesExpandKey(AesKeySchedule& ks, const u8* key, size_t key_len) {
    int nk = static_cast<int>(key_len / 4); // 4 (128-bit) or 8 (256-bit)
    ks.nr = nk + 6;                         // 10 or 14
    int total_words = 4 * (ks.nr + 1);
    for (int i = 0; i < nk; ++i) {
        ks.rk[i] = Load32Be(key + i * 4);
    }
    for (int i = nk; i < total_words; ++i) {
        u32 tmp = ks.rk[i - 1];
        if ((i % nk) == 0) {
            tmp = AesSubWord(Rotl32(tmp, 8)) ^ (static_cast<u32>(kAesRcon[i / nk]) << 24);
        } else if (nk > 6 && (i % nk) == 4) {
            tmp = AesSubWord(tmp);
        }
        ks.rk[i] = ks.rk[i - nk] ^ tmp;
    }
}

void AesEncryptBlock(const AesKeySchedule& ks, const u8 in[16], u8 out[16]) {
    u8 s[16];
    std::memcpy(s, in, 16);

    auto add_round_key = [&](int round) {
        for (int c = 0; c < 4; ++c) {
            u32 w = ks.rk[round * 4 + c];
            s[c * 4 + 0] ^= static_cast<u8>((w >> 24) & 0xFFu);
            s[c * 4 + 1] ^= static_cast<u8>((w >> 16) & 0xFFu);
            s[c * 4 + 2] ^= static_cast<u8>((w >> 8)  & 0xFFu);
            s[c * 4 + 3] ^= static_cast<u8>(w & 0xFFu);
        }
    };

    add_round_key(0);

    for (int r = 1; r <= ks.nr; ++r) {
        // SubBytes
        for (int i = 0; i < 16; ++i) s[i] = kAesSbox[s[i]];

        // ShiftRows (column-major layout: s[col*4 + row])
        u8 t;
        // row 1
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        // row 2
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        // row 3
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        // MixColumns (all rounds except final)
        if (r < ks.nr) {
            for (int c = 0; c < 4; ++c) {
                u8* col = s + c * 4;
                u8 a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                u8 tx = static_cast<u8>(a0 ^ a1 ^ a2 ^ a3);
                col[0] ^= tx ^ Xtime(static_cast<u8>(a0 ^ a1));
                col[1] ^= tx ^ Xtime(static_cast<u8>(a1 ^ a2));
                col[2] ^= tx ^ Xtime(static_cast<u8>(a2 ^ a3));
                col[3] ^= tx ^ Xtime(static_cast<u8>(a3 ^ a0));
            }
        }

        add_round_key(r);
    }

    std::memcpy(out, s, 16);
}

void Gf128Mul(u8 x[16], const u8 h[16]) {
    u64 zh = 0, zl = 0;
    u64 vh = Load64Be(h);
    u64 vl = Load64Be(h + 8);

    for (int i = 0; i < 16; ++i) {
        u8 xb = x[i];
        for (int bit = 7; bit >= 0; --bit) {
            if ((xb >> bit) & 1u) {
                zh ^= vh;
                zl ^= vl;
            }
            u64 lsb = vl & 1ULL;
            vl = (vl >> 1) | (vh << 63);
            vh >>= 1;
            if (lsb) {
                vh ^= 0xE100000000000000ULL;
            }
        }
    }
    Store64Be(x, zh);
    Store64Be(x + 8, zl);
}

void GhashUpdate(u8 y[16], const u8 h[16], const u8* data, size_t len) {
    size_t offset = 0;
    while (offset + 16 <= len) {
        for (int i = 0; i < 16; ++i) y[i] ^= data[offset + i];
        Gf128Mul(y, h);
        offset += 16;
    }
    if (offset < len) {
        size_t rem = len - offset;
        for (size_t i = 0; i < rem; ++i) y[i] ^= data[offset + i];
        Gf128Mul(y, h);
    }
}

void AesGctr(const AesKeySchedule& ks, const u8 icb[16],
             const u8* in, u8* out, size_t len) {
    u8 cb[16];
    std::memcpy(cb, icb, 16);
    u8 ks_blk[16];
    size_t offset = 0;
    while (offset < len) {
        AesEncryptBlock(ks, cb, ks_blk);
        // inc32 on rightmost 32-bit big-endian counter
        u32 ctr = Load32Be(cb + 12) + 1u;
        Store32Be(cb + 12, ctr);

        size_t chunk = len - offset;
        if (chunk > 16) chunk = 16;
        for (size_t i = 0; i < chunk; ++i) {
            out[offset + i] = static_cast<u8>(in[offset + i] ^ ks_blk[i]);
        }
        offset += chunk;
    }
}

void AesGcmTag(const AesKeySchedule& ks, const u8 h[16], const u8 j0[16],
               const u8* aad, size_t aad_len,
               const u8* ct, size_t ct_len,
               u8 tag_out[16]) {
    u8 y[16] = {};
    if (aad_len > 0) GhashUpdate(y, h, aad, aad_len);
    if (ct_len > 0)  GhashUpdate(y, h, ct, ct_len);
    u8 len_blk[16];
    Store64Be(len_blk, static_cast<u64>(aad_len) * 8ULL);
    Store64Be(len_blk + 8, static_cast<u64>(ct_len) * 8ULL);
    GhashUpdate(y, h, len_blk, 16);

    u8 ej0[16];
    AesEncryptBlock(ks, j0, ej0);
    for (int i = 0; i < 16; ++i) tag_out[i] = static_cast<u8>(y[i] ^ ej0[i]);
}

} // namespace

size_t GetSsKeySize(SsMethod method) {
    switch (method) {
        case SsMethod::Aes128Gcm:            return 16;
        case SsMethod::Aes256Gcm:            return 32;
        case SsMethod::ChaCha20IetfPoly1305: return 32;
    }
    return 32;
}

void EvpBytesToKeyMd5(const u8* password, size_t pass_len, u8* key_out, size_t key_len) {
    u8 digest[16];
    size_t produced = 0;
    bool first = true;
    while (produced < key_len) {
        Md5Ctx ctx;
        Md5Init(ctx);
        if (!first) {
            Md5Update(ctx, digest, 16);
        }
        Md5Update(ctx, password, pass_len);
        Md5Final(ctx, digest);
        first = false;

        size_t take = key_len - produced;
        if (take > 16) take = 16;
        std::memcpy(key_out + produced, digest, take);
        produced += take;
    }
}

void HkdfSha1(const u8* salt, size_t salt_len,
              const u8* ikm, size_t ikm_len,
              const u8* info, size_t info_len,
              u8* okm, size_t okm_len) {
    u8 prk[20];
    HmacSha1(salt, salt_len, ikm, ikm_len, prk);

    u8 t_prev[20];
    size_t t_prev_len = 0;
    size_t produced = 0;
    u8 counter = 1;

    // Max input to expand HMAC: 20 + info_len + 1 (always <= 128 for ss-subkey)
    u8 msg[128];
    while (produced < okm_len) {
        size_t pos = 0;
        if (t_prev_len > 0) {
            std::memcpy(msg + pos, t_prev, t_prev_len);
            pos += t_prev_len;
        }
        if (info_len > 0 && pos + info_len + 1 <= sizeof(msg)) {
            std::memcpy(msg + pos, info, info_len);
            pos += info_len;
        }
        msg[pos++] = counter++;
        HmacSha1(prk, 20, msg, pos, t_prev);
        t_prev_len = 20;

        size_t take = okm_len - produced;
        if (take > 20) take = 20;
        std::memcpy(okm + produced, t_prev, take);
        produced += take;
    }
}

void DeriveSsSubkey(const u8* master_key, size_t key_len,
                    const u8* salt, u8* subkey_out) {
    static constexpr const u8 kInfo[] = {'s','s','-','s','u','b','k','e','y'};
    HkdfSha1(salt, key_len, master_key, key_len, kInfo, sizeof(kInfo), subkey_out, key_len);
}

void IncrementNonceLe(u8 nonce[kAeadNonceSize]) {
    u16 carry = 1;
    for (size_t i = 0; i < kAeadNonceSize && carry; ++i) {
        u16 sum = static_cast<u16>(nonce[i]) + carry;
        nonce[i] = static_cast<u8>(sum & 0xFFu);
        carry = sum >> 8;
    }
}

bool ConstantTimeEqual(const u8* a, const u8* b, size_t len) {
    u8 diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<u8>(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool AeadEncrypt(SsMethod method,
                 const u8* key,
                 const u8* nonce,
                 const u8* aad, size_t aad_len,
                 const u8* plaintext, size_t pt_len,
                 u8* ciphertext_and_tag_out) {
    if (method == SsMethod::ChaCha20IetfPoly1305) {
        if (pt_len > 0) {
            ChaCha20Xor(key, 1, nonce, plaintext, ciphertext_and_tag_out, pt_len);
        }
        ComputeChaChaPolyTag(key, nonce, aad, aad_len,
                             ciphertext_and_tag_out, pt_len,
                             ciphertext_and_tag_out + pt_len);
        return true;
    }

    size_t key_len = (method == SsMethod::Aes128Gcm) ? 16 : 32;
    AesKeySchedule ks;
    AesExpandKey(ks, key, key_len);

    u8 zero_blk[16] = {};
    u8 h[16];
    AesEncryptBlock(ks, zero_blk, h);

    u8 j0[16];
    std::memcpy(j0, nonce, 12);
    Store32Be(j0 + 12, 1u);

    u8 icb[16];
    std::memcpy(icb, nonce, 12);
    Store32Be(icb + 12, 2u);

    if (pt_len > 0) {
        AesGctr(ks, icb, plaintext, ciphertext_and_tag_out, pt_len);
    }
    AesGcmTag(ks, h, j0, aad, aad_len,
              ciphertext_and_tag_out, pt_len,
              ciphertext_and_tag_out + pt_len);
    return true;
}

bool AeadDecrypt(SsMethod method,
                 const u8* key,
                 const u8* nonce,
                 const u8* aad, size_t aad_len,
                 const u8* ciphertext_and_tag, size_t ct_and_tag_len,
                 u8* plaintext_out) {
    if (ct_and_tag_len < kAeadTagSize) return false;
    size_t ct_len = ct_and_tag_len - kAeadTagSize;
    const u8* tag = ciphertext_and_tag + ct_len;

    if (method == SsMethod::ChaCha20IetfPoly1305) {
        u8 expected_tag[16];
        ComputeChaChaPolyTag(key, nonce, aad, aad_len,
                             ciphertext_and_tag, ct_len, expected_tag);
        if (!ConstantTimeEqual(tag, expected_tag, kAeadTagSize)) {
            return false;
        }
        if (ct_len > 0) {
            ChaCha20Xor(key, 1, nonce, ciphertext_and_tag, plaintext_out, ct_len);
        }
        return true;
    }

    size_t key_len = (method == SsMethod::Aes128Gcm) ? 16 : 32;
    AesKeySchedule ks;
    AesExpandKey(ks, key, key_len);

    u8 zero_blk[16] = {};
    u8 h[16];
    AesEncryptBlock(ks, zero_blk, h);

    u8 j0[16];
    std::memcpy(j0, nonce, 12);
    Store32Be(j0 + 12, 1u);

    u8 expected_tag[16];
    AesGcmTag(ks, h, j0, aad, aad_len, ciphertext_and_tag, ct_len, expected_tag);
    if (!ConstantTimeEqual(tag, expected_tag, kAeadTagSize)) {
        return false;
    }

    u8 icb[16];
    std::memcpy(icb, nonce, 12);
    Store32Be(icb + 12, 2u);
    if (ct_len > 0) {
        AesGctr(ks, icb, ciphertext_and_tag, plaintext_out, ct_len);
    }
    return true;
}

} // namespace nxproxy::crypto
