#pragma once

#include "config.hpp"
#include <cstddef>
#include <cstdint>

namespace nxproxy::crypto {

constexpr size_t kAeadTagSize   = 16;
constexpr size_t kAeadNonceSize = 12;

size_t GetSsKeySize(SsMethod method);

// Shadowsocks master key derivation (EVP_BytesToKey with MD5)
void EvpBytesToKeyMd5(const u8* password, size_t pass_len, u8* key_out, size_t key_len);

// HKDF-SHA1 (RFC 5869) used by Shadowsocks AEAD ("ss-subkey")
void HkdfSha1(const u8* salt, size_t salt_len,
              const u8* ikm, size_t ikm_len,
              const u8* info, size_t info_len,
              u8* okm, size_t okm_len);

void DeriveSsSubkey(const u8* master_key, size_t key_len,
                    const u8* salt, u8* subkey_out);

// Increment 96-bit little-endian nonce by 1 (Shadowsocks AEAD spec)
void IncrementNonceLe(u8 nonce[kAeadNonceSize]);

// Constant-time memory compare (returns true if equal)
bool ConstantTimeEqual(const u8* a, const u8* b, size_t len);

// Unified AEAD encrypt/decrypt (ct_out must hold pt_len + 16; pt_out must hold ct_len - 16)
bool AeadEncrypt(SsMethod method,
                 const u8* key,
                 const u8* nonce,
                 const u8* aad, size_t aad_len,
                 const u8* plaintext, size_t pt_len,
                 u8* ciphertext_and_tag_out);

bool AeadDecrypt(SsMethod method,
                 const u8* key,
                 const u8* nonce,
                 const u8* aad, size_t aad_len,
                 const u8* ciphertext_and_tag, size_t ct_and_tag_len,
                 u8* plaintext_out);

} // namespace nxproxy::crypto
