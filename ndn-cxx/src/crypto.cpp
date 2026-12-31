/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the RICE (Remote Method Invocation in ICN) library.
 *
 * RICE is free software: you can redistribute it and/or modify it under the
 * terms of the MIT License, as found in LICENSE.
 */

#include "rice/crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <cstring>
#include <stdexcept>
#include <string_view>

namespace rice::crypto {

namespace {

template<typename T, size_t N>
void
arrayFromBytes(const unsigned char* bytes, std::array<T, N>& out)
{
  std::copy_n(bytes, N, out.begin());
}

} // anonymous namespace

EcdhKeyPair
generateEcdhKeyPair()
{
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
  if (ctx == nullptr) throw std::runtime_error("rice: EVP_PKEY_CTX_new_id failed");
  EVP_PKEY* key = nullptr;
  if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &key) <= 0) {
    EVP_PKEY_CTX_free(ctx);
    throw std::runtime_error("rice: X25519 keygen failed");
  }
  EcdhKeyPair pair{};
  size_t len = pair.publicKey.size();
  if (EVP_PKEY_get_raw_public_key(key, pair.publicKey.data(), &len) <= 0) {
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    throw std::runtime_error("rice: X25519 public key export failed");
  }
  len = pair.privateKey.size();
  if (EVP_PKEY_get_raw_private_key(key, pair.privateKey.data(), &len) <= 0) {
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    throw std::runtime_error("rice: X25519 private key export failed");
  }
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(ctx);
  return pair;
}

std::array<uint8_t, 32>
deriveSharedSecret(const std::array<uint8_t, 32>& peerPublic,
                   const std::array<uint8_t, 32>& ourPrivate)
{
  EVP_PKEY* peerKey = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                                  peerPublic.data(), peerPublic.size());
  EVP_PKEY* ourKey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                                  ourPrivate.data(), ourPrivate.size());
  if (peerKey == nullptr || ourKey == nullptr) {
    EVP_PKEY_free(peerKey);
    EVP_PKEY_free(ourKey);
    throw std::runtime_error("rice: X25519 key import failed");
  }
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(ourKey, nullptr);
  std::array<uint8_t, 32> shared{};
  if (ctx == nullptr || EVP_PKEY_derive_init(ctx) <= 0 ||
      EVP_PKEY_derive_set_peer(ctx, peerKey) <= 0) {
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peerKey);
    EVP_PKEY_free(ourKey);
    throw std::runtime_error("rice: X25519 derive init failed");
  }
  size_t sharedLen = shared.size();
  if (EVP_PKEY_derive(ctx, shared.data(), &sharedLen) <= 0) {
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peerKey);
    EVP_PKEY_free(ourKey);
    throw std::runtime_error("rice: X25519 derive failed");
  }
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(peerKey);
  EVP_PKEY_free(ourKey);
  return shared;
}

std::vector<uint8_t>
hkdfExtract(const std::array<uint8_t, NONCE_LENGTH>& clientNonce,
            const std::array<uint8_t, NONCE_LENGTH>& serverNonce,
            std::string_view, size_t)
{
  std::vector<uint8_t> salt;
  salt.reserve(clientNonce.size() + serverNonce.size());
  salt.insert(salt.end(), clientNonce.begin(), clientNonce.end());
  salt.insert(salt.end(), serverNonce.begin(), serverNonce.end());
  return salt;
}

std::array<uint8_t, DERIVED_KEY_LENGTH>
hkdfDeriveKey(const std::array<uint8_t, 32>& sharedSecret,
              const std::array<uint8_t, NONCE_LENGTH>& clientNonce,
              const std::array<uint8_t, NONCE_LENGTH>& serverNonce,
              const std::string& info)
{
  auto salt = hkdfExtract(clientNonce, serverNonce, info, 0);
  EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
  if (kdf == nullptr) throw std::runtime_error("rice: HKDF unavailable");
  EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
  std::array<uint8_t, DERIVED_KEY_LENGTH> out{};
  unsigned char saltBytes[2 * NONCE_LENGTH];
  std::copy(salt.begin(), salt.end(), saltBytes);
  OSSL_PARAM params[] = {
    OSSL_PARAM_construct_utf8_string("digest", const_cast<char*>("SHA256"), 0),
    OSSL_PARAM_construct_octet_string("key", const_cast<unsigned char*>(sharedSecret.data()),
                                      sharedSecret.size()),
    OSSL_PARAM_construct_octet_string("salt", saltBytes, salt.size()),
    OSSL_PARAM_construct_octet_string("info", const_cast<unsigned char*>(
                                        reinterpret_cast<const unsigned char*>(info.data())),
                                      info.size()),
    OSSL_PARAM_construct_end()
  };
  if (ctx == nullptr || EVP_KDF_derive(ctx, out.data(), out.size(), params) <= 0) {
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    throw std::runtime_error("rice: HKDF derive failed");
  }
  EVP_KDF_CTX_free(ctx);
  EVP_KDF_free(kdf);
  return out;
}

std::array<uint8_t, GCM_NONCE_LENGTH>
hkdfDeriveNonce(const std::array<uint8_t, 32>& sharedSecret,
                const std::array<uint8_t, NONCE_LENGTH>& clientNonce,
                const std::array<uint8_t, NONCE_LENGTH>& serverNonce)
{
  static constexpr std::string_view INFO = "ndn-rice/1-nonce";
  auto salt = hkdfExtract(clientNonce, serverNonce, INFO, 0);
  EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
  if (kdf == nullptr) throw std::runtime_error("rice: HKDF unavailable");
  EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
  std::array<uint8_t, GCM_NONCE_LENGTH> out{};
  unsigned char saltBytes[2 * NONCE_LENGTH];
  std::copy(salt.begin(), salt.end(), saltBytes);
  OSSL_PARAM params[] = {
    OSSL_PARAM_construct_utf8_string("digest", const_cast<char*>("SHA256"), 0),
    OSSL_PARAM_construct_octet_string("key", const_cast<unsigned char*>(sharedSecret.data()),
                                      sharedSecret.size()),
    OSSL_PARAM_construct_octet_string("salt", saltBytes, salt.size()),
    OSSL_PARAM_construct_octet_string("info", const_cast<unsigned char*>(
                                        reinterpret_cast<const unsigned char*>(INFO.data())),
                                      INFO.size()),
    OSSL_PARAM_construct_end()
  };
  if (ctx == nullptr || EVP_KDF_derive(ctx, out.data(), out.size(), params) <= 0) {
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    throw std::runtime_error("rice: HKDF derive failed");
  }
  EVP_KDF_CTX_free(ctx);
  EVP_KDF_free(kdf);
  return out;
}

std::vector<uint8_t>
aesGcmEncrypt(const std::array<uint8_t, DERIVED_KEY_LENGTH>& key,
              const std::array<uint8_t, GCM_NONCE_LENGTH>& nonce,
              span<const uint8_t> aad, span<const uint8_t> plaintext)
{
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr) throw std::runtime_error("rice: EVP_CIPHER_CTX_new failed");
  std::vector<uint8_t> out(plaintext.size() + GCM_TAG_LENGTH);
  int len = 0;
  int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) > 0 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, GCM_NONCE_LENGTH, nullptr) > 0 &&
           EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) > 0 &&
           (!aad.empty() ? EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), aad.size()) > 0 : true) &&
           (plaintext.empty() ? true :
             EVP_EncryptUpdate(ctx, out.data(), &len, plaintext.data(), plaintext.size()) > 0);
  size_t cipherLen = len;
  int finalLen = 0;
  ok = ok && EVP_EncryptFinal_ex(ctx, out.data() + cipherLen, &finalLen) > 0;
  cipherLen += finalLen;
  ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_LENGTH,
                                 out.data() + plaintext.size()) > 0;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) throw std::runtime_error("rice: AES-GCM encrypt failed");
  out.resize(plaintext.size() + GCM_TAG_LENGTH);
  return out;
}

std::vector<uint8_t>
aesGcmDecrypt(const std::array<uint8_t, DERIVED_KEY_LENGTH>& key,
              const std::array<uint8_t, GCM_NONCE_LENGTH>& nonce,
              span<const uint8_t> aad, span<const uint8_t> ciphertextAndTag)
{
  if (ciphertextAndTag.size() < GCM_TAG_LENGTH) {
    throw std::runtime_error("rice: AES-GCM ciphertext too short");
  }
  size_t cipherLen = ciphertextAndTag.size() - GCM_TAG_LENGTH;
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr) throw std::runtime_error("rice: EVP_CIPHER_CTX_new failed");
  std::vector<uint8_t> out(cipherLen);
  int len = 0;
  int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) > 0 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, GCM_NONCE_LENGTH, nullptr) > 0 &&
           EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) > 0 &&
           (!aad.empty() ? EVP_DecryptUpdate(ctx, nullptr, &len, aad.data(), aad.size()) > 0 : true) &&
           (cipherLen == 0 ? true :
             EVP_DecryptUpdate(ctx, out.data(), &len, ciphertextAndTag.data(), cipherLen) > 0);
  size_t plainLen = len;
  ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_LENGTH,
                                 const_cast<uint8_t*>(ciphertextAndTag.data() + cipherLen)) > 0;
  int finalLen = 0;
  ok = ok && EVP_DecryptFinal_ex(ctx, out.data() + plainLen, &finalLen) > 0;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) throw std::runtime_error("rice: AES-GCM decrypt failed (bad tag or tampered)");
  out.resize(plainLen + finalLen);
  return out;
}

} // namespace rice::crypto
