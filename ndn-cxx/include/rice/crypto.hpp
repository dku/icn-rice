/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the RICE (Remote Method Invocation in ICN) library.
 *
 * RICE is free software: you can redistribute it and/or modify it under the
 * terms of the MIT License, as found in LICENSE.
 */

#ifndef RICE_CRYPTO_HPP
#define RICE_CRYPTO_HPP

#include "rice/profile.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace rice::crypto {

using ndn::span;

/**
 * @brief An X25519 ephemeral key pair.
 */
struct EcdhKeyPair
{
  std::array<uint8_t, 32> publicKey{};
  std::array<uint8_t, 32> privateKey{};
};

/**
 * @brief Generate an X25519 ephemeral key pair.
 * @throw std::runtime_error on failure.
 */
EcdhKeyPair
generateEcdhKeyPair();

/**
 * @brief Derive a shared secret from our private key and the peer's public key.
 * @throw std::runtime_error on failure or on an all-zero result.
 */
std::array<uint8_t, 32>
deriveSharedSecret(const std::array<uint8_t, 32>& peerPublic,
                   const std::array<uint8_t, 32>& ourPrivate);

/**
 * @brief Derive an AEAD key with HKDF-SHA256.
 *
 * ikm = X25519 shared secret,
 * salt = clientNonce || serverNonce (as sent in the handshake records),
 * info = @p info (default "ndn-rice/1").
 */
std::array<uint8_t, DERIVED_KEY_LENGTH>
hkdfDeriveKey(const std::array<uint8_t, 32>& sharedSecret,
              const std::array<uint8_t, NONCE_LENGTH>& clientNonce,
              const std::array<uint8_t, NONCE_LENGTH>& serverNonce,
              const std::string& info = "ndn-rice/1");

/**
 * @brief Derive the fixed 12-byte GCM nonce with HKDF-SHA256.
 */
std::array<uint8_t, GCM_NONCE_LENGTH>
hkdfDeriveNonce(const std::array<uint8_t, 32>& sharedSecret,
                const std::array<uint8_t, NONCE_LENGTH>& clientNonce,
                const std::array<uint8_t, NONCE_LENGTH>& serverNonce);

/**
 * @brief AES-256-GCM encrypt; result = ciphertext || tag(16B).
 * @throw std::runtime_error on failure.
 */
std::vector<uint8_t>
aesGcmEncrypt(const std::array<uint8_t, DERIVED_KEY_LENGTH>& key,
              const std::array<uint8_t, GCM_NONCE_LENGTH>& nonce,
              span<const uint8_t> aad, span<const uint8_t> plaintext);

/**
 * @brief AES-256-GCM decrypt of ciphertext || tag(16B).
 * @throw std::runtime_error on failure (bad key, tampered data, bad tag).
 */
std::vector<uint8_t>
aesGcmDecrypt(const std::array<uint8_t, DERIVED_KEY_LENGTH>& key,
              const std::array<uint8_t, GCM_NONCE_LENGTH>& nonce,
              span<const uint8_t> aad, span<const uint8_t> ciphertextAndTag);

} // namespace rice::crypto

#endif // RICE_CRYPTO_HPP
