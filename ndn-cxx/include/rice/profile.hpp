/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the RICE (Remote Method Invocation in ICN) library.
 *
 * RICE is free software: you can redistribute it and/or modify it under the
 * terms of the MIT License, as found in LICENSE.
 *
 * See AUTHORS.md for the list of authors and contributors.
 */

#ifndef RICE_PROFILE_HPP
#define RICE_PROFILE_HPP

#include <ndn-cxx/name.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

/**
 * @brief RICE wire profile for NDN: NDN-RICE/1.
 *
 * Implements the 4-way handshake and thunk-based result retrieval of
 * draft-kutscher-icnrg-rice-00 for NDN, using Reflexive Forwarding
 * (draft-irtf-icnrg-reflexive-forwarding) for the I2 reverse path:
 *
 *   I1 (Trigger Interest):  /<method>/h=<handshake-record>/<RNC=rnp>
 *   I2 (Reflexive Interest): <RNC=rnp>/i2  with the server handshake record
 *                            in the Interest ApplicationParameters
 *   D2 (Data):              name = I2 name, content = client parameters
 *                           (optionally AEAD-encrypted), signature = client
 *                           authentication
 *   D1 (Data):              name = I1 name, content = thunk name, estimated
 *                           completion time, and an optional auth token
 *
 * The handshake identifier of the draft Section 3.3 is the Reflexive Name
 * Prefix itself; the additional handshake material (client nonce and optional
 * X25519 ephemeral key) rides in the "h=" name component of I1, so no new
 * Interest TLV is required and the forwarder behavior is exactly the
 * Reflexive Forwarding behavior (no FIB injection).
 *
 * The shared secret derived in handshake N encrypts the parameters of
 * handshake N+1 (draft Section 3.6).
 */
namespace rice {

using ndn::span;

inline constexpr uint8_t PROFILE_VERSION = 1;

/** @brief ContentType of a thunk "not ready yet" update Data packet. */
inline constexpr uint32_t CONTENT_TYPE_THUNK_UPDATE = 1026;

inline constexpr size_t NONCE_LENGTH = 16;
inline constexpr size_t X25519_KEY_LENGTH = 32;
inline constexpr size_t DERIVED_KEY_LENGTH = 32;
inline constexpr size_t GCM_NONCE_LENGTH = 12;
inline constexpr size_t GCM_TAG_LENGTH = 16;

/** @brief Name component type of the ReflexiveNameComponent (NDN-RF/1). */
inline constexpr uint32_t REFLEXIVE_COMPONENT_TYPE = 59;

/** @brief Handshake flag: X25519 ephemeral key present (ECDH requested). */
inline constexpr uint8_t FLAG_ECDH = 0x01;
/** @brief D2 flag: parameters are AEAD-encrypted with a prior shared secret. */
inline constexpr uint8_t FLAG_ENCRYPTED_PARAMS = 0x02;

/** @brief Default RNP length (RFC 9562-style 128 bits). */
inline constexpr size_t DEFAULT_REFLEXIVE_PREFIX_LENGTH = 16;

/**
 * @brief Generate a fresh Reflexive Name Prefix.
 * @throw std::runtime_error on RNG failure.
 */
std::vector<uint8_t>
generateReflexivePrefix(size_t length = DEFAULT_REFLEXIVE_PREFIX_LENGTH);

/**
 * @brief Build a ReflexiveNameComponent (NDN-RF/1 type 59) from an RNP value.
 */
ndn::name::Component
makeReflexiveComponent(span<const uint8_t> rnp);

/**
 * @brief Extract the trailing ReflexiveNameComponent of a Trigger Name.
 */
std::optional<ndn::name::Component>
getTrailingReflexiveComponent(const ndn::Name& name);

/**
 * @brief Handshake record carried in the "h=" component of I1.
 */
struct HandshakeRecord
{
  uint8_t flags = 0;
  std::array<uint8_t, NONCE_LENGTH> clientNonce{};
  std::array<uint8_t, X25519_KEY_LENGTH> clientKey{}; ///< valid iff flags & FLAG_ECDH

  bool hasEcdhKey() const
  {
    return (flags & FLAG_ECDH) != 0;
  }
};

/**
 * @brief Handshake record carried in the ApplicationParameters of I2.
 */
struct I2Record
{
  uint8_t flags = 0;
  std::array<uint8_t, NONCE_LENGTH> serverNonce{};
  std::array<uint8_t, X25519_KEY_LENGTH> serverKey{}; ///< valid iff flags & FLAG_ECDH

  bool hasEcdhKey() const
  {
    return (flags & FLAG_ECDH) != 0;
  }
};

/**
 * @brief A single input parameter (name/value pair).
 */
struct Param
{
  std::string key;
  std::vector<uint8_t> value;
};

/**
 * @brief D1 payload (thunk name, estimated completion time, optional token).
 */
struct D1Payload
{
  uint8_t flags = 0;
  ndn::Name thunkName;
  uint64_t estimateMs = 0;
  std::vector<uint8_t> token;
};

/** @brief ThunkUpdate Data content ("not ready yet, try again in ..."). */
struct ThunkUpdate
{
  uint64_t estimateMs = 0;
};

// ---- encoding ----

std::vector<uint8_t>
encode(const HandshakeRecord& record);

bool
decode(span<const uint8_t> wire, HandshakeRecord& record);

std::vector<uint8_t>
encode(const I2Record& record);

bool
decode(span<const uint8_t> wire, I2Record& record);

/**
 * @brief Encode D2 content: [version | flags | params...]
 */
std::vector<uint8_t>
encodeD2Content(uint8_t flags, const std::vector<Param>& params);

/**
 * @brief Decode D2 content.
 */
bool
decodeD2Content(span<const uint8_t> wire, uint8_t& flags, std::vector<Param>& params);

std::vector<uint8_t>
encode(const D1Payload& payload);

bool
decode(span<const uint8_t> wire, D1Payload& payload);

std::vector<uint8_t>
encode(const ThunkUpdate& update);

bool
decode(span<const uint8_t> wire, ThunkUpdate& update);

// ---- naming ----

/**
 * @brief Build the I1 (Trigger Interest) name for a method invocation.
 */
ndn::Name
makeI1Name(const ndn::Name& methodPrefix, const HandshakeRecord& record,
           span<const uint8_t> rnp);

/**
 * @brief Parse the handshake record and RNP from an I1 name.
 */
bool
parseI1Name(const ndn::Name& name, HandshakeRecord& record,
            ndn::name::Component& rnpComponent);

/**
 * @brief Build the I2 (Reflexive Interest) name from an RNP component.
 */
ndn::Name
makeI2Name(const ndn::name::Component& rnpComponent);

/**
 * @brief Build the thunk-polling name (token appended as "t=" component if given).
 */
ndn::Name
makeThunkInterestName(const ndn::Name& thunkName, const std::vector<uint8_t>& token = {});

// ---- base64url helpers (for the h= component) ----

std::string
base64urlEncode(span<const uint8_t> data);

std::optional<std::vector<uint8_t>>
base64urlDecode(std::string_view text);

} // namespace rice

#endif // RICE_PROFILE_HPP
