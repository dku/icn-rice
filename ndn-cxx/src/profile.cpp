/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the RICE (Remote Method Invocation in ICN) library.
 *
 * RICE is free software: you can redistribute it and/or modify it under the
 * terms of the MIT License, as found in LICENSE.
 */

#include "rice/profile.hpp"

#include <ndn-cxx/util/random.hpp>

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace rice {

namespace {
std::string
BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::optional<int>
base64urlValue(char c)
{
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return std::nullopt;
}

template<typename T, size_t N>
void
putFixed(std::vector<uint8_t>& out, const std::array<T, N>& value)
{
  out.insert(out.end(), value.begin(), value.end());
}

template<typename T, size_t N>
void
getFixed(span<const uint8_t>& in, std::array<T, N>& value)
{
  if (in.size() < N) {
    throw std::runtime_error("rice: truncated fixed field");
  }
  std::copy_n(in.begin(), N, value.begin());
  in = in.subspan(N);
}

void
putU16(std::vector<uint8_t>& out, uint16_t v)
{
  out.push_back(static_cast<uint8_t>(v >> 8));
  out.push_back(static_cast<uint8_t>(v & 0xff));
}

void
putU32(std::vector<uint8_t>& out, uint32_t v)
{
  out.push_back(static_cast<uint8_t>(v >> 24));
  out.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
  out.push_back(static_cast<uint8_t>(v & 0xff));
}

void
putU64(std::vector<uint8_t>& out, uint64_t v)
{
  for (int i = 7; i >= 0; --i) {
    out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
  }
}

uint16_t
getU16(span<const uint8_t>& in)
{
  if (in.size() < 2) throw std::runtime_error("rice: truncated u16");
  uint16_t v = (static_cast<uint16_t>(in[0]) << 8) | in[1];
  in = in.subspan(2);
  return v;
}

uint32_t
getU32(span<const uint8_t>& in)
{
  if (in.size() < 4) throw std::runtime_error("rice: truncated u32");
  uint32_t v = (static_cast<uint32_t>(in[0]) << 24) | (static_cast<uint32_t>(in[1]) << 16) |
               (static_cast<uint32_t>(in[2]) << 8) | in[3];
  in = in.subspan(4);
  return v;
}

uint64_t
getU64(span<const uint8_t>& in)
{
  if (in.size() < 8) throw std::runtime_error("rice: truncated u64");
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v = (v << 8) | in[i];
  }
  in = in.subspan(8);
  return v;
}

} // anonymous namespace

namespace {
// Append a generic name component from a text string WITHOUT URI parsing
// (Name::append(str) would route through Component's URI parser and treat
// "x=y" components as typed components).
void
appendText(ndn::Name& name, const std::string& text)
{
  name.append(ndn::span<const uint8_t>(
    reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}
} // anonymous namespace

std::vector<uint8_t>
generateReflexivePrefix(size_t length)
{
  std::vector<uint8_t> value(length);
  ndn::random::generateSecureBytes(value);
  return value;
}

ndn::name::Component
makeReflexiveComponent(span<const uint8_t> rnp)
{
  return ndn::name::Component(REFLEXIVE_COMPONENT_TYPE, rnp);
}

std::optional<ndn::name::Component>
getTrailingReflexiveComponent(const ndn::Name& name)
{
  if (name.empty() || name[-1].type() != REFLEXIVE_COMPONENT_TYPE) {
    return std::nullopt;
  }
  return name[-1];
}

// ---- HandshakeRecord ----

std::vector<uint8_t>
encode(const HandshakeRecord& record)
{
  std::vector<uint8_t> out;
  out.push_back(PROFILE_VERSION);
  out.push_back(record.flags);
  putFixed(out, record.clientNonce);
  if (record.hasEcdhKey()) {
    putFixed(out, record.clientKey);
  }
  return out;
}

bool
decode(span<const uint8_t> wire, HandshakeRecord& record)
{
  try {
    if (wire.size() < 2 || wire[0] != PROFILE_VERSION) return false;
    record.flags = wire[1];
    wire = wire.subspan(2);
    getFixed(wire, record.clientNonce);
    if (record.hasEcdhKey()) {
      getFixed(wire, record.clientKey);
    }
    return true;
  }
  catch (const std::runtime_error&) {
    return false;
  }
}

// ---- I2Record ----

std::vector<uint8_t>
encode(const I2Record& record)
{
  std::vector<uint8_t> out;
  out.push_back(PROFILE_VERSION);
  out.push_back(record.flags);
  putFixed(out, record.serverNonce);
  if (record.hasEcdhKey()) {
    putFixed(out, record.serverKey);
  }
  return out;
}

bool
decode(span<const uint8_t> wire, I2Record& record)
{
  try {
    if (wire.size() < 2 || wire[0] != PROFILE_VERSION) return false;
    record.flags = wire[1];
    wire = wire.subspan(2);
    getFixed(wire, record.serverNonce);
    if (record.hasEcdhKey()) {
      getFixed(wire, record.serverKey);
    }
    return true;
  }
  catch (const std::runtime_error&) {
    return false;
  }
}

// ---- D2 content ----

std::vector<uint8_t>
encodeD2Content(uint8_t flags, const std::vector<Param>& params)
{
  std::vector<uint8_t> out;
  out.push_back(PROFILE_VERSION);
  out.push_back(flags);
  for (const auto& param : params) {
    if (param.key.size() > 255) throw std::runtime_error("rice: parameter key too long");
    out.push_back(static_cast<uint8_t>(param.key.size()));
    out.insert(out.end(), param.key.begin(), param.key.end());
    putU32(out, static_cast<uint32_t>(param.value.size()));
    out.insert(out.end(), param.value.begin(), param.value.end());
  }
  return out;
}

bool
decodeD2Content(span<const uint8_t> wire, uint8_t& flags, std::vector<Param>& params)
{
  try {
    if (wire.size() < 2 || wire[0] != PROFILE_VERSION) return false;
    flags = wire[1];
    wire = wire.subspan(2);
    while (!wire.empty()) {
      uint8_t keyLen = wire[0];
      wire = wire.subspan(1);
      if (wire.size() < keyLen) return false;
      Param param;
      param.key.assign(reinterpret_cast<const char*>(wire.data()), keyLen);
      wire = wire.subspan(keyLen);
      uint32_t valueLen = getU32(wire);
      if (wire.size() < valueLen) return false;
      param.value.assign(wire.begin(), wire.begin() + valueLen);
      wire = wire.subspan(valueLen);
      params.push_back(std::move(param));
    }
    return true;
  }
  catch (const std::runtime_error&) {
    return false;
  }
}

// ---- D1 ----

std::vector<uint8_t>
encode(const D1Payload& payload)
{
  std::vector<uint8_t> out;
  out.push_back(PROFILE_VERSION);
  out.push_back(payload.flags);
  const auto thunkWire = payload.thunkName.wireEncode();
  putU16(out, static_cast<uint16_t>(thunkWire.size()));
  out.insert(out.end(), thunkWire.begin(), thunkWire.end());
  putU64(out, payload.estimateMs);
  putU16(out, static_cast<uint16_t>(payload.token.size()));
  out.insert(out.end(), payload.token.begin(), payload.token.end());
  return out;
}

bool
decode(span<const uint8_t> wire, D1Payload& payload)
{
  try {
    if (wire.size() < 2 || wire[0] != PROFILE_VERSION) return false;
    payload.flags = wire[1];
    wire = wire.subspan(2);
    uint16_t thunkLen = getU16(wire);
    if (wire.size() < thunkLen) return false;
    ndn::Block thunkBlock(wire.first(thunkLen));
    payload.thunkName = ndn::Name(thunkBlock);
    wire = wire.subspan(thunkLen);
    payload.estimateMs = getU64(wire);
    uint16_t tokenLen = getU16(wire);
    if (wire.size() < tokenLen) return false;
    payload.token.assign(wire.begin(), wire.begin() + tokenLen);
    return true;
  }
  catch (const std::runtime_error&) {
    return false;
  }
}

// ---- ThunkUpdate ----

std::vector<uint8_t>
encode(const ThunkUpdate& update)
{
  std::vector<uint8_t> out;
  out.push_back(PROFILE_VERSION);
  putU64(out, update.estimateMs);
  return out;
}

bool
decode(span<const uint8_t> wire, ThunkUpdate& update)
{
  try {
    if (wire.size() < 1 || wire[0] != PROFILE_VERSION) return false;
    wire = wire.subspan(1);
    update.estimateMs = getU64(wire);
    return true;
  }
  catch (const std::runtime_error&) {
    return false;
  }
}

// ---- naming ----

ndn::Name
makeI1Name(const ndn::Name& methodPrefix, const HandshakeRecord& record,
           span<const uint8_t> rnp)
{
  ndn::Name name = methodPrefix;
  appendText(name, "h=" + base64urlEncode(encode(record)));
  name.append(makeReflexiveComponent(rnp));
  return name;
}

bool
parseI1Name(const ndn::Name& name, HandshakeRecord& record,
            ndn::name::Component& rnpComponent)
{
  if (name.size() < 2) return false;
  rnpComponent = name[-1];
  if (rnpComponent.type() != REFLEXIVE_COMPONENT_TYPE) return false;

  // find the h= component immediately before the RNP
  const auto& hComp = name[-2];
  const auto hValue = std::string(reinterpret_cast<const char*>(hComp.value()),
                                  hComp.value_size());
  if (hValue.size() < 2 || hValue.substr(0, 2) != "h=") return false;
  auto recordWire = base64urlDecode(std::string_view(hValue).substr(2));
  if (!recordWire) return false;
  return decode(span<const uint8_t>(*recordWire), record);
}

ndn::Name
makeI2Name(const ndn::name::Component& rnpComponent)
{
  ndn::Name name;
  name.append(rnpComponent);
  appendText(name, "i2");
  return name;
}

ndn::Name
makeThunkInterestName(const ndn::Name& thunkName, const std::vector<uint8_t>& token)
{
  if (token.empty()) {
    return thunkName;
  }
  ndn::Name name = thunkName;
  appendText(name, "t=" + base64urlEncode(token));
  return name;
}

// ---- base64url ----

std::string
base64urlEncode(span<const uint8_t> data)
{
  std::string out;
  size_t i = 0;
  while (i < data.size()) {
    uint32_t chunk = static_cast<uint32_t>(data[i++]) << 16;
    if (i < data.size()) chunk |= static_cast<uint32_t>(data[i++]) << 8;
    if (i < data.size()) chunk |= static_cast<uint32_t>(data[i++]);
    out.push_back(BASE64URL_ALPHABET[(chunk >> 18) & 0x3f]);
    out.push_back(BASE64URL_ALPHABET[(chunk >> 12) & 0x3f]);
    out.push_back(BASE64URL_ALPHABET[(chunk >> 6) & 0x3f]);
    out.push_back(BASE64URL_ALPHABET[chunk & 0x3f]);
  }
  // determine padding from the last group size
  size_t rem = data.size() % 3;
  if (rem == 1) {
    out.resize(out.size() - 2);
  }
  else if (rem == 2) {
    out.resize(out.size() - 1);
  }
  return out;
}

std::optional<std::vector<uint8_t>>
base64urlDecode(std::string_view text)
{
  std::vector<uint8_t> out;
  out.reserve(text.size() * 3 / 4);
  uint32_t buffer = 0;
  int bits = 0;
  for (char c : text) {
    if (c == '=') break;
    auto v = base64urlValue(c);
    if (!v) return std::nullopt;
    buffer = (buffer << 6) | static_cast<uint32_t>(*v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xff));
    }
  }
  return out;
}

} // namespace rice
