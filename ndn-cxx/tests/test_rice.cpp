/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * RICE unit tests: wire profile round trips and crypto.
 */

#include <rice/crypto.hpp>
#include <rice/profile.hpp>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <iostream>

static int failures = 0;

#define CHECK(cond) \
  do { \
    if (!(cond)) { \
      std::cerr << "FAIL: " << #cond << " at line " << __LINE__ << std::endl; \
      ++failures; \
    } \
  } while (false)

static void
testHandshakeRecord()
{
  rice::HandshakeRecord record;
  record.flags = rice::FLAG_ECDH;
  for (size_t i = 0; i < record.clientNonce.size(); ++i) record.clientNonce[i] = i;
  for (size_t i = 0; i < record.clientKey.size(); ++i) record.clientKey[i] = 255 - i;

  auto wire = rice::encode(record);
  CHECK(wire.size() == 1 + 1 + 16 + 32);

  rice::HandshakeRecord decoded;
  CHECK(rice::decode(wire, decoded));
  CHECK(decoded.flags == record.flags);
  CHECK(decoded.clientNonce == record.clientNonce);
  CHECK(decoded.clientKey == record.clientKey);
  CHECK(decoded.hasEcdhKey());

  // no-key variant
  rice::HandshakeRecord plain;
  plain.flags = 0;
  for (size_t i = 0; i < plain.clientNonce.size(); ++i) plain.clientNonce[i] = i;
  auto plainWire = rice::encode(plain);
  CHECK(plainWire.size() == 1 + 1 + 16);
  rice::HandshakeRecord plainDecoded;
  CHECK(rice::decode(plainWire, plainDecoded));
  CHECK(!plainDecoded.hasEcdhKey());

  // garbage must not crash
  rice::HandshakeRecord junk;
  CHECK(!rice::decode({0x99, 0x00, 0x01}, junk));
}

static void
testI2Record()
{
  rice::I2Record record;
  record.flags = rice::FLAG_ECDH;
  for (size_t i = 0; i < record.serverNonce.size(); ++i) record.serverNonce[i] = i * 3;
  for (size_t i = 0; i < record.serverKey.size(); ++i) record.serverKey[i] = i * 5;
  auto wire = rice::encode(record);
  rice::I2Record decoded;
  CHECK(rice::decode(wire, decoded));
  CHECK(decoded.flags == record.flags);
  CHECK(decoded.serverNonce == record.serverNonce);
  CHECK(decoded.serverKey == record.serverKey);
}

static void
testD2Content()
{
  std::vector<rice::Param> params;
  params.push_back({"input", {'h', 'e', 'l', 'l', 'o'}});
  params.push_back({"iterations", {'1', '0', '0'}});
  auto wire = rice::encodeD2Content(0, params);
  uint8_t flags = 0xff;
  std::vector<rice::Param> decoded;
  CHECK(rice::decodeD2Content(wire, flags, decoded));
  CHECK(flags == 0);
  CHECK(decoded.size() == 2);
  CHECK(decoded[0].key == "input");
  CHECK(decoded[0].value == (std::vector<uint8_t>{'h', 'e', 'l', 'l', 'o'}));
  CHECK(decoded[1].key == "iterations");
  CHECK(decoded[1].value == (std::vector<uint8_t>{'1', '0', '0'}));
}

static void
testD1Payload()
{
  rice::D1Payload payload;
  payload.thunkName = "/rice/demo/thunk/42";
  payload.estimateMs = 1234;
  payload.token = {0xAA, 0xBB, 0xCC};
  auto wire = rice::encode(payload);
  rice::D1Payload decoded;
  CHECK(rice::decode(wire, decoded));
  CHECK(decoded.thunkName == payload.thunkName);
  CHECK(decoded.estimateMs == payload.estimateMs);
  CHECK(decoded.token == payload.token);
}

static void
testThunkUpdate()
{
  rice::ThunkUpdate update;
  update.estimateMs = 4711;
  auto wire = rice::encode(update);
  rice::ThunkUpdate decoded;
  CHECK(rice::decode(wire, decoded));
  CHECK(decoded.estimateMs == 4711);
}

static void
testBase64url()
{
  std::vector<uint8_t> data = {0xfb, 0xff, 0x00, 0x01, 0x10};
  auto text = rice::base64urlEncode(data);
  auto back = rice::base64urlDecode(text);
  CHECK(back.has_value());
  CHECK(*back == data);

  // 16-byte binary round trip
  std::vector<uint8_t> rnp = rice::generateReflexivePrefix();
  auto rnpText = rice::base64urlEncode(rnp);
  auto rnpBack = rice::base64urlDecode(rnpText);
  CHECK(rnpBack.has_value());
  CHECK(*rnpBack == rnp);
}

static void
testNaming()
{
  auto rnp = rice::generateReflexivePrefix();
  rice::HandshakeRecord record;
  for (size_t i = 0; i < record.clientNonce.size(); ++i) record.clientNonce[i] = i;
  record.flags = rice::FLAG_ECDH;
  for (size_t i = 0; i < record.clientKey.size(); ++i) record.clientKey[i] = i;

  ndn::Name i1 = rice::makeI1Name("/rice/demo/compute", record, rnp);
  // last component is the RNC
  CHECK(i1[-1].type() == rice::REFLEXIVE_COMPONENT_TYPE);

  rice::HandshakeRecord parsed;
  ndn::name::Component rnpComponent;
  CHECK(rice::parseI1Name(i1, parsed, rnpComponent));
  CHECK(parsed.clientNonce == record.clientNonce);
  CHECK(parsed.clientKey == record.clientKey);
  CHECK(rnpComponent.type() == rice::REFLEXIVE_COMPONENT_TYPE);
  CHECK(std::equal(rnpComponent.value(), rnpComponent.value() + rnpComponent.value_size(),
                   rnp.begin()));

  ndn::Name i2 = rice::makeI2Name(rnpComponent);
  CHECK(i2[0].type() == rice::REFLEXIVE_COMPONENT_TYPE);
  CHECK(i2[-1] == ndn::name::Component("i2"));

  // a plain method name must not parse
  rice::HandshakeRecord junkRecord;
  ndn::name::Component junkRnp;
  CHECK(!rice::parseI1Name("/rice/demo/compute", junkRecord, junkRnp));
}

static void
testCrypto()
{
  auto alice = rice::crypto::generateEcdhKeyPair();
  auto bob = rice::crypto::generateEcdhKeyPair();
  auto shared1 = rice::crypto::deriveSharedSecret(bob.publicKey, alice.privateKey);
  auto shared2 = rice::crypto::deriveSharedSecret(alice.publicKey, bob.privateKey);
  CHECK(shared1 == shared2);

  std::array<uint8_t, rice::NONCE_LENGTH> clientNonce{};
  std::array<uint8_t, rice::NONCE_LENGTH> serverNonce{};
  for (size_t i = 0; i < clientNonce.size(); ++i) {
    clientNonce[i] = i;
    serverNonce[i] = 255 - i;
  }
  auto key1 = rice::crypto::hkdfDeriveKey(shared1, clientNonce, serverNonce);
  auto key2 = rice::crypto::hkdfDeriveKey(shared2, clientNonce, serverNonce);
  CHECK(key1 == key2);
  auto nonce1 = rice::crypto::hkdfDeriveNonce(shared1, clientNonce, serverNonce);
  auto nonce2 = rice::crypto::hkdfDeriveNonce(shared2, clientNonce, serverNonce);
  CHECK(nonce1 == nonce2);

  std::vector<uint8_t> plaintext = {'s', 'e', 'c', 'r', 'e', 't'};
  std::vector<uint8_t> aad = {'a', 'a', 'd'};
  auto ct = rice::crypto::aesGcmEncrypt(key1, nonce1, aad, plaintext);
  CHECK(ct.size() == plaintext.size() + 16);
  auto pt = rice::crypto::aesGcmDecrypt(key1, nonce1, aad, ct);
  CHECK(pt == plaintext);

  // tampering must fail
  ct[0] ^= 0x01;
  bool threw = false;
  try {
    rice::crypto::aesGcmDecrypt(key1, nonce1, aad, ct);
  }
  catch (const std::runtime_error&) {
    threw = true;
  }
  CHECK(threw);
}

int
main()
{
  testHandshakeRecord();
  testI2Record();
  testD2Content();
  testD1Payload();
  testThunkUpdate();
  testBase64url();
  testNaming();
  testCrypto();

  if (failures == 0) {
    std::cout << "ALL RICE UNIT TESTS PASSED" << std::endl;
    return 0;
  }
  std::cerr << failures << " test(s) FAILED" << std::endl;
  return 1;
}
