/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the RICE (Remote Method Invocation in ICN) library.
 *
 * RICE is free software: you can redistribute it and/or modify it under the
 * terms of the MIT License, as found in LICENSE.
 */

#include "rice/client.hpp"
#include "rice/crypto.hpp"

#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/util/random.hpp>
#include <ndn-cxx/util/scheduler.hpp>
#include <ndn-cxx/util/time.hpp>

#include <algorithm>
#include <iostream>

namespace rice {

namespace {
void
printLine(const std::string& text)
{
  std::cout << text << std::endl;
}
} // anonymous namespace

Client::Client(Face& face, const ndn::Name& methodPrefix, bool enableEcdh, size_t maxRetries)
  : m_face(face)
  , m_methodPrefix(methodPrefix)
  , m_enableEcdh(enableEcdh)
  , m_maxRetries(maxRetries)
{
}

Client::~Client() = default;

void
Client::invoke(std::vector<Param> params, ResultCallback onResult)
{
  m_onResult = std::move(onResult);

  // I1 handshake record: fresh nonce and (optionally) an X25519 ephemeral key.
  auto rnp = generateReflexivePrefix();
  m_rnpComponent = makeReflexiveComponent(rnp);
  m_handshake = {};
  ndn::random::generateSecureBytes(m_handshake.clientNonce);
  if (m_enableEcdh) {
    auto keyPair = crypto::generateEcdhKeyPair();
    m_handshake.flags |= FLAG_ECDH;
    m_handshake.clientKey = keyPair.publicKey;
    // keep the private key for the shared secret derivation below
    auto shared = std::make_shared<crypto::EcdhKeyPair>(std::move(keyPair));
    m_pendingEcdh = shared;
  }
  m_params = std::move(params);

  // Register a filter for the Reflexive Name Prefix BEFORE sending I1 so
  // that the server's I2 Reflexive Interest can be answered.
  ndn::Name rnpName;
  rnpName.append(m_rnpComponent);
  m_rnpFilterHandle = m_face.setInterestFilter(rnpName,
    [this] (const InterestFilter& filter, const Interest& interest) {
      this->onReflexiveInterest(filter, interest);
    });

  ndn::Interest i1 = ndn::Interest(makeI1Name(m_methodPrefix, m_handshake, rnp));
  i1.setInterestLifetime(4000_ms);
  printLine("RICE-CLIENT: sending I1 " + i1.getName().toUri());
  m_face.expressInterest(i1,
    [this] (const Interest& interest, const Data& data) { onTriggerData(interest, data); },
    [this] (const Interest& interest, const lp::Nack& nack) { onTriggerNack(interest, nack); },
    [this] (const Interest&) {
      Result result;
      result.error = "I1 timed out";
      finish(result);
    });
}

void
Client::onReflexiveInterest(const InterestFilter&, const Interest& interest)
{
  printLine("RICE-CLIENT: received I2 " + interest.getName().toUri());

  I2Record serverRecord;
  auto appParams = interest.getApplicationParameters();
  if (!appParams.isValid() ||
      !decode(span<const uint8_t>(appParams.value(), appParams.value_size()), serverRecord)) {
    Result result;
    result.error = "invalid I2 handshake record";
    finish(result);
    return;
  }

  // Derive the shared secret from this handshake; it encrypts the NEXT
  // handshake's parameters.
  if (serverRecord.hasEcdhKey() && m_pendingEcdh) {
    try {
      auto shared = crypto::deriveSharedSecret(serverRecord.serverKey, m_pendingEcdh->privateKey);
      m_sharedKey = crypto::hkdfDeriveKey(shared, m_handshake.clientNonce,
                                          serverRecord.serverNonce);
      m_sharedNonce = crypto::hkdfDeriveNonce(shared, m_handshake.clientNonce,
                                              serverRecord.serverNonce);
      printLine("RICE-CLIENT: shared secret derived for the next handshake");
    }
    catch (const std::exception& e) {
      Result result;
      result.error = std::string("key derivation failed: ") + e.what();
      finish(result);
      return;
    }
  }

  // Build D2: parameters, optionally encrypted with a secret from a previous
  // handshake. The encrypted form is [ver | flags=ENCRYPTED | ct||tag].
  uint8_t flags = 0;
  std::vector<uint8_t> content;
  if (m_sharedKey) {
    auto plaintext = encodeD2Content(0, m_params);
    try {
      auto ct = crypto::aesGcmEncrypt(*m_sharedKey, *m_sharedNonce, {}, plaintext);
      content = {PROFILE_VERSION, FLAG_ENCRYPTED_PARAMS};
      content.insert(content.end(), ct.begin(), ct.end());
    }
    catch (const std::exception& e) {
      Result result;
      result.error = std::string("parameter encryption failed: ") + e.what();
      finish(result);
      return;
    }
  }
  else {
    content = encodeD2Content(0, m_params);
  }

  Data d2(interest.getName());
  d2.setContent(content);
  m_keyChain.sign(d2, signingWithSha256());
  printLine("RICE-CLIENT: sending D2 " + d2.getName().toUri()
            + (m_sharedKey ? " (encrypted params)" : " (plaintext params)"));
  m_face.put(d2);
}

void
Client::onTriggerData(const Interest&, const Data& data)
{
  D1Payload payload;
  const auto& content = data.getContent();
  if (!decode(span<const uint8_t>(content.value(), content.value_size()), payload)) {
    Result result;
    result.error = "invalid D1 payload";
    finish(result);
    return;
  }
  printLine("RICE-CLIENT: received D1, thunk=" + payload.thunkName.toUri()
            + " estimate=" + std::to_string(payload.estimateMs) + "ms");

  // Thunk retrieval (draft Section 3.7): wait for the estimated completion
  // time, then poll.
  auto scheduler = std::make_shared<ndn::scheduler::Scheduler>(m_face.getIoContext());
  scheduler->schedule(ndn::time::milliseconds(payload.estimateMs),
    [this, payload] {
      pollThunk(payload.thunkName, payload.token, m_maxRetries);
    });
  m_schedulerHolder = std::move(scheduler);
}

void
Client::onTriggerNack(const Interest&, const lp::Nack& nack)
{
  Result result;
  result.error = "I1 Nacked, reason=" + std::to_string(static_cast<int>(nack.getReason()));
  finish(result);
}

void
Client::pollThunk(const ndn::Name& thunkName, std::vector<uint8_t> token, size_t retriesLeft)
{
  if (retriesLeft == 0) {
    Result result;
    result.thunkName = thunkName;
    result.error = "thunk retrieval retries exhausted";
    finish(result);
    return;
  }
  Interest interest(makeThunkInterestName(thunkName, token));
  interest.setInterestLifetime(2000_ms);
  interest.setCanBePrefix(false);
  // Thunk responses are dynamic content: require fresh Data so that a cached
  // "not ready yet" update is never served for a later poll.
  interest.setMustBeFresh(true);
  printLine("RICE-CLIENT: polling thunk " + interest.getName().toUri());
  m_face.expressInterest(interest,
    [this, thunkName, token, retriesLeft] (const Interest&, const Data& data) {
      onThunkData(std::move(data), thunkName, token, retriesLeft);
    },
    [this, thunkName, token, retriesLeft] (const Interest&, const lp::Nack& nack) {
      // reschedule with a short backoff
      auto scheduler = std::make_shared<ndn::scheduler::Scheduler>(m_face.getIoContext());
      scheduler->schedule(500_ms, [this, thunkName, token, retriesLeft] {
        pollThunk(thunkName, token, retriesLeft - 1);
      });
      m_schedulerHolder = std::move(scheduler);
    },
    [this, thunkName, token, retriesLeft] (const Interest&) {
      auto scheduler = std::make_shared<ndn::scheduler::Scheduler>(m_face.getIoContext());
      scheduler->schedule(500_ms, [this, thunkName, token, retriesLeft] {
        pollThunk(thunkName, token, retriesLeft - 1);
      });
      m_schedulerHolder = std::move(scheduler);
    });
}

void
Client::onThunkData(Data data, const ndn::Name& thunkName, std::vector<uint8_t> token,
                    size_t retriesLeft)
{
  if (data.getContentType() == CONTENT_TYPE_THUNK_UPDATE) {
    ThunkUpdate update;
    const auto& content = data.getContent();
    if (!decode(span<const uint8_t>(content.value(), content.value_size()), update)) {
      Result result;
      result.thunkName = thunkName;
      result.error = "invalid thunk update";
      finish(result);
      return;
    }
    printLine("RICE-CLIENT: thunk not ready yet, retry in "
              + std::to_string(update.estimateMs) + "ms");
    auto scheduler = std::make_shared<ndn::scheduler::Scheduler>(m_face.getIoContext());
    scheduler->schedule(ndn::time::milliseconds(update.estimateMs),
      [this, thunkName, token, retriesLeft] {
        pollThunk(thunkName, token, retriesLeft - 1);
      });
    m_schedulerHolder = std::move(scheduler);
    return;
  }

  Result result;
  result.ok = true;
  result.thunkName = thunkName;
  const auto& content = data.getContent();
  result.content.assign(content.value(), content.value() + content.value_size());
  printLine("RICE-CLIENT: result received (" + std::to_string(result.content.size()) + " bytes)");
  finish(result);
}

void
Client::finish(const Result& result)
{
  m_rnpFilterHandle.cancel();
  if (result.ok) {
    printLine("RICE-CLIENT: done, result=" +
              std::string(reinterpret_cast<const char*>(result.content.data()),
                          std::min<size_t>(result.content.size(), 200)));
  }
  else {
    printLine("RICE-CLIENT: failed: " + result.error);
  }
  if (m_onResult) {
    m_onResult(result);
  }
}

} // namespace rice
