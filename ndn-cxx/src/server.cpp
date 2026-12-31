/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the RICE (Remote Method Invocation in ICN) library.
 *
 * RICE is free software: you can redistribute it and/or modify it under the
 * terms of the MIT License, as found in LICENSE.
 */

#include "rice/server.hpp"
#include "rice/crypto.hpp"

#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/security/validator-config.hpp>
#include <ndn-cxx/util/random.hpp>
#include <ndn-cxx/util/scheduler.hpp>
#include <ndn-cxx/util/time.hpp>

#include <algorithm>
#include <cstring>
#include <iostream>

namespace rice {

namespace {
void
printLine(const std::string& text)
{
  std::cout << text << std::endl;
}
} // anonymous namespace

Server::Server(Face& face, const ndn::Name& methodPrefix, const ndn::Name& thunkPrefix,
               uint64_t computeDelayMs)
  : m_face(face)
  , m_methodPrefix(methodPrefix)
  , m_thunkPrefix(thunkPrefix)
  , m_computeDelayMs(computeDelayMs)
{
}

void
Server::registerPrefixes()
{
  m_methodHandle = m_face.setInterestFilter(m_methodPrefix,
    [this] (const InterestFilter& filter, const Interest& interest) {
      onTriggerInterest(filter, interest);
    },
    [] (const Name&) {},
    [] (const Name&, const std::string& reason) {
      printLine("RICE-SERVER: method prefix registration failed: " + reason);
    });

  m_thunkHandle = m_face.setInterestFilter(m_thunkPrefix,
    [this] (const InterestFilter& filter, const Interest& interest) {
      onThunkInterest(filter, interest);
    },
    [] (const Name&) {},
    [] (const Name&, const std::string& reason) {
      printLine("RICE-SERVER: thunk prefix registration failed: " + reason);
    });

  printLine("RICE-SERVER: registered " + m_methodPrefix.toUri()
            + " and " + m_thunkPrefix.toUri());
}

void
Server::onTriggerInterest(const InterestFilter&, const Interest& interest)
{
  printLine("RICE-SERVER: received I1 " + interest.getName().toUri());

  HandshakeRecord clientRecord;
  ndn::name::Component rnpComponent;
  if (!parseI1Name(interest.getName(), clientRecord, rnpComponent)) {
    printLine("RICE-SERVER: invalid I1 name, dropping");
    return;
  }

  // Build the I2 Reflexive Interest. The forwarder routes it back to the
  // client along the template PIT entry created by I1; no state is allocated
  // before D2 arrives.
  I2Record serverRecord;
  ndn::random::generateSecureBytes(serverRecord.serverNonce);
  if (clientRecord.hasEcdhKey()) {
    auto keyPair = crypto::generateEcdhKeyPair();
    serverRecord.flags |= FLAG_ECDH;
    serverRecord.serverKey = keyPair.publicKey;

    // derive the shared secret and keep it for this handshake
    try {
      auto shared = crypto::deriveSharedSecret(clientRecord.clientKey, keyPair.privateKey);
      auto secret = std::make_shared<SharedSecret>();
      secret->key = crypto::hkdfDeriveKey(shared, clientRecord.clientNonce,
                                          serverRecord.serverNonce);
      secret->nonce = crypto::hkdfDeriveNonce(shared, clientRecord.clientNonce,
                                              serverRecord.serverNonce);
      m_pendingSecrets[interest.getName().toUri()] = secret;
    }
    catch (const std::exception& e) {
      printLine(std::string("RICE-SERVER: key derivation failed: ") + e.what());
    }
  }

  ndn::Interest i2(makeI2Name(rnpComponent));
  i2.setInterestLifetime(2000_ms);
  i2.setApplicationParameters(encode(serverRecord));
  printLine("RICE-SERVER: sending I2 " + i2.getName().toUri());

  ndn::Name i1Name = interest.getName();
  m_face.expressInterest(i2,
    [this, i1Name] (const Interest& i2x, const Data& d2) {
      // create session state only after D2 arrives (authorization gate)
      auto session = std::make_shared<Session>();
      onD2(i2x, d2, session, i1Name);
    },
    [] (const Interest&, const lp::Nack&) {
      printLine("RICE-SERVER: I2 Nacked (client gone)");
    },
    [] (const Interest&) {
      printLine("RICE-SERVER: I2 timed out (client gone)");
    });
}

void
Server::onD2(const Interest&, const Data& d2, const std::shared_ptr<Session>& session,
             const ndn::Name& i1Name)
{
  printLine("RICE-SERVER: received D2 " + d2.getName().toUri());

  // Client authorization (draft Section 3.5): the D2 signature authenticates
  // the client.
  if (m_authCallback && !m_authCallback(d2)) {
    printLine("RICE-SERVER: D2 not authorized, dropping");
    return;
  }

  uint8_t flags = 0;
  std::vector<Param> params;
  const auto& content = d2.getContent();
  auto wire = span<const uint8_t>(content.value(), content.value_size());
  if (wire.size() >= 2 && wire[1] & FLAG_ENCRYPTED_PARAMS) {
    // Parameters encrypted with a secret derived in a previous handshake.
    auto it = m_pendingSecrets.find(i1Name.toUri());
    if (it == m_pendingSecrets.end()) {
      printLine("RICE-SERVER: encrypted params but no shared secret, dropping");
      return;
    }
    try {
      auto plaintext = crypto::aesGcmDecrypt(it->second->key, it->second->nonce, {},
                                             wire.subspan(2));
      if (!decodeD2Content(span<const uint8_t>(plaintext), flags, params)) {
        printLine("RICE-SERVER: invalid decrypted D2 payload");
        return;
      }
      printLine("RICE-SERVER: decrypted parameters with prior shared secret");
    }
    catch (const std::exception& e) {
      printLine(std::string("RICE-SERVER: D2 decryption failed: ") + e.what());
      return;
    }
  }
  else {
    if (!decodeD2Content(wire, flags, params)) {
      printLine("RICE-SERVER: invalid D2 payload");
      return;
    }
  }

  for (const auto& param : params) {
    printLine("RICE-SERVER: param " + param.key + " (" +
              std::to_string(param.value.size()) + " bytes)");
  }

  // Allocate the session and start the computation.
  session->thunkName = m_thunkPrefix;
  const auto inv = "inv-" + std::to_string(++m_sessionCounter);
  session->thunkName.append(ndn::name::Component(ndn::span<const uint8_t>(
    reinterpret_cast<const uint8_t*>(inv.data()), inv.size())));
  ndn::random::generateSecureBytes(session->token);

  // D1: thunk name, estimated completion time, auth token.
  D1Payload payload;
  payload.thunkName = session->thunkName;
  payload.estimateMs = std::max<uint64_t>(1, m_computeDelayMs / 2);
  payload.token = session->token;

  ndn::Data d1(i1Name);
  d1.setContent(encode(payload));
  m_keyChain.sign(d1, signingWithSha256());
  m_face.put(d1);
  printLine("RICE-SERVER: sent D1, thunk=" + session->thunkName.toUri());

  m_sessions[session->thunkName] = session;

  // Run the computation after the configured delay (decoupled from the
  // network timescale, draft Section 3.7). The method handler already ran
  // at D2 time; the delay only gates result availability.
  auto scheduler = std::make_shared<ndn::scheduler::Scheduler>(m_face.getIoContext());
  scheduler->schedule(ndn::time::milliseconds(m_computeDelayMs), [this, session] {
    session->state = Session::State::READY;
    printLine("RICE-SERVER: computation finished for " + session->thunkName.toUri());
  });
  m_schedulers.push_back(std::move(scheduler));

  // Invoke the method handler now (its output is stored in the session).
  if (m_methodHandler) {
    session->result = m_methodHandler(params);
  }
  else {
    session->result = {'o', 'k'};
  }
}

void
Server::onThunkInterest(const InterestFilter&, const Interest& interest)
{
  printLine("RICE-SERVER: thunk interest " + interest.getName().toUri());

  // Strip the optional "t=<token>" component before the session lookup.
  ndn::Name thunkName = interest.getName();
  if (!thunkName.empty()) {
    const auto& last = thunkName[-1];
    if (last.value_size() > 2 &&
        std::memcmp(last.value(), "t=", 2) == 0) {
      thunkName = thunkName.getPrefix(-1);
    }
  }

  auto it = m_sessions.find(thunkName);
  if (it == m_sessions.end()) {
    printLine("RICE-SERVER: unknown thunk, ignoring");
    return;
  }
  const auto& session = it->second;

  if (session->state == Session::State::READY) {
    ndn::Data result(interest.getName());
    result.setContent(session->result);
    // referentially opaque invocation: never reuse a cached result
    result.setFreshnessPeriod(0_ms);
    m_keyChain.sign(result, signingWithSha256());
    m_face.put(result);
    printLine("RICE-SERVER: result served for " + session->thunkName.toUri());
  }
  else {
    ThunkUpdate update;
    update.estimateMs = std::max<uint64_t>(1, m_computeDelayMs / 3);
    ndn::Data pending(interest.getName());
    pending.setContentType(CONTENT_TYPE_THUNK_UPDATE);
    pending.setContent(encode(update));
    pending.setFreshnessPeriod(0_ms);
    m_keyChain.sign(pending, signingWithSha256());
    m_face.put(pending);
    printLine("RICE-SERVER: not ready, estimate update sent");
  }
}

} // namespace rice
