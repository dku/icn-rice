/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the RICE (Remote Method Invocation in ICN) library.
 *
 * RICE is free software: you can redistribute it and/or modify it under the
 * terms of the MIT License, as found in LICENSE.
 */

#ifndef RICE_CLIENT_HPP
#define RICE_CLIENT_HPP

#include "rice/profile.hpp"
#include "rice/crypto.hpp"

#include <ndn-cxx/face.hpp>
#include <ndn-cxx/interest-filter.hpp>
#include <ndn-cxx/security/key-chain.hpp>
#include <ndn-cxx/util/scheduler.hpp>

#include <functional>

namespace rice {

using namespace ndn;

/**
 * @brief RICE client: runs the 4-way handshake and retrieves the thunk result.
 *
 * Usage:
 *   rice::Client client(face, methodPrefix);
 *   client.invoke(params, [] (const Result& result) { ... });
 *
 * invoke() sends I1 (a Trigger Interest whose name ends with the Reflexive
 * Name Prefix), answers the server's I2 Reflexive Interest with the D2 Data
 * (client parameters, optionally encrypted with a secret derived in a
 * previous handshake), receives D1 with the thunk name, and polls the thunk
 * until the result arrives.
 */
class Client : boost::noncopyable
{
public:
  struct Result
  {
    /** @brief The thunk name the result was retrieved under. */
    ndn::Name thunkName;
    /** @brief Result payload (Data content). */
    std::vector<uint8_t> content;
    /** @brief Whether the result was retrieved successfully. */
    bool ok = false;
    /** @brief Failure description, when ok is false. */
    std::string error;
  };

  using ResultCallback = std::function<void(const Result&)>;

  /**
   * @brief Constructor.
   * @param face the ndn-cxx Face to operate on.
   * @param methodPrefix the RICE method name prefix (e.g. /rice/demo/compute).
   * @param enableEcdh negotiate a shared secret for encrypting the parameters
   *                    of subsequent handshakes (draft Section 3.4/3.6).
   * @param maxRetries maximum number of thunk poll retries before giving up.
   */
  Client(Face& face, const ndn::Name& methodPrefix,
         bool enableEcdh = true, size_t maxRetries = 20);

  ~Client();

  /**
   * @brief Invoke the remote method.
   * @param params input parameters (by reference, draft Section 3.6).
   * @param onResult callback invoked exactly once with the final result.
   */
  void
  invoke(std::vector<Param> params, ResultCallback onResult);

private:
  void
  onReflexiveInterest(const InterestFilter& filter, const Interest& interest);

  void
  onTriggerData(const Interest& interest, const Data& data);

  void
  onTriggerNack(const Interest& interest, const lp::Nack& nack);

  void
  pollThunk(const ndn::Name& thunkName, std::vector<uint8_t> token, size_t retriesLeft);

  void
  onThunkData(Data data, const ndn::Name& thunkName, std::vector<uint8_t> token,
              size_t retriesLeft);

  void
  finish(const Result& result);

private:
  Face& m_face;
  ndn::Name m_methodPrefix;
  KeyChain m_keyChain;
  bool m_enableEcdh;
  size_t m_maxRetries;

  // Handshake state
  HandshakeRecord m_handshake;
  ndn::name::Component m_rnpComponent;
  InterestFilterHandle m_rnpFilterHandle;
  ResultCallback m_onResult;
  std::vector<Param> m_params;
  std::shared_ptr<crypto::EcdhKeyPair> m_pendingEcdh;
  std::shared_ptr<ndn::scheduler::Scheduler> m_schedulerHolder;

  // Secret from the previous handshake, used to encrypt the next D2 params.
  std::optional<std::array<uint8_t, DERIVED_KEY_LENGTH>> m_sharedKey;
  std::optional<std::array<uint8_t, GCM_NONCE_LENGTH>> m_sharedNonce;
};

} // namespace rice

#endif // RICE_CLIENT_HPP
