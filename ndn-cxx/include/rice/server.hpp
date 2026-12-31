/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * This file is part of the RICE (Remote Method Invocation in ICN) library.
 *
 * RICE is free software: you can redistribute it and/or modify it under the
 * terms of the MIT License, as found in LICENSE.
 */

#ifndef RICE_SERVER_HPP
#define RICE_SERVER_HPP

#include "rice/profile.hpp"

#include <ndn-cxx/face.hpp>
#include <ndn-cxx/security/key-chain.hpp>
#include <ndn-cxx/util/scheduler.hpp>

#include <functional>
#include <map>
#include <memory>

namespace rice {

using namespace ndn;

/**
 * @brief RICE server: answers I1 Trigger Interests, runs the reverse-path
 *        handshake, executes the method, and serves the thunk.
 *
 * Usage:
 *   rice::Server server(face, methodPrefix, thunkPrefix);
 *   server.setMethodHandler([] (params) { return "result"; });
 *   server.setAuthCallback([] (const Data& d2) { return true; });
 *   server.registerPrefixes();
 *
 * The server allocates no per-client state before receiving the client's D2
 * (draft Section 4, SYN-flood protection); the state is created when D2
 * authorizes.
 */
class Server : boost::noncopyable
{
public:
  /** @brief Method execution callback: parameters -> result content. */
  using MethodHandler = std::function<std::vector<uint8_t>(const std::vector<Param>&)>;

  /**
   * @brief Client authorization callback for the D2 Data.
   * @return true if the D2 signer is authorized (draft Section 3.5).
   */
  using AuthCallback = std::function<bool(const ndn::Data&)>;

  /**
   * @brief Constructor.
   * @param face the ndn-cxx Face to operate on.
   * @param methodPrefix the RICE method name prefix.
   * @param thunkPrefix the prefix under which thunk names are created.
   * @param computeDelayMs artificial computation delay before results are
   *                       ready (demonstrates thunk-based retrieval).
   */
  Server(Face& face, const ndn::Name& methodPrefix, const ndn::Name& thunkPrefix,
         uint64_t computeDelayMs = 0);

  void
  setMethodHandler(MethodHandler handler)
  {
    m_methodHandler = std::move(handler);
  }

  void
  setAuthCallback(AuthCallback callback)
  {
    m_authCallback = std::move(callback);
  }

  /**
   * @brief Register the Interest filters and FIB routes for the method and
   *        thunk prefixes.
   */
  void
  registerPrefixes();

private:
  struct Session
  {
    enum class State { COMPUTING, READY } state = State::COMPUTING;
    ndn::Name thunkName;
    std::vector<uint8_t> token;
    std::vector<uint8_t> result;
  };

  /** @brief Shared secret derived from a handshake (used for the next one). */
  struct SharedSecret
  {
    std::array<uint8_t, DERIVED_KEY_LENGTH> key{};
    std::array<uint8_t, GCM_NONCE_LENGTH> nonce{};
  };

  void
  onTriggerInterest(const InterestFilter& filter, const Interest& interest);

  void
  onD2(const Interest& i2, const Data& d2, const std::shared_ptr<Session>& session,
       const ndn::Name& i1Name);

  void
  onThunkInterest(const InterestFilter& filter, const Interest& interest);

private:
  Face& m_face;
  ndn::Name m_methodPrefix;
  ndn::Name m_thunkPrefix;
  KeyChain m_keyChain;
  uint64_t m_computeDelayMs;

  MethodHandler m_methodHandler;
  AuthCallback m_authCallback;

  std::map<ndn::Name, std::shared_ptr<Session>> m_sessions;
  std::map<std::string, std::shared_ptr<SharedSecret>> m_pendingSecrets;
  std::vector<std::shared_ptr<ndn::scheduler::Scheduler>> m_schedulers;
  RegisteredPrefixHandle m_methodHandle;
  RegisteredPrefixHandle m_thunkHandle;
  uint64_t m_sessionCounter = 0;
};

} // namespace rice

#endif // RICE_SERVER_HPP
