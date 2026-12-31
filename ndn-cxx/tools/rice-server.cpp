/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * RICE demo server: serves the "compute" method under /rice/demo/compute.
 * The method concatenates the parameters and returns their SHA-256 digest
 * plus the parameter count; a configurable delay demonstrates thunk-based
 * result retrieval.
 */

#include <rice/profile.hpp>
#include <rice/server.hpp>

#include <ndn-cxx/face.hpp>
#include <ndn-cxx/security/signing-helpers.hpp>
#include <ndn-cxx/transport/unix-transport.hpp>

#include <openssl/evp.h>

#include <iostream>
#include <sstream>

namespace {

std::string
hexEncode(const unsigned char* data, size_t length)
{
  std::ostringstream out;
  out << std::hex;
  for (size_t i = 0; i < length; ++i) {
    out << ((data[i] >> 4) & 0xf) << (data[i] & 0xf);
  }
  return out.str();
}

} // anonymous namespace

int
main(int argc, char** argv)
{
  std::string faceUri = "unix:///tmp/ndn-rice/nfd.sock";
  uint64_t delayMs = 800;
  if (argc > 1) faceUri = argv[1];
  if (argc > 2) delayMs = std::stoull(argv[2]);

  try {
    auto transport = ndn::UnixTransport::create(faceUri);
    ndn::Face face(transport);

    rice::Server server(face, "/rice/demo/compute", "/rice/demo/thunk", delayMs);

    server.setAuthCallback([] (const ndn::Data&) {
      // demo policy: accept any well-formed signed D2
      return true;
    });

    server.setMethodHandler([] (const std::vector<rice::Param>& params) {
      EVP_MD_CTX* ctx = EVP_MD_CTX_new();
      EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
      for (const auto& param : params) {
        EVP_DigestUpdate(ctx, param.key.data(), param.key.size());
        EVP_DigestUpdate(ctx, param.value.data(), param.value.size());
      }
      unsigned char digest[EVP_MAX_MD_SIZE];
      unsigned int digestLen = 0;
      EVP_DigestFinal_ex(ctx, digest, &digestLen);
      EVP_MD_CTX_free(ctx);
      std::string result = "sha256=" + hexEncode(digest, digestLen) +
                           " params=" + std::to_string(params.size());
      return std::vector<uint8_t>(result.begin(), result.end());
    });

    server.registerPrefixes();
    face.processEvents();
  }
  catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << std::endl;
    return 1;
  }
  return 0;
}
