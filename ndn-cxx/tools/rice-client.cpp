/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * Copyright (c) 2026,  Dirk Kutscher.
 *
 * RICE demo client: invokes the "compute" method with the parameters given
 * on the command line (key=value pairs) and prints the result.
 */

#include <rice/client.hpp>

#include <ndn-cxx/face.hpp>
#include <ndn-cxx/transport/unix-transport.hpp>
#include <ndn-cxx/util/time.hpp>

#include <iostream>

int
main(int argc, char** argv)
{
  std::string faceUri = "unix:///tmp/ndn-rice/nfd.sock";
  std::string methodPrefix = "/rice/demo/compute";
  if (argc > 1) faceUri = argv[1];
  if (argc > 2) methodPrefix = argv[2];

  std::vector<rice::Param> params;
  for (int i = 3; i < argc; ++i) {
    std::string arg = argv[i];
    auto eq = arg.find('=');
    rice::Param param;
    if (eq == std::string::npos) {
      param.key = arg;
    }
    else {
      param.key = arg.substr(0, eq);
      param.value.assign(arg.begin() + eq + 1, arg.end());
    }
    params.push_back(std::move(param));
  }
  if (params.empty()) {
    params.push_back({"input", std::vector<uint8_t>{'h', 'e', 'l', 'l', 'o'}});
  }

  try {
    auto transport = ndn::UnixTransport::create(faceUri);
    ndn::Face face(transport);

    bool finished = false;
    int status = 1;
    rice::Client client(face, methodPrefix);
    client.invoke(std::move(params), [&] (const rice::Client::Result& result) {
      if (result.ok) {
        std::cout << "RESULT: "
                  << std::string(reinterpret_cast<const char*>(result.content.data()),
                                 result.content.size())
                  << std::endl;
        status = 0;
      }
      else {
        std::cerr << "INVOKE-FAILED: " << result.error << std::endl;
      }
      finished = true;
      face.shutdown(); // stop processEvents once the invocation concluded
    });
    face.processEvents(ndn::time::milliseconds(20000));
    return finished ? status : 1;
  }
  catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << std::endl;
    return 1;
  }
}
