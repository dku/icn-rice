cmake_minimum_required(VERSION 3.20)

# The ndn-cxx installation on this machine may be a single-architecture
# build.  Match its architecture so the linker does not pick a slice the
# library does not have.
if(APPLE)
  find_program(_PKG_CONFIG pkg-config)
  if(_PKG_CONFIG)
    execute_process(COMMAND ${_PKG_CONFIG} --variable=libdir libndn-cxx
                    OUTPUT_VARIABLE _NDN_LIBDIR OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    if(_NDN_LIBDIR)
      execute_process(COMMAND file "${_NDN_LIBDIR}/libndn-cxx.dylib"
                      OUTPUT_VARIABLE _NDN_FILEINFO ERROR_QUIET)
      if(_NDN_FILEINFO MATCHES "x86_64" AND NOT _NDN_FILEINFO MATCHES "arm64")
        set(CMAKE_OSX_ARCHITECTURES "x86_64" CACHE STRING "Match ndn-cxx architecture" FORCE)
      endif()
    endif()
  endif()
endif()

project(ndn-rice VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

find_package(PkgConfig REQUIRED)
pkg_check_modules(NDN_CXX REQUIRED IMPORTED_TARGET libndn-cxx)
pkg_check_modules(OPENSSL REQUIRED IMPORTED_TARGET openssl)

add_library(ndn-rice
  src/profile.cpp
  src/crypto.cpp
  src/client.cpp
  src/server.cpp
)
target_include_directories(ndn-rice PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(ndn-rice PUBLIC PkgConfig::NDN_CXX PkgConfig::OPENSSL)

foreach(tool rice-client rice-server)
  add_executable(${tool} tools/${tool}.cpp)
  target_link_libraries(${tool} PRIVATE ndn-rice)
endforeach()

enable_testing()
add_executable(rice-test tests/test_rice.cpp)
target_link_libraries(rice-test PRIVATE ndn-rice)
add_test(NAME rice-unit COMMAND rice-test)

install(TARGETS ndn-rice rice-client rice-server
        RUNTIME DESTINATION bin
        LIBRARY DESTINATION lib
        ARCHIVE DESTINATION lib)
install(DIRECTORY include/ DESTINATION include)
