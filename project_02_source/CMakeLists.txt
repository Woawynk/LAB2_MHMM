cmake_minimum_required(VERSION 3.25)
project(secure_note_share LANGUAGES CXX)

include(CTest)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_package(httplib CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)

add_executable(lab2
    src/main.cpp
    src/crypto.cpp
    src/store.cpp
    src/utils.cpp
    src/net_utils.cpp
    src/server.cpp
    src/cli.cpp
)
target_include_directories(lab2 PRIVATE include)
target_link_libraries(lab2 PRIVATE
    OpenSSL::Crypto
    OpenSSL::SSL
    httplib::httplib
    nlohmann_json::nlohmann_json
    unofficial::sqlite3::sqlite3
)
target_compile_definitions(lab2 PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
if(MSVC)
  target_compile_options(lab2 PRIVATE /W4 /permissive- /EHsc)
else()
  target_compile_options(lab2 PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(BUILD_TESTING)
  add_executable(share_context_test
      test/share_context_test.cpp
      src/crypto.cpp
      src/store.cpp
  )
  target_include_directories(share_context_test PRIVATE include)
  target_link_libraries(share_context_test PRIVATE
      OpenSSL::Crypto
      nlohmann_json::nlohmann_json
      unofficial::sqlite3::sqlite3
  )
  if(MSVC)
    target_compile_options(share_context_test PRIVATE /W4 /permissive- /EHsc)
  else()
    target_compile_options(share_context_test PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  add_test(NAME share_context_test COMMAND share_context_test)

  add_executable(http_client_test
      test/http_client_test.cpp
      src/net_utils.cpp
      src/crypto.cpp
  )
  target_include_directories(http_client_test PRIVATE include)
  target_link_libraries(http_client_test PRIVATE
      OpenSSL::Crypto
      OpenSSL::SSL
      httplib::httplib
      nlohmann_json::nlohmann_json
  )
  target_compile_definitions(http_client_test PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
  if(MSVC)
    target_compile_options(http_client_test PRIVATE /W4 /permissive- /EHsc)
  else()
    target_compile_options(http_client_test PRIVATE -Wall -Wextra -Wpedantic)
  endif()
  add_test(NAME http_client_test COMMAND http_client_test)
endif()
