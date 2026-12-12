cmake_minimum_required(VERSION 3.16)
project(libsilentclient LANGUAGES C CXX)

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto SSL)

set(SC_SOURCES
  src/sc_vault.cpp
  src/sc_client.cpp
)
if(NOT EMSCRIPTEN)
  list(APPEND SC_SOURCES src/sc_http_posix.cpp)
endif()

add_library(silentclient ${SC_SOURCES})
target_compile_features(silentclient PRIVATE cxx_std_17)
set_target_properties(silentclient PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED ON
  CXX_EXTENSIONS OFF
  POSITION_INDEPENDENT_CODE ON
  WINDOWS_EXPORT_ALL_SYMBOLS OFF
)
target_compile_definitions(silentclient PRIVATE SILENTCLIENT_BUILDING)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(silentclient PRIVATE
    -Wall -Wextra -Wpedantic -Werror -fvisibility=hidden -fvisibility-inlines-hidden
  )
  if(NOT EMSCRIPTEN)
    target_compile_options(silentclient PRIVATE -fstack-protector-strong)
  endif()
endif()

target_include_directories(silentclient
  PUBLIC include
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../libsilent/include
)
target_link_libraries(silentclient PRIVATE silent OpenSSL::Crypto)
if(NOT EMSCRIPTEN)
  target_link_libraries(silentclient PRIVATE OpenSSL::SSL)
endif()

install(TARGETS silentclient)
install(FILES include/silent_client.h DESTINATION include)
