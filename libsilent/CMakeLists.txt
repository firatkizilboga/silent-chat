cmake_minimum_required(VERSION 3.16)
project(libsilent LANGUAGES C CXX)

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)

add_library(silent src/silent_core.c src/silent.cpp)
target_compile_features(silent PRIVATE c_std_99 cxx_std_17)
set_target_properties(silent PROPERTIES
  C_STANDARD 99
  C_STANDARD_REQUIRED ON
  C_EXTENSIONS OFF
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED ON
  CXX_EXTENSIONS OFF
  POSITION_INDEPENDENT_CODE ON
  WINDOWS_EXPORT_ALL_SYMBOLS OFF
)
target_compile_definitions(silent PRIVATE SILENT_BUILDING)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(silent PRIVATE
    -Wall -Wextra -Wpedantic -Werror -fvisibility=hidden
    $<$<COMPILE_LANGUAGE:CXX>:-fvisibility-inlines-hidden>
  )
  if(NOT EMSCRIPTEN)
    target_compile_options(silent PRIVATE -fstack-protector-strong)
  endif()
endif()

target_include_directories(silent PUBLIC include)
target_link_libraries(silent PRIVATE OpenSSL::Crypto)

install(TARGETS silent)
install(FILES include/silent.h include/silent_core.h DESTINATION include)

find_program(PROVERIF_EXECUTABLE proverif)
if(PROVERIF_EXECUTABLE)
  add_custom_target(verify-protocol
    COMMAND ${CMAKE_COMMAND} -E env PROVERIF=${PROVERIF_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/verification/check.sh
    VERBATIM)
endif()

find_program(CBMC_EXECUTABLE cbmc)
if(CBMC_EXECUTABLE)
  add_custom_target(verify-cbmc
    COMMAND ${CMAKE_COMMAND} -E env CBMC=${CBMC_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/verification/cbmc/run_cbmc.sh
    VERBATIM)
endif()

option(LIBSILENT_BUILD_TESTS "Build libsilent C++ unit tests" OFF)
if(LIBSILENT_BUILD_TESTS)
  enable_testing()
  add_executable(test_silent tests/test_silent.cpp src/silent_core.c)
  target_compile_features(test_silent PRIVATE c_std_99 cxx_std_17)
  target_link_libraries(test_silent PRIVATE silent OpenSSL::Crypto)
  add_test(NAME test_silent COMMAND test_silent)
endif()
