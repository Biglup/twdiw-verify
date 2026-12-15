SET (TWDIW_VERIFY_SOURCES
  src/error.c
  src/verify.c
  src/crypto/es256.c
  src/crypto/sha256.c
  src/did/did_key.c
  src/encoding/base58.c
  src/encoding/base64.c
  src/encoding/base64url.c
  src/encoding/gzip.c
  src/jose/jwk.c
  src/jose/jws.c
  src/json/json.c
  src/sdjwt/sd_jwt.c
  src/status/status_list.c)

# HACL* is vendored, formally verified code. It is built apart from the library sources so it
# keeps its own flags: no library warnings and no clang-tidy.
SET (TWDIW_HACL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/external/hacl)

SET (TWDIW_HACL_INCLUDE_DIRS
  ${TWDIW_HACL_DIR}
  ${TWDIW_HACL_DIR}/karamel/include
  ${TWDIW_HACL_DIR}/karamel/krmllib/dist/minimal)

ADD_LIBRARY (twdiw-hacl OBJECT
  ${TWDIW_HACL_DIR}/Hacl_Hash_SHA2.c
  ${TWDIW_HACL_DIR}/Hacl_P256.c)

TARGET_INCLUDE_DIRECTORIES (twdiw-hacl SYSTEM PRIVATE ${TWDIW_HACL_INCLUDE_DIRS})
TARGET_COMPILE_DEFINITIONS (twdiw-hacl PRIVATE _DEFAULT_SOURCE)

IF (NOT MSVC)
  TARGET_COMPILE_OPTIONS (twdiw-hacl PRIVATE -w)
ENDIF ()

SET_TARGET_PROPERTIES (twdiw-hacl PROPERTIES POSITION_INDEPENDENT_CODE ON C_CLANG_TIDY "")

# puff is the inflate implementation of zlib's contrib folder, vendored unmodified. Like HACL* it
# is built apart from the library sources, with no library warnings and no clang-tidy.
SET (TWDIW_PUFF_DIR ${CMAKE_CURRENT_SOURCE_DIR}/external/puff)

ADD_LIBRARY (twdiw-puff OBJECT ${TWDIW_PUFF_DIR}/puff.c)

IF (NOT MSVC)
  TARGET_COMPILE_OPTIONS (twdiw-puff PRIVATE -w)
ENDIF ()

SET_TARGET_PROPERTIES (twdiw-puff PROPERTIES POSITION_INDEPENDENT_CODE ON C_CLANG_TIDY "")

ADD_LIBRARY (twdiw-verify ${TWDIW_VERIFY_SOURCES} $<TARGET_OBJECTS:twdiw-hacl> $<TARGET_OBJECTS:twdiw-puff>)

TARGET_INCLUDE_DIRECTORIES (twdiw-verify PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>)

TARGET_INCLUDE_DIRECTORIES (twdiw-verify SYSTEM PRIVATE ${TWDIW_HACL_INCLUDE_DIRS} ${TWDIW_PUFF_DIR})
TARGET_COMPILE_DEFINITIONS (twdiw-verify PRIVATE _DEFAULT_SOURCE)

TARGET_COMPILE_OPTIONS (twdiw-verify PRIVATE ${TWDIW_C_WARNINGS})

# HACL* declares the message it hashes as non-const, so the SHA-256 wrapper has to cast the
# qualifier away. See MISRA.md, rule 11.8.
IF (NOT MSVC)
  SET_SOURCE_FILES_PROPERTIES (src/crypto/sha256.c PROPERTIES COMPILE_OPTIONS -Wno-cast-qual)
ENDIF ()

IF (COVERAGE_ENABLED)
  TARGET_COMPILE_OPTIONS (twdiw-verify PRIVATE --coverage -O0 -g)
  TARGET_LINK_OPTIONS (twdiw-verify PUBLIC --coverage)
ENDIF ()

IF (CMAKE_BUILD_TYPE STREQUAL "Fuzz")
  TARGET_COMPILE_OPTIONS (twdiw-verify PRIVATE -g -O1 -fsanitize=fuzzer-no-link,address,undefined)
  TARGET_COMPILE_OPTIONS (twdiw-hacl PRIVATE -g -O1 -fsanitize=fuzzer-no-link,address,undefined)
  TARGET_COMPILE_OPTIONS (twdiw-puff PRIVATE -g -O1 -fsanitize=fuzzer-no-link,address,undefined)
ENDIF ()

IF (CLANG_TIDY_ENABLED)
  SET_TARGET_PROPERTIES (twdiw-verify PROPERTIES C_CLANG_TIDY "${CLANG_TIDY_EXE}")
ENDIF ()

INSTALL (TARGETS twdiw-verify ARCHIVE DESTINATION lib LIBRARY DESTINATION lib)
INSTALL (DIRECTORY include/twdiw DESTINATION include)

IF (TESTING_ENABLED)
  ENABLE_LANGUAGE (CXX)
  SET (CMAKE_CXX_STANDARD 17)
  SET (CMAKE_CXX_STANDARD_REQUIRED ON)

  FIND_PACKAGE (GTest REQUIRED)
  INCLUDE (GoogleTest)

  ADD_EXECUTABLE (twdiw-verify-tests
    tests/error.cpp
    tests/twdiw.cpp
    tests/twdiw_c.c
    tests/verify.cpp
    tests/crypto/es256.cpp
    tests/crypto/sha256.cpp
    tests/did/did_key.cpp
    tests/encoding/base58.cpp
    tests/encoding/base64.cpp
    tests/encoding/base64url.cpp
    tests/encoding/gzip.cpp
    tests/jose/jwk.cpp
    tests/jose/jws.cpp
    tests/json/json.cpp
    tests/sdjwt/sd_jwt.cpp
    tests/status/status_list.cpp)

  # The C source checks that the umbrella header alone compiles as strict C99.
  IF (NOT MSVC)
    SET_SOURCE_FILES_PROPERTIES (tests/twdiw_c.c PROPERTIES COMPILE_OPTIONS "${TWDIW_C_WARNINGS}")
  ENDIF ()

  TARGET_LINK_LIBRARIES (twdiw-verify-tests PRIVATE twdiw-verify GTest::gtest GTest::gtest_main)

  GTEST_DISCOVER_TESTS (twdiw-verify-tests)
ENDIF ()
