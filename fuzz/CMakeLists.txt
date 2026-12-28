IF (NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
  MESSAGE (FATAL_ERROR "The Fuzz build type requires clang (libFuzzer).")
ENDIF ()

FUNCTION (ADD_FUZZER name)
  ADD_EXECUTABLE (${name} ${name}.c)
  TARGET_COMPILE_OPTIONS (${name} PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined)
  TARGET_LINK_OPTIONS (${name} PRIVATE -fsanitize=fuzzer,address,undefined)
  TARGET_LINK_LIBRARIES (${name} PRIVATE twdiw-verify)
ENDFUNCTION ()

ADD_FUZZER (base58_fuzzer)
ADD_FUZZER (base64url_fuzzer)
ADD_FUZZER (did_key_fuzzer)
ADD_FUZZER (json_fuzzer)
ADD_FUZZER (jws_fuzzer)
ADD_FUZZER (sd_jwt_fuzzer)
ADD_FUZZER (simple_fuzzer)
ADD_FUZZER (status_list_fuzzer)
ADD_FUZZER (verify_fuzzer)

# The library cannot sign, so the verification fuzzer, the status list fuzzer and the fuzzer of
# the binding layer start from the signed fixtures of the unit tests.
TARGET_INCLUDE_DIRECTORIES (simple_fuzzer PRIVATE ${PROJECT_SOURCE_DIR}/lib/tests)
TARGET_INCLUDE_DIRECTORIES (status_list_fuzzer PRIVATE ${PROJECT_SOURCE_DIR}/lib/tests)
TARGET_INCLUDE_DIRECTORIES (verify_fuzzer PRIVATE ${PROJECT_SOURCE_DIR}/lib/tests)

# With the ML-DSA-65 functions in the library, these two start from the example key and the example
# token of RFC 9964.
IF (TWDIW_ML_DSA_ENABLED)
  TARGET_INCLUDE_DIRECTORIES (did_key_fuzzer PRIVATE ${PROJECT_SOURCE_DIR}/lib/tests)
  TARGET_INCLUDE_DIRECTORIES (jws_fuzzer PRIVATE ${PROJECT_SOURCE_DIR}/lib/tests)
ENDIF ()
