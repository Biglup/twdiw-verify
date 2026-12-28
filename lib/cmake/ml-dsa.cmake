# Experimental verification of ML-DSA-65 signatures. lib/CMakeLists.txt includes this file only when
# TWDIW_ML_DSA_ENABLED is ON. The sources are listed here and not in TWDIW_VERIFY_SOURCES because the
# language bindings compile every source of that list, and they do not carry this part.

# mldsa-native is vendored code. Like HACL* it is built apart from the library sources, with no
# library warnings and no clang-tidy. Its configuration is ours and is not among the vendored files.
SET (TWDIW_MLDSA_NATIVE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/external/mldsa-native)
SET (TWDIW_MLDSA_NATIVE_INCLUDE_DIRS ${TWDIW_MLDSA_NATIVE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto)
SET (TWDIW_MLDSA_NATIVE_DEFINITIONS MLD_CONFIG_FILE="ml_dsa_native_config.h")

ADD_LIBRARY (twdiw-mldsa-native OBJECT ${TWDIW_MLDSA_NATIVE_DIR}/mldsa_native.c)

TARGET_INCLUDE_DIRECTORIES (twdiw-mldsa-native SYSTEM PRIVATE ${TWDIW_MLDSA_NATIVE_INCLUDE_DIRS})
TARGET_COMPILE_DEFINITIONS (twdiw-mldsa-native PRIVATE ${TWDIW_MLDSA_NATIVE_DEFINITIONS})

IF (NOT MSVC)
  TARGET_COMPILE_OPTIONS (twdiw-mldsa-native PRIVATE -w)
ENDIF ()

SET_TARGET_PROPERTIES (twdiw-mldsa-native PROPERTIES POSITION_INDEPENDENT_CODE ON C_CLANG_TIDY "")

IF (CMAKE_BUILD_TYPE STREQUAL "Fuzz")
  TARGET_COMPILE_OPTIONS (twdiw-mldsa-native PRIVATE -g -O1 -fsanitize=fuzzer-no-link,address,undefined)
ENDIF ()

TARGET_SOURCES (twdiw-verify PRIVATE src/crypto/ml_dsa_65.c $<TARGET_OBJECTS:twdiw-mldsa-native>)
TARGET_INCLUDE_DIRECTORIES (twdiw-verify SYSTEM PRIVATE ${TWDIW_MLDSA_NATIVE_INCLUDE_DIRS})

# The public headers declare the ML-DSA functions only when this is defined, so it is passed on to
# every target that links the library.
TARGET_COMPILE_DEFINITIONS (twdiw-verify PUBLIC TWDIW_ML_DSA_ENABLED PRIVATE ${TWDIW_MLDSA_NATIVE_DEFINITIONS})
