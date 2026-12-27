CMAKE_MINIMUM_REQUIRED (VERSION 3.15)

FILE (STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" TWDIW_VERIFY_VERSION LIMIT_COUNT 1)

PROJECT (twdiw-verify VERSION ${TWDIW_VERIFY_VERSION} LANGUAGES C)

# OPTIONS ********************************************************************

OPTION (TESTING_ENABLED "Build the unit tests (requires GoogleTest and a C++ compiler)." OFF)
OPTION (COVERAGE_ENABLED "Instrument the library for code coverage." OFF)
OPTION (SANITIZERS_ENABLED "Build with AddressSanitizer and UndefinedBehaviorSanitizer." OFF)
OPTION (CLANG_TIDY_ENABLED "Run clang-tidy on the library and command line tool sources while building." OFF)
OPTION (TOOLS_ENABLED "Build the command line tool. With TESTING_ENABLED its tests are added to CTest." OFF)
OPTION (TWDIW_ML_DSA_ENABLED "Add the experimental verification of ML-DSA-65 issuer signatures (RFC 9964)." OFF)

# COMPILER SETTINGS **********************************************************

SET (CMAKE_C_STANDARD 99)
SET (CMAKE_C_STANDARD_REQUIRED ON)
SET (CMAKE_C_EXTENSIONS OFF)
SET (CMAKE_EXPORT_COMPILE_COMMANDS ON)

IF (NOT CMAKE_BUILD_TYPE)
  SET (CMAKE_BUILD_TYPE "Release")
ENDIF ()

IF (MSVC)
  SET (TWDIW_C_WARNINGS /W4 /WX)
ELSE ()
  SET (TWDIW_C_WARNINGS -Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion -Wsign-conversion
                        -Wcast-qual -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wvla)
ENDIF ()

IF (SANITIZERS_ENABLED)
  ADD_COMPILE_OPTIONS (-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  ADD_LINK_OPTIONS (-fsanitize=address,undefined)
ENDIF ()

IF (CLANG_TIDY_ENABLED)
  FIND_PROGRAM (CLANG_TIDY_EXE NAMES "clang-tidy" REQUIRED)
ENDIF ()

# TARGETS ********************************************************************

IF (TESTING_ENABLED)
  ENABLE_TESTING ()
ENDIF ()

ADD_SUBDIRECTORY (lib)

IF (TOOLS_ENABLED)
  ADD_SUBDIRECTORY (tools)
ENDIF ()

IF (CMAKE_BUILD_TYPE STREQUAL "Fuzz")
  ADD_SUBDIRECTORY (fuzz)
ENDIF ()
