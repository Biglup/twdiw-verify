SET (TWDIW_VERIFY_SOURCES
  src/error.c
  src/encoding/base64url.c)

ADD_LIBRARY (twdiw-verify ${TWDIW_VERIFY_SOURCES})

TARGET_INCLUDE_DIRECTORIES (twdiw-verify PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>)

TARGET_COMPILE_OPTIONS (twdiw-verify PRIVATE ${TWDIW_C_WARNINGS})

IF (COVERAGE_ENABLED)
  TARGET_COMPILE_OPTIONS (twdiw-verify PRIVATE --coverage -O0 -g)
  TARGET_LINK_OPTIONS (twdiw-verify PUBLIC --coverage)
ENDIF ()

IF (CMAKE_BUILD_TYPE STREQUAL "Fuzz")
  TARGET_COMPILE_OPTIONS (twdiw-verify PRIVATE -g -O1 -fsanitize=fuzzer-no-link,address,undefined)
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
    tests/encoding/base64url.cpp)

  TARGET_LINK_LIBRARIES (twdiw-verify-tests PRIVATE twdiw-verify GTest::gtest GTest::gtest_main)

  GTEST_DISCOVER_TESTS (twdiw-verify-tests)
ENDIF ()
