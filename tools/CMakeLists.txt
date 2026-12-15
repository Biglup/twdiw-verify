ADD_EXECUTABLE (twdiw-verify-cli twdiw-verify-cli/main.c)

TARGET_LINK_LIBRARIES (twdiw-verify-cli PRIVATE twdiw-verify)
TARGET_COMPILE_OPTIONS (twdiw-verify-cli PRIVATE ${TWDIW_C_WARNINGS})

IF (CLANG_TIDY_ENABLED)
  SET_TARGET_PROPERTIES (twdiw-verify-cli PROPERTIES C_CLANG_TIDY "${CLANG_TIDY_EXE}")
ENDIF ()

INSTALL (TARGETS twdiw-verify-cli RUNTIME DESTINATION bin)

IF (TESTING_ENABLED)
  SET (TWDIW_CLI_TESTS_DIR ${CMAKE_CURRENT_SOURCE_DIR}/twdiw-verify-cli/tests)
  SET (TWDIW_CLI_FIXTURES_DIR ${TWDIW_CLI_TESTS_DIR}/fixtures)
  SET (TWDIW_CLI_GENERATED_DIR ${CMAKE_CURRENT_BINARY_DIR}/generated)

  FILE (STRINGS ${TWDIW_CLI_FIXTURES_DIR}/now.txt TWDIW_CLI_NOW LIMIT_COUNT 1)
  FILE (STRINGS ${TWDIW_CLI_FIXTURES_DIR}/presentation-audience.txt TWDIW_CLI_AUDIENCE LIMIT_COUNT 1)
  FILE (STRINGS ${TWDIW_CLI_FIXTURES_DIR}/presentation-nonce.txt TWDIW_CLI_NONCE LIMIT_COUNT 1)

  FILE (STRINGS ${TWDIW_CLI_FIXTURES_DIR}/credential.txt TWDIW_CLI_CREDENTIAL LIMIT_COUNT 1)
  FILE (STRINGS ${TWDIW_CLI_FIXTURES_DIR}/presentation.txt TWDIW_CLI_PRESENTATION LIMIT_COUNT 1)

  SET (TWDIW_CLI_MAX_INPUT_SIZE 262144)
  MATH (EXPR TWDIW_CLI_OVERSIZED_INPUT_SIZE "${TWDIW_CLI_MAX_INPUT_SIZE} + 1")
  STRING (LENGTH "${TWDIW_CLI_CREDENTIAL}" TWDIW_CLI_CREDENTIAL_LENGTH)
  MATH (EXPR TWDIW_CLI_PADDING_SIZE "${TWDIW_CLI_MAX_INPUT_SIZE} - ${TWDIW_CLI_CREDENTIAL_LENGTH}")

  STRING (REPEAT "a" ${TWDIW_CLI_MAX_INPUT_SIZE} TWDIW_CLI_LARGEST_INPUT)
  STRING (REPEAT "a" ${TWDIW_CLI_OVERSIZED_INPUT_SIZE} TWDIW_CLI_OVERSIZED_INPUT)
  STRING (REPEAT " " ${TWDIW_CLI_PADDING_SIZE} TWDIW_CLI_PADDING)

  FILE (WRITE ${TWDIW_CLI_GENERATED_DIR}/empty.txt " \n")
  FILE (WRITE ${TWDIW_CLI_GENERATED_DIR}/not-a-jws.txt "This is not a credential.\n")
  FILE (WRITE ${TWDIW_CLI_GENERATED_DIR}/largest.txt "${TWDIW_CLI_LARGEST_INPUT}")
  FILE (WRITE ${TWDIW_CLI_GENERATED_DIR}/oversized.txt "${TWDIW_CLI_OVERSIZED_INPUT}")
  FILE (WRITE ${TWDIW_CLI_GENERATED_DIR}/credential-at-size-limit.txt "${TWDIW_CLI_CREDENTIAL}${TWDIW_CLI_PADDING}")
  FILE (WRITE ${TWDIW_CLI_GENERATED_DIR}/credential-over-size-limit.txt "${TWDIW_CLI_CREDENTIAL}${TWDIW_CLI_PADDING} ")
  FILE (WRITE ${TWDIW_CLI_GENERATED_DIR}/credential-crlf.txt "\r\n${TWDIW_CLI_CREDENTIAL}\r\n")
  FILE (WRITE ${TWDIW_CLI_GENERATED_DIR}/presentation-crlf.txt "\r\n${TWDIW_CLI_PRESENTATION}\r\n\r\n")

  # The characters the tool must write as escape sequences, as the bytes of their UTF-8
  # encoding: ESC, DEL, then U+00AD, U+180E, U+200B, U+200D, U+202E, U+2060, U+206A, U+FEFF,
  # U+FFF9 and U+E0001.
  STRING (ASCII 27 TWDIW_CLI_ESCAPE)
  STRING (ASCII 127 TWDIW_CLI_DELETE)
  STRING (ASCII 194 173 TWDIW_CLI_SOFT_HYPHEN)
  STRING (ASCII 225 160 142 TWDIW_CLI_MONGOLIAN_VOWEL_SEPARATOR)
  STRING (ASCII 226 128 139 TWDIW_CLI_ZERO_WIDTH_SPACE)
  STRING (ASCII 226 128 141 TWDIW_CLI_ZERO_WIDTH_JOINER)
  STRING (ASCII 226 128 174 TWDIW_CLI_RIGHT_TO_LEFT_OVERRIDE)
  STRING (ASCII 226 129 160 TWDIW_CLI_WORD_JOINER)
  STRING (ASCII 226 129 170 TWDIW_CLI_INHIBIT_SYMMETRIC_SWAPPING)
  STRING (ASCII 239 187 191 TWDIW_CLI_BYTE_ORDER_MARK)
  STRING (ASCII 239 191 185 TWDIW_CLI_ANNOTATION_ANCHOR)
  STRING (ASCII 243 160 128 129 TWDIW_CLI_LANGUAGE_TAG)

  STRING (JOIN "|" TWDIW_CLI_UNSAFE
          "${TWDIW_CLI_ESCAPE}"
          "${TWDIW_CLI_DELETE}"
          "${TWDIW_CLI_SOFT_HYPHEN}"
          "${TWDIW_CLI_MONGOLIAN_VOWEL_SEPARATOR}"
          "${TWDIW_CLI_ZERO_WIDTH_SPACE}"
          "${TWDIW_CLI_ZERO_WIDTH_JOINER}"
          "${TWDIW_CLI_RIGHT_TO_LEFT_OVERRIDE}"
          "${TWDIW_CLI_WORD_JOINER}"
          "${TWDIW_CLI_INHIBIT_SYMMETRIC_SWAPPING}"
          "${TWDIW_CLI_BYTE_ORDER_MARK}"
          "${TWDIW_CLI_ANNOTATION_ANCHOR}"
          "${TWDIW_CLI_LANGUAGE_TAG}")

  # Runs the tool and checks its exit code and its output, see run-test.cmake. The arguments
  # of the tool are separated by a vertical bar. The options after them are STDIN <file>, to
  # give the tool a file as its standard input, and REJECT <regex>, for text the output must
  # not have.
  FUNCTION (ADD_CLI_TEST name exit_code expect arguments)
    CMAKE_PARSE_ARGUMENTS (TEST "" "STDIN;REJECT" "" ${ARGN})

    ADD_TEST (
      NAME twdiw-verify-cli.${name}
      COMMAND ${CMAKE_COMMAND}
              -DTOOL=$<TARGET_FILE:twdiw-verify-cli>
              -DARGUMENTS=${arguments}
              -DEXIT_CODE=${exit_code}
              -DEXPECT=${expect}
              -DREJECT=${TEST_REJECT}
              -DSTDIN=${TEST_STDIN}
              -P ${TWDIW_CLI_TESTS_DIR}/run-test.cmake
      WORKING_DIRECTORY ${TWDIW_CLI_FIXTURES_DIR})
  ENDFUNCTION ()

  SET (TWDIW_CLI_VALID "RESULT: VALID\n$")
  SET (TWDIW_CLI_RESULT_LINE "\nRESULT: ")
  SET (TWDIW_CLI_NOT_CHECKED "NOT CHECKED: issuer trust, revocation, suspension and the credential schema")
  SET (TWDIW_CLI_REQUEST "--audience|${TWDIW_CLI_AUDIENCE}|--nonce|${TWDIW_CLI_NONCE}")

  ADD_CLI_TEST (credential_valid 0 "Input: credential.*Issuer DID: did:key:z.*List URL: https://issuer.example/api/status-list/ExampleMemberCredential/r0\n    Index: 7\n    Purpose: revocation.*Disclosed claims: 3.*\"memberId\": \"A000000001\".*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (credential_valid_states_what_is_not_checked 0 "${TWDIW_CLI_NOT_CHECKED}.*<registry URL>/<issuer DID>.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (credential_valid_from_standard_input 0 "${TWDIW_CLI_VALID}"
                "--now|${TWDIW_CLI_NOW}" STDIN credential.txt)
  ADD_CLI_TEST (credential_valid_named_as_credential 0 "${TWDIW_CLI_VALID}"
                "--credential|credential.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (credential_without_disclosures_is_recognized 0 "Input: credential.*Disclosed claims: 0.*${TWDIW_CLI_VALID}"
                "credential-no-disclosures.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (credential_control_characters_are_escaped 0 "Credential id: https://issuer.example/\\\\u001B\\[2J\n.*${TWDIW_CLI_VALID}"
                "credential-control-characters.txt|--now|${TWDIW_CLI_NOW}" REJECT "${TWDIW_CLI_ESCAPE}")
  ADD_CLI_TEST (credential_invisible_characters_in_signed_fields_are_escaped 0 "Credential id: https://issuer.example/api/credential/\\\\u200B1\n.*List URL: https://issuer.example/api/status-list/ExampleMemberCredential/r\\\\u200D\\\\u2060\\\\uFEFF0\n.*${TWDIW_CLI_VALID}"
                "credential-unsafe-characters.txt|--now|${TWDIW_CLI_NOW}" REJECT "${TWDIW_CLI_UNSAFE}")
  ADD_CLI_TEST (credential_direction_override_and_delete_in_claim_are_escaped 0 "\n    \"na\\\\u202Eme\\\\u007F\": \"va\\\\u202Elue\\\\u007F\"\n.*${TWDIW_CLI_VALID}"
                "credential-unsafe-characters.txt|--now|${TWDIW_CLI_NOW}" REJECT "${TWDIW_CLI_UNSAFE}")
  ADD_CLI_TEST (credential_invisible_characters_in_claim_are_escaped 0 "\n    \"note\": \"a\\\\u00ADb\\\\u180Ec\\\\u200Bd\\\\u200De\\\\u2060f\\\\u206Ag\\\\uFEFFh\\\\uFFF9i\\\\U000E0001j\"\n.*${TWDIW_CLI_VALID}"
                "credential-unsafe-characters.txt|--now|${TWDIW_CLI_NOW}" REJECT "${TWDIW_CLI_UNSAFE}")
  ADD_CLI_TEST (credential_with_crlf_line_endings 0 "Input: credential, ${TWDIW_CLI_CREDENTIAL_LENGTH} characters.*${TWDIW_CLI_VALID}"
                "${TWDIW_CLI_GENERATED_DIR}/credential-crlf.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (credential_with_crlf_line_endings_from_standard_input 0 "Input: credential, ${TWDIW_CLI_CREDENTIAL_LENGTH} characters.*${TWDIW_CLI_VALID}"
                "--now|${TWDIW_CLI_NOW}" STDIN ${TWDIW_CLI_GENERATED_DIR}/credential-crlf.txt)
  ADD_CLI_TEST (credential_at_size_limit 0 "Input: credential, ${TWDIW_CLI_CREDENTIAL_LENGTH} characters.*${TWDIW_CLI_VALID}"
                "${TWDIW_CLI_GENERATED_DIR}/credential-at-size-limit.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (credential_one_byte_over_size_limit 2 "error: the input is larger than 256 KiB"
                "${TWDIW_CLI_GENERATED_DIR}/credential-over-size-limit.txt|--now|${TWDIW_CLI_NOW}" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (clock_skew_is_zero_by_default 0 "\nClock skew allowed, in seconds: 0\n\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (time_given_with_now_is_named 0 "\nVerified at: ${TWDIW_CLI_NOW} \\(2026-06-09T10:13:20Z\\) \\(given with --now\\)\n"
                "credential.txt|--now|${TWDIW_CLI_NOW}" REJECT "system clock")
  ADD_CLI_TEST (time_of_system_clock_is_named 1 "\nVerified at: [0-9]+ \\([0-9]+-[0-9]+-[0-9]+T[0-9]+:[0-9]+:[0-9]+Z\\) \\(system clock\\)\n.*RESULT: INVALID "
                "credential-tampered.txt" REJECT "given with --now")
  ADD_CLI_TEST (credential_tampered 1 "${TWDIW_CLI_NOT_CHECKED}.*RESULT: INVALID \\(Invalid signature\\.\\)\n$"
                "credential-tampered.txt|--now|${TWDIW_CLI_NOW}" REJECT "Issuer DID: ")
  ADD_CLI_TEST (credential_expired 1 "RESULT: INVALID \\(Expired\\.\\)\n$"
                "credential.txt|--now|1798761599")
  ADD_CLI_TEST (credential_not_yet_valid 1 "RESULT: INVALID \\(Not yet valid\\.\\)\n$"
                "credential.txt|--now|0")
  ADD_CLI_TEST (credential_before_validity_period_without_clock_skew 1 "\nClock skew allowed, in seconds: 0\n.*RESULT: INVALID \\(Not yet valid\\.\\)\n$"
                "credential.txt|--now|1767225590")
  ADD_CLI_TEST (credential_before_validity_period_within_clock_skew 0 "\nVerified at: 1767225590 [^\n]*\nClock skew allowed, in seconds: 10\n\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|1767225590|--clock-skew|10")
  ADD_CLI_TEST (credential_before_validity_period_beyond_clock_skew 1 "\nClock skew allowed, in seconds: 9\n.*RESULT: INVALID \\(Not yet valid\\.\\)\n$"
                "credential.txt|--now|1767225590|--clock-skew|9")
  ADD_CLI_TEST (credential_after_validity_period_within_clock_skew 0 "${TWDIW_CLI_VALID}"
                "credential.txt|--now|1798761608|--clock-skew|10")
  ADD_CLI_TEST (credential_after_validity_period_beyond_clock_skew 1 "RESULT: INVALID \\(Expired\\.\\)\n$"
                "credential.txt|--now|1798761609|--clock-skew|10")
  ADD_CLI_TEST (credential_with_largest_clock_skew 0 "\nClock skew allowed, in seconds: 4294967295\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|0|--clock-skew|4294967295")
  ADD_CLI_TEST (credential_named_as_presentation 1 "Input: presentation.*RESULT: INVALID \\(Invalid encoding\\.\\)\n$"
                "--presentation|--skip-audience-check|--skip-nonce-check|credential.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (credential_with_presentation_options 2 "error: the input is a credential"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REQUEST}" REJECT "${TWDIW_CLI_RESULT_LINE}")

  ADD_CLI_TEST (presentation_valid 0 "Input: presentation.*Audience: ${TWDIW_CLI_AUDIENCE}\n.*Credential 1 of 1\n.*Issuer DID: did:key:z.*${TWDIW_CLI_NOT_CHECKED}.*${TWDIW_CLI_VALID}"
                "presentation.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REQUEST}")
  ADD_CLI_TEST (presentation_valid_named_as_presentation 0 "${TWDIW_CLI_VALID}"
                "--presentation|presentation.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REQUEST}")
  ADD_CLI_TEST (presentation_valid_without_request_checks 0 "The audience was NOT compared.*The nonce was NOT compared.*${TWDIW_CLI_VALID}"
                "presentation.txt|--now|${TWDIW_CLI_NOW}|--skip-audience-check|--skip-nonce-check")
  ADD_CLI_TEST (presentation_for_another_audience 1 "RESULT: INVALID \\(Audience mismatch\\.\\)\n$"
                "presentation.txt|--now|${TWDIW_CLI_NOW}|--audience|https://other.example|--nonce|${TWDIW_CLI_NONCE}")
  ADD_CLI_TEST (presentation_with_another_nonce 1 "RESULT: INVALID \\(Nonce mismatch\\.\\)\n$"
                "presentation.txt|--now|${TWDIW_CLI_NOW}|--audience|${TWDIW_CLI_AUDIENCE}|--nonce|other")
  ADD_CLI_TEST (presentation_before_validity_period_without_clock_skew 1 "RESULT: INVALID \\(Not yet valid\\.\\)\n$"
                "presentation.txt|--now|1780999910|${TWDIW_CLI_REQUEST}")
  ADD_CLI_TEST (presentation_before_validity_period_within_clock_skew 0 "\nClock skew allowed, in seconds: 30\n.*${TWDIW_CLI_VALID}"
                "presentation.txt|--now|1780999910|--clock-skew|30|${TWDIW_CLI_REQUEST}")
  ADD_CLI_TEST (presentation_before_validity_period_beyond_clock_skew 1 "RESULT: INVALID \\(Not yet valid\\.\\)\n$"
                "presentation.txt|--now|1780999910|--clock-skew|29|${TWDIW_CLI_REQUEST}")
  ADD_CLI_TEST (presentation_named_as_credential 1 "Input: credential.*RESULT: INVALID \\(Unsupported algorithm or feature\\.\\)\n$"
                "--credential|presentation.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (presentation_with_crlf_line_endings 0 "Input: presentation.*${TWDIW_CLI_VALID}"
                "${TWDIW_CLI_GENERATED_DIR}/presentation-crlf.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REQUEST}")
  ADD_CLI_TEST (presentation_without_audience 2 "error: the input is a presentation, which needs --audience"
                "presentation.txt|--now|${TWDIW_CLI_NOW}|--nonce|${TWDIW_CLI_NONCE}" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (presentation_without_nonce 2 "error: the input is a presentation, which needs --nonce"
                "presentation.txt|--now|${TWDIW_CLI_NOW}|--audience|${TWDIW_CLI_AUDIENCE}" REJECT "${TWDIW_CLI_RESULT_LINE}")

  ADD_CLI_TEST (missing_file 2 "error: the input file cannot be opened"
                "no-such-file.txt" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (empty_input 2 "error: the input is empty"
                "${TWDIW_CLI_GENERATED_DIR}/empty.txt" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (oversized_input 2 "error: the input is larger than 256 KiB"
                "${TWDIW_CLI_GENERATED_DIR}/oversized.txt" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (largest_input_named_as_credential 1 "Input: credential, ${TWDIW_CLI_MAX_INPUT_SIZE} characters\n.*RESULT: INVALID \\(Invalid encoding\\.\\)\n$"
                "--credential|${TWDIW_CLI_GENERATED_DIR}/largest.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (largest_input_named_as_presentation 1 "Input: presentation, ${TWDIW_CLI_MAX_INPUT_SIZE} characters\n.*RESULT: INVALID \\(Invalid encoding\\.\\)\n$"
                "--presentation|--skip-audience-check|--skip-nonce-check|${TWDIW_CLI_GENERATED_DIR}/largest.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (input_of_no_kind 2 "^error: the input is not a credential or a presentation: it is not a JWS in compact serialization\n$"
                "${TWDIW_CLI_GENERATED_DIR}/not-a-jws.txt" REJECT "--audience|${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (input_of_no_kind_with_presentation_options 2 "^error: the input is not a credential or a presentation"
                "${TWDIW_CLI_GENERATED_DIR}/not-a-jws.txt|${TWDIW_CLI_REQUEST}" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (input_of_no_kind_named_as_credential 1 "Input: credential.*RESULT: INVALID \\(Invalid encoding\\.\\)\n$"
                "--credential|${TWDIW_CLI_GENERATED_DIR}/not-a-jws.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (input_of_no_kind_named_as_presentation 1 "Input: presentation.*RESULT: INVALID \\(Invalid encoding\\.\\)\n$"
                "--presentation|--skip-audience-check|--skip-nonce-check|${TWDIW_CLI_GENERATED_DIR}/not-a-jws.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (unknown_option 2 "error: unknown option\nRun twdiw-verify-cli --help for the options\\.\n$"
                "--verbose|credential.txt" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (two_files 2 "error: more than one input file"
                "credential.txt|presentation.txt" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (both_kinds 2 "error: --credential and --presentation cannot be used together"
                "--credential|--presentation|credential.txt" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (now_without_value 2 "error: --now needs a value"
                "credential.txt|--now" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (now_not_a_number 2 "error: --now needs a time in seconds"
                "credential.txt|--now|tomorrow" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (now_negative 2 "error: --now needs a time in seconds"
                "credential.txt|--now|-1" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (now_too_large 2 "error: --now needs a time in seconds"
                "credential.txt|--now|9223372036854775808" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (clock_skew_without_value 2 "error: --clock-skew needs a value"
                "credential.txt|--clock-skew" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (clock_skew_not_a_number 2 "error: --clock-skew needs a number of seconds"
                "credential.txt|--clock-skew|soon" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (clock_skew_negative 2 "error: --clock-skew needs a number of seconds"
                "credential.txt|--clock-skew|-1" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (clock_skew_with_a_fraction 2 "error: --clock-skew needs a number of seconds"
                "credential.txt|--clock-skew|1.5" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (clock_skew_too_large 2 "error: --clock-skew needs a number of seconds"
                "credential.txt|--clock-skew|4294967296" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (clock_skew_far_too_large 2 "error: --clock-skew needs a number of seconds"
                "credential.txt|--clock-skew|99999999999999999999" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (audience_with_skip 2 "error: --audience and --skip-audience-check cannot be used together"
                "presentation.txt|--audience|a|--skip-audience-check|--skip-nonce-check" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (help 0 "^Usage: twdiw-verify-cli.*\n  --clock-skew <seconds>  .*NOT checked"
                "--help" REJECT "${TWDIW_CLI_RESULT_LINE}")
ENDIF ()
