ADD_EXECUTABLE (twdiw-verify-cli twdiw-verify-cli/main.c)

TARGET_LINK_LIBRARIES (twdiw-verify-cli PRIVATE twdiw-verify)
TARGET_COMPILE_OPTIONS (twdiw-verify-cli PRIVATE ${TWDIW_C_WARNINGS})

# The tool reads files with fopen and prints times with gmtime, which the C library of MSVC marks as
# deprecated in favor of its own fopen_s and gmtime_s. They are standard C99, so the warning is
# turned off rather than the tool tied to MSVC.
IF (MSVC)
  TARGET_COMPILE_DEFINITIONS (twdiw-verify-cli PRIVATE _CRT_SECURE_NO_WARNINGS)
ENDIF ()

# Windows hands main the command line in the code page of the process, which is not UTF-8 unless
# the program asks for it. The manifest asks for it, so that an audience or a nonce outside ASCII
# reaches the tool as the bytes it compares.
IF (MSVC)
  TARGET_SOURCES (twdiw-verify-cli PRIVATE twdiw-verify-cli/twdiw-verify-cli.manifest)
ENDIF ()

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
  FILE (STRINGS ${TWDIW_CLI_FIXTURES_DIR}/status-list-expires-at.txt TWDIW_CLI_STATUS_LIST_EXPIRES_AT LIMIT_COUNT 1)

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
  SET (TWDIW_CLI_ENTRY "--entry-list|https://issuer.example/api/status-list/ExampleMemberCredential/r0|--entry-index|7|--entry-purpose|revocation")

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
  ADD_CLI_TEST (credential_with_largest_clock_skew 0 "\nClock skew allowed, in seconds: 86400\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|1767139200|--clock-skew|86400")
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

  # An issuer that signs with ML-DSA-65 is accepted only by a library built with that option. The
  # presentation carries an ES256 credential and an ML-DSA-65 one.
  IF (TWDIW_ML_DSA_ENABLED)
    ADD_CLI_TEST (credential_of_ml_dsa_65_issuer 0 "Input: credential.*Disclosed claims: 3.*\"memberId\": \"A000000001\".*${TWDIW_CLI_VALID}"
                  "credential-ml-dsa-65.txt|--now|${TWDIW_CLI_NOW}")
    ADD_CLI_TEST (presentation_with_ml_dsa_65_issuer 0 "Credential 1 of 2\n.*Credential 2 of 2\n.*${TWDIW_CLI_VALID}"
                  "presentation-ml-dsa-65.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REQUEST}")
  ELSE ()
    ADD_CLI_TEST (credential_of_ml_dsa_65_issuer 1 "RESULT: INVALID \\(Unsupported algorithm or feature\\.\\)\n$"
                  "credential-ml-dsa-65.txt|--now|${TWDIW_CLI_NOW}" REJECT "Issuer DID: ")
    ADD_CLI_TEST (presentation_with_ml_dsa_65_issuer 1 "RESULT: INVALID \\(Unsupported algorithm or feature\\.\\)\n$"
                  "presentation-ml-dsa-65.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REQUEST}" REJECT "Issuer DID: ")
  ENDIF ()

  # The status lists of the fixtures are valid for one day, which ends inside the validity period
  # of the credentials. The key set holds the issuer key as key-1 and the status list key as key-2.
  MATH (EXPR TWDIW_CLI_STATUS_LIST_LAST_SECOND "${TWDIW_CLI_STATUS_LIST_EXPIRES_AT} - 1")
  MATH (EXPR TWDIW_CLI_STATUS_LIST_WITHIN_SKEW "${TWDIW_CLI_STATUS_LIST_EXPIRES_AT} + 9")

  SET (TWDIW_CLI_REVOCATION "--status-list|status-list-revocation.json")
  SET (TWDIW_CLI_SUSPENSION "--status-list|status-list-suspension.txt")
  SET (TWDIW_CLI_STATUS_KEYS "--status-key|status-keys.json")
  SET (TWDIW_CLI_STATUS "${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_SUSPENSION}|${TWDIW_CLI_STATUS_KEYS}")
  SET (TWDIW_CLI_STATUS_CHECKED "NOT CHECKED: issuer trust, the origin of the status list key and the credential schema\\.\n")
  SET (TWDIW_CLI_STATUS_LINE "\n    Status: ")
  SET (TWDIW_CLI_SEVERAL_LISTS "    Status lists: 2 of the lists given are the list of this entry\\. The bit is set when any of them has it set\\.\n")
  SET (TWDIW_CLI_REVOKED "RESULT: INVALID \\(Revoked: the bit of a revocation entry is set in its status list\\.\\)\n$")
  SET (TWDIW_CLI_SUSPENDED "RESULT: INVALID \\(Suspended: the bit of a suspension entry is set in its status list\\.\\)\n$")

  ADD_CLI_TEST (credential_without_status_lists_has_no_status_lines 0 "${TWDIW_CLI_NOT_CHECKED}.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}" REJECT "${TWDIW_CLI_STATUS_LINE}|status list key|Status list ")
  ADD_CLI_TEST (credential_in_good_standing 0 "Purpose: revocation\n    Status: bit 0, not set in status list 1\n.*Purpose: suspension\n    Status: bit 0, not set in status list 2\n.*${TWDIW_CLI_STATUS_CHECKED}.*Status list key: the status lists were verified with the key given with\n    --status-key.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_STATUS}" REJECT "revocation, suspension and|Revocation and suspension: download|is not the list of any")
  ADD_CLI_TEST (credential_in_good_standing_with_lists_in_another_order 0 "Purpose: revocation\n    Status: bit 0, not set in status list 2\n.*Purpose: suspension\n    Status: bit 0, not set in status list 1\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_SUSPENSION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_STATUS_KEYS}")
  ADD_CLI_TEST (credential_in_good_standing_with_a_single_key 0 "Status: bit 0, not set in status list 1\n.*Status: bit 0, not set in status list 2\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_SUSPENSION}|--status-key|status-key.json")
  ADD_CLI_TEST (credential_in_good_standing_with_the_key_id_named 0 "Status: bit 0, not set in status list 1\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_STATUS}|--status-kid|key-2")
  ADD_CLI_TEST (credential_revoked 1 "Purpose: revocation\n    Status: bit 1, SET in status list 1\n.*Purpose: suspension\n    Status: bit 0, not set in status list 2\n.*${TWDIW_CLI_STATUS_CHECKED}.*${TWDIW_CLI_REVOKED}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|--status-list|status-list-revocation-set.json|${TWDIW_CLI_SUSPENSION}|${TWDIW_CLI_STATUS_KEYS}")
  ADD_CLI_TEST (credential_suspended 1 "Purpose: revocation\n    Status: bit 0, not set in status list 1\n.*Purpose: suspension\n    Status: bit 1, SET in status list 2\n.*${TWDIW_CLI_SUSPENDED}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REVOCATION}|--status-list|status-list-suspension-set.txt|${TWDIW_CLI_STATUS_KEYS}")
  ADD_CLI_TEST (credential_revoked_and_suspended 1 "Status: bit 1, SET in status list 2\n.*Status: bit 1, SET in status list 1\n.*${TWDIW_CLI_REVOKED}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|--status-list|status-list-suspension-set.txt|--status-list|status-list-revocation-set.json|${TWDIW_CLI_STATUS_KEYS}")
  ADD_CLI_TEST (credential_with_one_status_list 0 "Status: bit 0, not set in status list 1\n.*Status: NOT CHECKED, none of the status lists given is the list of this entry\n.*NOT CHECKED: issuer trust, the origin of the status list key, 1 of 2 status entries and the credential schema\\.\n.*Revocation and suspension: download.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_STATUS_KEYS}")
  ADD_CLI_TEST (credential_revoked_with_one_status_list 1 "Status: bit 1, SET in status list 1\n.*Status: NOT CHECKED.*${TWDIW_CLI_REVOKED}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|--status-list|status-list-revocation-set.json|${TWDIW_CLI_STATUS_KEYS}")
  ADD_CLI_TEST (credential_with_the_same_status_list_twice 0 "Status: bit 0, not set in status list 1\n${TWDIW_CLI_SEVERAL_LISTS}.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_STATUS_KEYS}" REJECT "is not the list of any")
  ADD_CLI_TEST (credential_revoked_in_the_second_of_two_lists_of_one_entry 1 "Purpose: revocation\n    Status: bit 1, SET in status list 2\n${TWDIW_CLI_SEVERAL_LISTS}.*${TWDIW_CLI_REVOKED}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REVOCATION}|--status-list|status-list-revocation-set.json|${TWDIW_CLI_STATUS_KEYS}" REJECT "is not the list of any|not set in status list")
  ADD_CLI_TEST (credential_revoked_in_the_first_of_two_lists_of_one_entry 1 "Purpose: revocation\n    Status: bit 1, SET in status list 1\n${TWDIW_CLI_SEVERAL_LISTS}.*${TWDIW_CLI_REVOKED}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|--status-list|status-list-revocation-set.json|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_STATUS_KEYS}" REJECT "is not the list of any|not set in status list")
  ADD_CLI_TEST (credential_suspended_in_the_last_of_three_lists 1 "Purpose: revocation\n    Status: bit 0, not set in status list 1\n  Status entry 2.*Purpose: suspension\n    Status: bit 1, SET in status list 3\n${TWDIW_CLI_SEVERAL_LISTS}.*${TWDIW_CLI_SUSPENDED}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_SUSPENSION}|--status-list|status-list-suspension-set.txt|${TWDIW_CLI_STATUS_KEYS}" REJECT "is not the list of any")
  ADD_CLI_TEST (one_status_list_for_an_entry_has_no_line_about_several 0 "${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_STATUS}" REJECT "Status lists: ")
  ADD_CLI_TEST (status_list_signed_by_another_key 1 "Purpose: revocation\n    Status: UNKNOWN, status list 1 was refused \\(Invalid signature\\.\\)\n.*Status: bit 0, not set in status list 2\n.*RESULT: INVALID \\(Status unknown, a status list was refused: Invalid signature\\.\\)\n$"
                "credential.txt|--now|${TWDIW_CLI_NOW}|--status-list|status-list-revocation-forged.json|${TWDIW_CLI_SUSPENSION}|${TWDIW_CLI_STATUS_KEYS}" REJECT "bit 0, not set in status list 1")
  ADD_CLI_TEST (status_list_verified_with_the_issuer_key 1 "Status: UNKNOWN, status list 1 was refused \\(Invalid signature\\.\\)\n.*RESULT: INVALID \\(Status unknown, a status list was refused: Invalid signature\\.\\)\n$"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_STATUS}|--status-kid|key-1" REJECT "${TWDIW_CLI_STATUS_LINE}bit")
  ADD_CLI_TEST (status_list_in_its_last_second 0 "Status: bit 0, not set in status list 1\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_STATUS_LIST_LAST_SECOND}|${TWDIW_CLI_STATUS}")
  ADD_CLI_TEST (status_list_expired 1 "Status: UNKNOWN, status list 1 was refused \\(Expired\\.\\)\n.*RESULT: INVALID \\(Status unknown, a status list was refused: Expired\\.\\)\n$"
                "credential.txt|--now|${TWDIW_CLI_STATUS_LIST_EXPIRES_AT}|${TWDIW_CLI_STATUS}")
  ADD_CLI_TEST (status_list_expired_within_clock_skew 0 "Status: bit 0, not set in status list 1\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_STATUS_LIST_WITHIN_SKEW}|--clock-skew|10|${TWDIW_CLI_STATUS}")
  ADD_CLI_TEST (status_list_expired_beyond_clock_skew 1 "RESULT: INVALID \\(Status unknown, a status list was refused: Expired\\.\\)\n$"
                "credential.txt|--now|${TWDIW_CLI_STATUS_LIST_WITHIN_SKEW}|--clock-skew|9|${TWDIW_CLI_STATUS}")
  ADD_CLI_TEST (status_list_that_is_another_token 1 "Status: UNKNOWN, status list 1 was refused \\(Invalid signature\\.\\)\n.*RESULT: INVALID \\(Status unknown"
                "credential.txt|--now|${TWDIW_CLI_NOW}|--status-list|presentation.txt|--status-key|status-key.json")
  ADD_CLI_TEST (status_lists_are_not_read_for_an_input_that_failed 1 "${TWDIW_CLI_NOT_CHECKED}.*\nStatus list 1 is not the list of any status entry that was read and was not used\\.\nStatus list 2 [^\n]*\nRESULT: INVALID \\(Invalid signature\\.\\)\n$"
                "credential-tampered.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_STATUS}" REJECT "${TWDIW_CLI_STATUS_LINE}|status list key")
  ADD_CLI_TEST (presentation_in_good_standing 0 "Credential 1 of 1\n.*Status: bit 0, not set in status list 1\n.*Status: bit 0, not set in status list 2\n.*${TWDIW_CLI_STATUS_CHECKED}.*${TWDIW_CLI_VALID}"
                "presentation.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REQUEST}|${TWDIW_CLI_STATUS}")
  ADD_CLI_TEST (presentation_of_a_revoked_credential 1 "Credential 1 of 1\n.*Status: bit 1, SET in status list 1\n.*${TWDIW_CLI_REVOKED}"
                "presentation.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REQUEST}|--status-list|status-list-revocation-set.json|${TWDIW_CLI_STATUS_KEYS}")
  ADD_CLI_TEST (status_list_without_key 2 "error: --status-list needs --status-key"
                "credential.txt|${TWDIW_CLI_REVOCATION}" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (status_key_without_list 2 "error: --status-key and --status-kid are for the status lists given with --status-list"
                "credential.txt|${TWDIW_CLI_STATUS_KEYS}" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (status_key_id_without_list 2 "error: --status-key and --status-kid are for the status lists given with --status-list"
                "credential.txt|--status-kid|key-2" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (status_list_without_value 2 "error: --status-list needs a value"
                "credential.txt|--status-list" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (status_key_without_value 2 "error: --status-key needs a value"
                "credential.txt|${TWDIW_CLI_REVOCATION}|--status-key" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (eight_status_lists 0 "Status: bit 0, not set in status list 1\n    Status lists: 8 of the lists given are the list of this entry\\.[^\n]*\n.*${TWDIW_CLI_VALID}"
                "credential.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_STATUS_KEYS}")
  ADD_CLI_TEST (nine_status_lists 2 "error: more than 8 status lists"
                "credential.txt|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_REVOCATION}|${TWDIW_CLI_STATUS_KEYS}" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (missing_status_list_file 2 "error: the status list file cannot be opened"
                "credential.txt|--status-list|no-such-file.json|${TWDIW_CLI_STATUS_KEYS}" REJECT "${TWDIW_CLI_RESULT_LINE}|Input: ")
  ADD_CLI_TEST (missing_status_key_file 2 "error: the status key file cannot be opened"
                "credential.txt|${TWDIW_CLI_REVOCATION}|--status-key|no-such-file.json" REJECT "${TWDIW_CLI_RESULT_LINE}|Input: ")
  ADD_CLI_TEST (empty_status_list_file 2 "error: the status list is empty"
                "credential.txt|--status-list|${TWDIW_CLI_GENERATED_DIR}/empty.txt|${TWDIW_CLI_STATUS_KEYS}" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (oversized_status_key_file 2 "error: the status key is larger than 256 KiB"
                "credential.txt|${TWDIW_CLI_REVOCATION}|--status-key|${TWDIW_CLI_GENERATED_DIR}/oversized.txt" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (status_list_that_is_no_token 2 "error: status list 2 is not a status list"
                "credential.txt|${TWDIW_CLI_REVOCATION}|--status-list|credential.txt|${TWDIW_CLI_STATUS_KEYS}" REJECT "${TWDIW_CLI_RESULT_LINE}|Input: ")
  ADD_CLI_TEST (status_key_that_is_no_json 2 "error: the status key is not a JWK or a key set"
                "credential.txt|${TWDIW_CLI_REVOCATION}|--status-key|credential.txt" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (status_key_that_is_no_key 2 "error: the status key is not a key set and not a P-256 public key as a JWK"
                "credential.txt|${TWDIW_CLI_REVOCATION}|--status-key|status-list-revocation.json" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (status_key_id_with_a_single_key 2 "error: --status-kid names a key in a key set, but the status key file is a single JWK"
                "credential.txt|${TWDIW_CLI_REVOCATION}|--status-key|status-key.json|--status-kid|key-2" REJECT "${TWDIW_CLI_RESULT_LINE}|Input: ")
  ADD_CLI_TEST (status_key_id_not_in_the_key_set 2 "error: the status key file has no key with the key id of status list 1"
                "credential.txt|${TWDIW_CLI_STATUS}|--status-kid|key-9" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (status_list_that_names_no_key_id 2 "error: status list 1 names no key id in its header, give the key id with --status-kid"
                "credential.txt|--status-list|presentation.txt|${TWDIW_CLI_STATUS_KEYS}" REJECT "${TWDIW_CLI_RESULT_LINE}")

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
  ADD_CLI_TEST (clock_skew_too_large 2 "error: --clock-skew needs a number of seconds from 0 to 86400"
                "credential.txt|--clock-skew|86401" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (clock_skew_beyond_32_bits 2 "error: --clock-skew needs a number of seconds"
                "credential.txt|--clock-skew|4294967296" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (clock_skew_far_too_large 2 "error: --clock-skew needs a number of seconds"
                "credential.txt|--clock-skew|99999999999999999999" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (audience_with_skip 2 "error: --audience and --skip-audience-check cannot be used together"
                "presentation.txt|--audience|a|--skip-audience-check|--skip-nonce-check" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (json_document_of_a_credential 0 "^{\"valid\":true,\"error\":\"TWDIW_SUCCESS\",\"error_code\":0,\"message\":\"Successful operation\\.\",\"issuer\":\"did:key:z[^\n]*\"claims\":\\[{\"name\":\"name\",[^\n]*}\\]}\n$"
                "--json|credential.txt|--now|${TWDIW_CLI_NOW}" REJECT "RESULT|Input:")
  ADD_CLI_TEST (json_document_from_standard_input 0 "^{\"valid\":true,[^\n]*}\n$"
                "--json|--now|${TWDIW_CLI_NOW}" STDIN credential.txt)
  ADD_CLI_TEST (json_document_of_a_credential_that_is_refused 1 "^{\"valid\":false,\"error\":\"TWDIW_ERROR_INVALID_SIGNATURE\",\"error_code\":6,\"message\":\"Invalid signature\\.\"}\n$"
                "--json|credential-tampered.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (json_document_of_a_presentation 0 "^{\"valid\":true,[^\n]*,\"holder\":\"did:key:z[^\n]*,\"credentials\":\\[{\"issuer\":[^\n]*}\\]}\n$"
                "--json|presentation.txt|--now|${TWDIW_CLI_NOW}|${TWDIW_CLI_REQUEST}")
  ADD_CLI_TEST (json_document_of_a_status_list 0 "^{\"valid\":true,\"error\":\"TWDIW_SUCCESS\",\"error_code\":0,\"message\":\"Successful operation\\.\",\"set\":false}\n$"
                "--json|--status-check|status-list-revocation.json|--status-key|status-keys.json|${TWDIW_CLI_ENTRY}|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (json_document_of_a_status_list_with_the_bit_set 1 "^{\"valid\":true,[^\n]*,\"set\":true}\n$"
                "--json|--status-check|status-list-revocation-set.json|--status-key|status-key.json|${TWDIW_CLI_ENTRY}|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (json_document_of_a_status_list_that_is_refused 1 "^{\"valid\":false,\"error\":\"TWDIW_ERROR_INVALID_SIGNATURE\",[^\n]*,\"set\":true}\n$"
                "--json|--status-check|status-list-revocation-forged.json|--status-key|status-keys.json|--status-kid|key-2|${TWDIW_CLI_ENTRY}|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (json_document_for_a_time_before_the_epoch 1 "^{\"valid\":false,\"error\":\"TWDIW_ERROR_INVALID_ARGUMENT\",\"error_code\":4,\"message\":\"Invalid argument\\.\"}\n$"
                "--now|-1|--json|credential.txt")
  ADD_CLI_TEST (json_without_a_recognized_input 2 "^error: the input is not a credential or a presentation"
                "--json|${TWDIW_CLI_GENERATED_DIR}/not-a-jws.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (json_presentation_without_audience 2 "^error: the input is a presentation, which needs --audience"
                "--json|presentation.txt|--now|${TWDIW_CLI_NOW}|--nonce|${TWDIW_CLI_NONCE}")
  ADD_CLI_TEST (json_with_status_lists 2 "^error: --json writes the result of one check, so --status-list cannot be used with it"
                "--json|credential.txt|--now|${TWDIW_CLI_NOW}|--status-list|status-list-revocation.json|--status-key|status-keys.json")
  ADD_CLI_TEST (json_with_a_missing_file 2 "^error: the input file cannot be opened"
                "--json|missing.txt|--now|${TWDIW_CLI_NOW}")
  ADD_CLI_TEST (status_check_without_json 2 "error: --status-check needs --json"
                "--status-check|status-list-revocation.json|--status-key|status-keys.json|${TWDIW_CLI_ENTRY}" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (status_check_without_key 2 "^error: --status-check needs --status-key"
                "--json|--status-check|status-list-revocation.json|${TWDIW_CLI_ENTRY}")
  ADD_CLI_TEST (status_check_with_a_missing_key_file 2 "^error: the status key file cannot be opened"
                "--json|--status-check|status-list-revocation.json|--status-key|missing.json|${TWDIW_CLI_ENTRY}")
  ADD_CLI_TEST (status_check_without_entry 2 "^error: --status-check needs --entry-list, --entry-index and --entry-purpose"
                "--json|--status-check|status-list-revocation.json|--status-key|status-keys.json|--entry-index|7|--entry-purpose|revocation")
  ADD_CLI_TEST (status_check_with_status_lists 2 "^error: with --status-check the status list is the input"
                "--json|--status-check|status-list-revocation.json|--status-key|status-keys.json|--status-list|status-list-suspension.txt|${TWDIW_CLI_ENTRY}")
  ADD_CLI_TEST (status_check_with_presentation_options 2 "^error: the input is a status list"
                "--json|--status-check|status-list-revocation.json|--status-key|status-keys.json|--skip-nonce-check|${TWDIW_CLI_ENTRY}")
  ADD_CLI_TEST (status_check_named_as_credential 2 "^error: --credential and --status-check cannot be used together"
                "--json|--credential|--status-check|status-list-revocation.json")
  ADD_CLI_TEST (status_check_named_as_presentation 2 "^error: --presentation and --status-check cannot be used together"
                "--json|--status-check|--presentation|status-list-revocation.json")
  ADD_CLI_TEST (entry_without_status_check 2 "error: --entry-list, --entry-index and --entry-purpose are for a status list given with --status-check"
                "credential.txt|--entry-index|7" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (entry_list_without_value 2 "error: --entry-list needs a value"
                "credential.txt|--entry-list" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (help_names_the_json_options 0 "\n  --json  .*\n  --status-check  .*\n  --entry-list <text>  .*\n  --entry-index <digits>  .*\n  --entry-purpose <text>  "
                "--help" REJECT "${TWDIW_CLI_RESULT_LINE}")

  # Every case of the test data the language bindings share is run through the tool, which
  # must write the expected output of the case byte for byte, see run-json-test.cmake.
  IF (CMAKE_VERSION VERSION_LESS 3.19)
    MESSAGE (STATUS "The shared test data is not run through the command line tool: reading its manifest needs CMake 3.19.")
  ELSE ()
    SET (TWDIW_TESTDATA_DIR ${PROJECT_SOURCE_DIR}/testdata)

    SET_PROPERTY (DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${TWDIW_TESTDATA_DIR}/manifest.json)

    FILE (READ ${TWDIW_TESTDATA_DIR}/manifest.json TWDIW_TESTDATA_MANIFEST)
    STRING (JSON TWDIW_TESTDATA_CASE_COUNT LENGTH "${TWDIW_TESTDATA_MANIFEST}" cases)
    MATH (EXPR TWDIW_TESTDATA_LAST_CASE "${TWDIW_TESTDATA_CASE_COUNT} - 1")

    FOREACH (index RANGE ${TWDIW_TESTDATA_LAST_CASE})
      STRING (JSON name GET "${TWDIW_TESTDATA_MANIFEST}" cases ${index} name)

      ADD_TEST (
        NAME twdiw-verify-cli.json.${name}
        COMMAND ${CMAKE_COMMAND}
                -DTOOL=$<TARGET_FILE:twdiw-verify-cli>
                -DTESTDATA=${TWDIW_TESTDATA_DIR}
                -DCASE=${index}
                -DOUTPUT_DIR=${TWDIW_CLI_GENERATED_DIR}
                -P ${TWDIW_CLI_TESTS_DIR}/run-json-test.cmake)
    ENDFOREACH ()
  ENDIF ()

  ADD_CLI_TEST (help 0 "^Usage: twdiw-verify-cli.*\n  --clock-skew <seconds>  .*\n  --status-list <file>    .*\n  --status-key <file>     .*\n  --status-kid <text>     .*NOT checked"
                "--help" REJECT "${TWDIW_CLI_RESULT_LINE}")
  ADD_CLI_TEST (help_says_what_the_status_options_do_not_do 0 "the bit is set when any of them has it set\\. A status entry no\n *list was given for is reported as NOT CHECKED and does not make\n *the result invalid\\.\n.*It is an error when\n *the file given with --status-key is a single JWK\\.\n"
                "--help" REJECT "${TWDIW_CLI_RESULT_LINE}")
ENDIF ()
