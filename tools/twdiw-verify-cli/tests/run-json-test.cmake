# Runs cases of the shared test data through the command line tool with --json and compares
# what it writes with the expected output of each case, byte for byte.
#
#   TOOL        Path of the tool.
#   TESTDATA    Path of the test data folder, which holds manifest.json.
#   CASE        Optional position of the case to run, starting at zero. Every case is run
#               without it.
#   OUTPUT_DIR  Folder for the output of the tool. It is not needed with UPDATE.
#   UPDATE      Optional. When set, the output of the tool is written as the expected output
#               of each case instead of being compared with it. A case whose output does not
#               hold the result the manifest names for it still fails.
#
# The script needs CMake 3.19 or newer, for the JSON reader.

CMAKE_MINIMUM_REQUIRED (VERSION 3.19)

FILE (READ "${TESTDATA}/manifest.json" MANIFEST)

# Appends an option and the value a case gives it to a list of arguments of the tool, unless
# the value is null.
FUNCTION (APPEND_OPTION list index option member)
  STRING (JSON type TYPE "${MANIFEST}" cases ${index} ${member})

  IF (NOT type STREQUAL "NULL")
    STRING (JSON value GET "${MANIFEST}" cases ${index} ${member})
    SET (${list} ${${list}} ${option} "${value}" PARENT_SCOPE)
  ENDIF ()
ENDFUNCTION ()

# Appends an option to a list of arguments of the tool when a case sets its flag.
FUNCTION (APPEND_FLAG list index option member)
  STRING (JSON value GET "${MANIFEST}" cases ${index} ${member})

  IF (value)
    SET (${list} ${${list}} ${option} PARENT_SCOPE)
  ENDIF ()
ENDFUNCTION ()

# Runs one case.
FUNCTION (RUN_CASE index)
  STRING (JSON name GET "${MANIFEST}" cases ${index} name)
  STRING (JSON operation GET "${MANIFEST}" cases ${index} operation)
  STRING (JSON input GET "${MANIFEST}" cases ${index} input)
  STRING (JSON result GET "${MANIFEST}" cases ${index} result)
  STRING (JSON expected GET "${MANIFEST}" cases ${index} expected)

  IF (operation STREQUAL "credential")
    SET (arguments --json --credential "${input}")
  ELSEIF (operation STREQUAL "presentation")
    SET (arguments --json --presentation "${input}")
  ELSEIF (operation STREQUAL "status_list")
    SET (arguments --json --status-check "${input}")
  ELSE ()
    MESSAGE (FATAL_ERROR "The case ${name} has the operation '${operation}', which is not known.")
  ENDIF ()

  APPEND_OPTION (arguments ${index} --now now)
  APPEND_OPTION (arguments ${index} --clock-skew clock_skew)
  APPEND_OPTION (arguments ${index} --audience audience)
  APPEND_OPTION (arguments ${index} --nonce nonce)
  APPEND_FLAG (arguments ${index} --skip-audience-check skip_audience_check)
  APPEND_FLAG (arguments ${index} --skip-nonce-check skip_nonce_check)
  APPEND_OPTION (arguments ${index} --status-key key)
  APPEND_OPTION (arguments ${index} --status-kid key_id)
  APPEND_OPTION (arguments ${index} --entry-list status_list)
  APPEND_OPTION (arguments ${index} --entry-index status_index)
  APPEND_OPTION (arguments ${index} --entry-purpose status_purpose)

  IF (UPDATE)
    SET (output "${TESTDATA}/${expected}")
  ELSE ()
    SET (output "${OUTPUT_DIR}/${name}.json")
  ENDIF ()

  EXECUTE_PROCESS (
    COMMAND "${TOOL}" ${arguments}
    WORKING_DIRECTORY "${TESTDATA}"
    RESULT_VARIABLE exit_code
    OUTPUT_FILE "${output}"
    ERROR_VARIABLE error)

  FILE (READ "${output}" document)

  # A document tells of a valid input when the library accepted it and, for a status list,
  # when the bit of the entry is not set.
  IF (document MATCHES "^{\"valid\":true," AND NOT document MATCHES ",\"set\":true}\n$")
    SET (expected_exit_code 0)
  ELSE ()
    SET (expected_exit_code 1)
  ENDIF ()

  IF (NOT "${exit_code}" STREQUAL "${expected_exit_code}")
    MESSAGE (FATAL_ERROR "${name}: the tool ended with '${exit_code}', not with ${expected_exit_code}.\n${error}")
  ENDIF ()

  STRING (FIND "${document}" ",\"error\":\"${result}\"," position)

  IF (position EQUAL -1)
    MESSAGE (FATAL_ERROR "${name}: the output does not hold the result ${result}.\n${document}")
  ENDIF ()

  IF (NOT UPDATE)
    EXECUTE_PROCESS (
      COMMAND "${CMAKE_COMMAND}" -E compare_files "${output}" "${TESTDATA}/${expected}"
      RESULT_VARIABLE difference)

    IF (NOT difference EQUAL 0)
      MESSAGE (FATAL_ERROR "${name}: the output is not the expected one.\n${document}")
    ENDIF ()
  ENDIF ()
ENDFUNCTION ()

IF (DEFINED CASE)
  RUN_CASE (${CASE})
ELSE ()
  STRING (JSON count LENGTH "${MANIFEST}" cases)
  MATH (EXPR last "${count} - 1")

  FOREACH (index RANGE ${last})
    RUN_CASE (${index})
  ENDFOREACH ()

  MESSAGE ("${count} cases")
ENDIF ()
