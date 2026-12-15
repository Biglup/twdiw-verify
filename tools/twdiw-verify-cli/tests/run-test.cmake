# Runs the command line tool once and checks its exit code and its output.
#
#   TOOL       Path of the tool.
#   ARGUMENTS  Its arguments, separated by a vertical bar.
#   EXIT_CODE  The exit code it must end with.
#   EXPECT     Regular expression its output must match. The output is the standard output
#              followed by the standard error.
#   REJECT     Optional regular expression its output must not match.
#   STDIN      Optional file to give it as its standard input.

STRING (REPLACE "|" ";" TOOL_ARGUMENTS "${ARGUMENTS}")

IF (STDIN)
  EXECUTE_PROCESS (
    COMMAND "${TOOL}" ${TOOL_ARGUMENTS}
    INPUT_FILE "${STDIN}"
    RESULT_VARIABLE TOOL_EXIT_CODE
    OUTPUT_VARIABLE TOOL_OUTPUT
    ERROR_VARIABLE TOOL_ERROR)
ELSE ()
  EXECUTE_PROCESS (
    COMMAND "${TOOL}" ${TOOL_ARGUMENTS}
    RESULT_VARIABLE TOOL_EXIT_CODE
    OUTPUT_VARIABLE TOOL_OUTPUT
    ERROR_VARIABLE TOOL_ERROR)
ENDIF ()

SET (TOOL_REPORT "${TOOL_OUTPUT}${TOOL_ERROR}")

MESSAGE ("${TOOL_REPORT}")

IF (NOT "${TOOL_EXIT_CODE}" STREQUAL "${EXIT_CODE}")
  MESSAGE (FATAL_ERROR "The tool ended with '${TOOL_EXIT_CODE}', not with ${EXIT_CODE}.")
ENDIF ()

IF (NOT "${TOOL_REPORT}" MATCHES "${EXPECT}")
  MESSAGE (FATAL_ERROR "The output does not match '${EXPECT}'.")
ENDIF ()

IF (REJECT AND "${TOOL_REPORT}" MATCHES "${REJECT}")
  MESSAGE (FATAL_ERROR "The output matches '${REJECT}'.")
ENDIF ()
