/**
 * \file main.c
 *
 * \author angel.castillo
 *
 * Copyright 2026 Biglup Labs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/* INCLUDES ******************************************************************/

#include <twdiw/twdiw.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest input the tool reads, in bytes, before white space is trimmed.
 *
 * The workspace is sized from the length of the input with the upper bounds of the library,
 * which come to about 260 bytes of memory for each character on a 64 bit target. This limit
 * keeps that below 70 MB. A wallet credential has a few thousand characters.
 */
#define MAX_INPUT_SIZE (256U * 1024U)

/**
 * \brief Largest number of status list files the tool takes.
 */
#define MAX_STATUS_LISTS 8U

/**
 * \brief Largest key id, in bytes, the tool reads from the header of a status list.
 */
#define MAX_KEY_ID_SIZE 256U

/**
 * \brief Exit code when every check the library does has passed.
 */
#define EXIT_CODE_VALID 0

/**
 * \brief Exit code when the library refused the input, or a status list that was given says a
 *        credential is revoked or suspended or could not be used to tell.
 */
#define EXIT_CODE_INVALID 1

/**
 * \brief Exit code when the tool could not run the verification: bad arguments, an input that
 *        cannot be read, an input that is neither a credential nor a presentation or not
 *        enough memory.
 */
#define EXIT_CODE_FAILURE 2

/**
 * \brief Number of JSON tokens that hold the document the library writes for a status list:
 *        the object, and a name and a value for each of its five members.
 */
#define STATUS_DOCUMENT_TOKENS 11U

/**
 * \brief Last second of the year 9999, the latest time the tool also writes as a date.
 */
#define MAX_DATE_TIME INT64_C(253402300799)

/**
 * \brief Size of the buffer a date is written to.
 */
#define DATE_SIZE 32U

/* TYPES *********************************************************************/

/**
 * \brief What the input is.
 */
typedef enum
{
  /**
   * \brief Not known yet: the tool decides from the input.
   */
  INPUT_KIND_UNKNOWN = 0,

  /**
   * \brief A credential in SD-JWT compact form.
   */
  INPUT_KIND_CREDENTIAL = 1,

  /**
   * \brief A presentation JWT.
   */
  INPUT_KIND_PRESENTATION = 2,

  /**
   * \brief A status list, to be checked for one status entry.
   */
  INPUT_KIND_STATUS_LIST = 3
} input_kind_t;

/**
 * \brief The command line, as understood by the tool.
 */
typedef struct
{
    /**
     * \brief Path of the file to read, or NULL to read the standard input.
     */
    const char* path;

    /**
     * \brief What the caller says the input is.
     */
    input_kind_t kind;

    /**
     * \brief The time to verify at, in seconds since the Unix epoch.
     */
    int64_t now;

    /**
     * \brief Whether \c now was given. The system clock is used otherwise.
     */
    bool has_now;

    /**
     * \brief Whether \c now was given with a minus sign. Such a time is only taken to write
     *        the JSON document of the library, which names it as an error.
     */
    bool is_now_negative;

    /**
     * \brief Number of seconds the clock that gives the time may differ from the clock of the
     *        issuer or of the wallet. Every validity period is widened by it on both sides.
     */
    uint32_t clock_skew;

    /**
     * \brief The audience a presentation must be made for, or NULL when none was given.
     */
    const char* audience;

    /**
     * \brief The nonce a presentation must carry, or NULL when none was given.
     */
    const char* nonce;

    /**
     * \brief Whether a presentation made for any audience is accepted.
     */
    bool skip_audience_check;

    /**
     * \brief Whether a presentation with any nonce is accepted.
     */
    bool skip_nonce_check;

    /**
     * \brief Paths of the files that hold the status lists to check the credentials against.
     */
    const char* status_list_paths[MAX_STATUS_LISTS];

    /**
     * \brief Number of entries in \c status_list_paths.
     */
    size_t status_list_count;

    /**
     * \brief Path of the file that holds the key the status lists must be signed with, as a
     *        JWK or as a key set, or NULL when none was given.
     */
    const char* status_key_path;

    /**
     * \brief The key id of the status list key in a key set, or NULL to take the key each
     *        status list names in its header.
     */
    const char* status_key_id;

    /**
     * \brief The address of the list in the status entry a status list is checked for, or
     *        NULL when none was given.
     */
    const char* entry_list;

    /**
     * \brief The index of the status entry a status list is checked for, or NULL when none
     *        was given.
     */
    const char* entry_index;

    /**
     * \brief The purpose of the status entry a status list is checked for, or NULL when none
     *        was given.
     */
    const char* entry_purpose;

    /**
     * \brief Whether the result is written as the JSON document of the library.
     */
    bool is_json;

    /**
     * \brief Whether the caller asked for the usage text.
     */
    bool show_help;
} arguments_t;

/**
 * \brief A run of consecutive Unicode characters.
 */
typedef struct
{
    /**
     * \brief The first character of the run.
     */
    uint32_t first;

    /**
     * \brief The last character of the run.
     */
    uint32_t last;
} code_point_range_t;

/**
 * \brief One status list the caller gave, ready to be checked.
 */
typedef struct
{
    /**
     * \brief The file as read, with its white space.
     */
    char* input;

    /**
     * \brief The status list token inside the file.
     */
    twdiw_slice_t token;

    /**
     * \brief The key the list must be signed with: X then Y, 32 bytes each.
     */
    byte_t key[TWDIW_ES256_PUBLIC_KEY_SIZE];

    /**
     * \brief Whether the list turned out to be the list of a status entry.
     */
    bool is_used;
} status_list_t;

/**
 * \brief The status lists of a run and what checking the status entries against them gave.
 */
typedef struct
{
    /**
     * \brief The status lists.
     */
    status_list_t lists[MAX_STATUS_LISTS];

    /**
     * \brief Number of entries in \c lists. Nothing is checked when it is zero.
     */
    size_t list_count;

    /**
     * \brief The memory the library checks a status list in.
     */
    twdiw_status_list_workspace_t workspace;

    /**
     * \brief The time to check at, in seconds since the Unix epoch.
     */
    int64_t now;

    /**
     * \brief Number of seconds the validity period of a status list is widened by.
     */
    uint32_t clock_skew;

    /**
     * \brief Number of status entries the verified credentials carry.
     */
    size_t entry_count;

    /**
     * \brief Number of status entries one of the lists is the list of.
     */
    size_t checked_count;

    /**
     * \brief Whether the bit of a revocation entry is set.
     */
    bool is_revoked;

    /**
     * \brief Whether the bit of a suspension entry is set.
     */
    bool is_suspended;

    /**
     * \brief Whether the bit of an entry with another purpose is set.
     */
    bool is_flagged;

    /**
     * \brief Whether the list of a status entry was refused, so that its bit is not known.
     */
    bool is_unknown;

    /**
     * \brief What the library returned for the first list that was refused.
     */
    twdiw_error_t failure;
} status_check_t;

/**
 * \brief Everything the tool allocates for one run.
 */
typedef struct
{
    /**
     * \brief The input as read, with its white space.
     */
    char* input;

    /**
     * \brief The status key file as read, with its white space.
     */
    char* status_key;

    /**
     * \brief Storage for the JSON values of the status key file.
     */
    twdiw_json_token_t* status_key_tokens;

    /**
     * \brief The status lists and the outcome of their checks.
     */
    status_check_t status;

    /**
     * \brief The memory the library works in.
     */
    twdiw_verify_workspace_t workspace;

    /**
     * \brief Receives the credentials of a presentation.
     */
    twdiw_credential_t* credentials;

    /**
     * \brief Number of credentials \c credentials can hold.
     */
    size_t credentials_size;

    /**
     * \brief The work buffer of the function that writes a JSON document.
     */
    byte_t* work;

    /**
     * \brief Receives the JSON document.
     */
    char* json;
} memory_t;

/* STATIC VARIABLES **********************************************************/

/**
 * \brief The characters the tool never writes as they are, in ascending order.
 *
 * Each of them either changes what a terminal shows beyond its own place or takes no place at
 * all, so that two texts that differ look the same:
 *
 * - U+0000 to U+001F: the C0 control characters, with ESC, CR, LF and BS among them.
 * - U+007F to U+009F: DEL and the C1 control characters.
 * - U+00AD: the soft hyphen.
 * - U+061C: the Arabic letter mark.
 * - U+180E: the Mongolian vowel separator.
 * - U+200B to U+200F: the zero width space, non-joiner and joiner, and the left-to-right and
 *   right-to-left marks.
 * - U+2028 to U+202E: the line and paragraph separators and the bidirectional embeddings and
 *   overrides.
 * - U+2060 to U+206F: the word joiner, the invisible operators, the bidirectional isolates
 *   and the deprecated format characters.
 * - U+FEFF: the zero width no-break space, also used as the byte order mark.
 * - U+FFF9 to U+FFFB: the interlinear annotation characters.
 * - U+E0000 to U+E007F: the tag characters.
 */
static const code_point_range_t UNSAFE_RANGES[] = {
  { 0x0000U, 0x001FU },
  { 0x007FU, 0x009FU },
  { 0x00ADU, 0x00ADU },
  { 0x061CU, 0x061CU },
  { 0x180EU, 0x180EU },
  { 0x200BU, 0x200FU },
  { 0x2028U, 0x202EU },
  { 0x2060U, 0x206FU },
  { 0xFEFFU, 0xFEFFU },
  { 0xFFF9U, 0xFFFBU },
  { 0xE0000U, 0xE007FU }
};

/* STATIC FUNCTIONS **********************************************************/

/**
 * \brief Writes how the tool is used to the standard output.
 */
static void
print_usage(void)
{
  (void)fputs(
    "Usage: twdiw-verify-cli [options] [file]\n"
    "\n"
    "Verifies a Taiwan Digital Identity Wallet credential or presentation offline.\n"
    "The input is read from the file, or from the standard input when no file or '-' is given.\n"
    "White space around it is ignored. Inputs larger than 256 KiB are refused.\n"
    "\n"
    "Options:\n"
    "  --credential            The input is a credential in SD-JWT compact form.\n"
    "  --presentation          The input is a presentation JWT.\n"
    "                          Without either, the input is a credential when it has a '~' or its\n"
    "                          header says vc+sd-jwt, and a presentation when it is another JWS in\n"
    "                          compact serialization. Anything else is refused.\n"
    "  --now <seconds>         The time to verify at, in seconds since the Unix epoch.\n"
    "                          The default is the system clock.\n"
    "  --clock-skew <seconds>  How far the clock that gives the time may be from the clock of the\n"
    "                          issuer or of the wallet. A validity period starts this many\n"
    "                          seconds earlier and ends this many seconds later. The default\n"
    "                          is 0 and the largest value is 86400, one day.\n"
    "  --audience <text>       The audience a presentation must be made for: the client_id of the\n"
    "                          request it answers.\n"
    "  --nonce <text>          The nonce a presentation must carry: the nonce of that request.\n"
    "  --skip-audience-check   Accept a presentation made for any audience.\n"
    "  --skip-nonce-check      Accept a presentation with any nonce.\n"
    "  --status-list <file>    A status list downloaded from the address a status entry names:\n"
    "                          the answer of the issuer or the token inside it. Every status\n"
    "                          entry the list belongs to is checked against it. The option can\n"
    "                          be given up to 8 times, once for each list. It needs --status-key.\n"
    "                          When several lists belong to one entry, all of them are read and\n"
    "                          the bit is set when any of them has it set. A status entry no\n"
    "                          list was given for is reported as NOT CHECKED and does not make\n"
    "                          the result invalid.\n"
    "  --status-key <file>     The key the status lists must be signed with, as a JWK or as a\n"
    "                          key set, which is what the issuer serves at the address the jku\n"
    "                          of a status list header names. Whether the key is to be trusted\n"
    "                          is for you to decide: the tool takes it as given.\n"
    "  --status-kid <text>     The key id of the status list key in a key set. The default is\n"
    "                          the kid of the header of each status list. It is an error when\n"
    "                          the file given with --status-key is a single JWK.\n",
    stdout);

  (void)fputs(
    "  --json                  Write the result as one line of JSON and nothing else: the\n"
    "                          document the library gives its language bindings for the same\n"
    "                          input, see twdiw/simple/simple.h. The exit code stays the same.\n"
    "                          Status lists are not checked along with a credential then, so\n"
    "                          --status-list is refused: check each list with --status-check.\n"
    "                          A time before the Unix epoch, written with a minus sign, is\n"
    "                          then handed to the library, whose document names the error.\n"
    "  --status-check          The input is a status list, the answer of the issuer or the token\n"
    "                          inside it, to be checked for one status entry. It needs --json,\n"
    "                          --status-key, --entry-list, --entry-index and --entry-purpose,\n"
    "                          and takes --status-kid.\n"
    "  --entry-list <text>     The address of the list in the status entry.\n"
    "  --entry-index <digits>  The index of the status entry.\n"
    "  --entry-purpose <text>  The purpose of the status entry, revocation or suspension.\n"
    "  --help                  Show this text.\n"
    "\n"
    "A presentation needs --audience and --nonce, unless the matching skip option is given.\n"
    "\n"
    "The last line of the output is 'RESULT: VALID' or 'RESULT: INVALID (<reason>)'.\n"
    "Exit code: 0 valid, 1 invalid, 2 the verification could not be run. A credential whose\n"
    "bit is set in a status list that was given, or whose status list was refused, is invalid.\n"
    "With --status-check the exit code is 0 only when the list was accepted and the bit of the\n"
    "entry is not set.\n"
    "\n"
    "Text taken from the input is written with its control characters and its invisible\n"
    "characters as escape sequences, such as \\u001B.\n"
    "\n"
    "Issuer trust and the credential schema are NOT checked. Revocation and suspension are NOT\n"
    "checked either, unless the status lists are given with --status-list. The tool does not\n"
    "use the network, so it downloads nothing.\n",
    stdout);
}

/**
 * \brief Reads a time given as decimal digits.
 *
 * \param[in] text The digits, with a null terminator.
 * \param[out] seconds Receives the time. It is zero on failure.
 *
 * \return true if \p text is one or more digits and the number fits a signed 64 bit value.
 */
static bool
parse_time(const char* text, int64_t* seconds)
{
  int64_t value = 0;

  *seconds = 0;

  if (text[0] == '\0')
  {
    return false;
  }

  for (size_t i = 0U; text[i] != '\0'; ++i)
  {
    if ((text[i] < '0') || (text[i] > '9'))
    {
      return false;
    }

    const int64_t digit = (int64_t)(text[i] - '0');

    if (value > ((INT64_MAX - digit) / 10))
    {
      return false;
    }

    value = (value * 10) + digit;
  }

  *seconds = value;

  return true;
}

/**
 * \brief Reads a clock skew given as decimal digits.
 *
 * \param[in] text The digits, with a null terminator.
 * \param[out] seconds Receives the clock skew. It is zero on failure.
 *
 * \return true if \p text is one or more digits and the number is at most
 *         \ref TWDIW_MAX_CLOCK_SKEW, the largest clock skew the library takes.
 */
static bool
parse_clock_skew(const char* text, uint32_t* seconds)
{
  int64_t value = 0;

  *seconds = 0U;

  if (!parse_time(text, &value) || (value > (int64_t)TWDIW_MAX_CLOCK_SKEW))
  {
    return false;
  }

  *seconds = (uint32_t)value;

  return true;
}

/**
 * \brief Checks that the options fit a status list that is checked on its own.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] arguments The command line. It must ask for a status list check.
 *
 * \return true if the options fit.
 */
static bool
check_status_arguments(const arguments_t* arguments)
{
  if (!arguments->is_json)
  {
    (void)fputs("error: --status-check needs --json: its result is only written as a JSON document\n", stderr);
    return false;
  }

  if (arguments->status_list_count > 0U)
  {
    (void)fputs("error: with --status-check the status list is the input, so --status-list cannot be used with it\n", stderr);
    return false;
  }

  if (arguments->status_key_path == NULL)
  {
    (void)fputs("error: --status-check needs --status-key, the key the status list must be signed with\n", stderr);
    return false;
  }

  if ((arguments->entry_list == NULL) || (arguments->entry_index == NULL) || (arguments->entry_purpose == NULL))
  {
    (void)fputs("error: --status-check needs --entry-list, --entry-index and --entry-purpose, the status entry to check\n", stderr);
    return false;
  }

  if ((arguments->audience != NULL) || (arguments->nonce != NULL) || arguments->skip_audience_check || arguments->skip_nonce_check)
  {
    (void)fputs("error: the input is a status list, and --audience, --nonce and the skip options are for a presentation\n", stderr);
    return false;
  }

  return true;
}

/**
 * \brief Reads the command line.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] argc Number of entries in \p argv.
 * \param[in] argv The command line. The first entry is the name of the program.
 * \param[out] arguments Receives what the command line asks for.
 *
 * \return true if the command line is one the tool understands.
 */
static bool
parse_arguments(const int argc, char** argv, arguments_t* arguments)
{
  bool has_path = false;

  (void)memset(arguments, 0, sizeof(*arguments));

  for (int i = 1; i < argc; ++i)
  {
    const char* argument  = argv[i];
    const bool  has_value = (i + 1) < argc;

    if (strcmp(argument, "--help") == 0)
    {
      arguments->show_help = true;
    }
    else if (strcmp(argument, "--credential") == 0)
    {
      if (arguments->kind == INPUT_KIND_PRESENTATION)
      {
        (void)fputs("error: --credential and --presentation cannot be used together\n", stderr);
        return false;
      }

      if (arguments->kind == INPUT_KIND_STATUS_LIST)
      {
        (void)fputs("error: --credential and --status-check cannot be used together\n", stderr);
        return false;
      }

      arguments->kind = INPUT_KIND_CREDENTIAL;
    }
    else if (strcmp(argument, "--presentation") == 0)
    {
      if (arguments->kind == INPUT_KIND_CREDENTIAL)
      {
        (void)fputs("error: --credential and --presentation cannot be used together\n", stderr);
        return false;
      }

      if (arguments->kind == INPUT_KIND_STATUS_LIST)
      {
        (void)fputs("error: --presentation and --status-check cannot be used together\n", stderr);
        return false;
      }

      arguments->kind = INPUT_KIND_PRESENTATION;
    }
    else if (strcmp(argument, "--status-check") == 0)
    {
      if (arguments->kind == INPUT_KIND_CREDENTIAL)
      {
        (void)fputs("error: --credential and --status-check cannot be used together\n", stderr);
        return false;
      }

      if (arguments->kind == INPUT_KIND_PRESENTATION)
      {
        (void)fputs("error: --presentation and --status-check cannot be used together\n", stderr);
        return false;
      }

      arguments->kind = INPUT_KIND_STATUS_LIST;
    }
    else if (strcmp(argument, "--json") == 0)
    {
      arguments->is_json = true;
    }
    else if (strcmp(argument, "--skip-audience-check") == 0)
    {
      arguments->skip_audience_check = true;
    }
    else if (strcmp(argument, "--skip-nonce-check") == 0)
    {
      arguments->skip_nonce_check = true;
    }
    else if (
      (strcmp(argument, "--now") == 0) || (strcmp(argument, "--clock-skew") == 0) || (strcmp(argument, "--audience") == 0) ||
      (strcmp(argument, "--nonce") == 0) || (strcmp(argument, "--status-list") == 0) || (strcmp(argument, "--status-key") == 0) ||
      (strcmp(argument, "--status-kid") == 0) || (strcmp(argument, "--entry-list") == 0) || (strcmp(argument, "--entry-index") == 0) ||
      (strcmp(argument, "--entry-purpose") == 0))
    {
      if (!has_value)
      {
        (void)fprintf(stderr, "error: %s needs a value\n", argument);
        return false;
      }

      ++i;

      if (strcmp(argument, "--audience") == 0)
      {
        arguments->audience = argv[i];
      }
      else if (strcmp(argument, "--nonce") == 0)
      {
        arguments->nonce = argv[i];
      }
      else if (strcmp(argument, "--status-key") == 0)
      {
        arguments->status_key_path = argv[i];
      }
      else if (strcmp(argument, "--status-kid") == 0)
      {
        arguments->status_key_id = argv[i];
      }
      else if (strcmp(argument, "--entry-list") == 0)
      {
        arguments->entry_list = argv[i];
      }
      else if (strcmp(argument, "--entry-index") == 0)
      {
        arguments->entry_index = argv[i];
      }
      else if (strcmp(argument, "--entry-purpose") == 0)
      {
        arguments->entry_purpose = argv[i];
      }
      else if (strcmp(argument, "--status-list") == 0)
      {
        if (arguments->status_list_count == (size_t)MAX_STATUS_LISTS)
        {
          (void)fputs("error: more than 8 status lists\n", stderr);
          return false;
        }

        arguments->status_list_paths[arguments->status_list_count] = argv[i];
        ++arguments->status_list_count;
      }
      else if (strcmp(argument, "--clock-skew") == 0)
      {
        if (!parse_clock_skew(argv[i], &arguments->clock_skew))
        {
          (void)fputs("error: --clock-skew needs a number of seconds from 0 to 86400, written with digits only\n", stderr);
          return false;
        }
      }
      else if (parse_time(argv[i], &arguments->now))
      {
        arguments->has_now = true;
      }
      else if ((argv[i][0] == '-') && parse_time(&argv[i][1], &arguments->now))
      {
        arguments->now             = -arguments->now;
        arguments->has_now         = true;
        arguments->is_now_negative = true;
      }
      else
      {
        (void)fputs("error: --now needs a time in seconds since the Unix epoch, written with digits only\n", stderr);
        return false;
      }
    }
    else if ((argument[0] == '-') && (argument[1] != '\0'))
    {
      (void)fputs("error: unknown option\n", stderr);
      return false;
    }
    else if (has_path)
    {
      (void)fputs("error: more than one input file\n", stderr);
      return false;
    }
    else
    {
      has_path = true;

      if (strcmp(argument, "-") != 0)
      {
        arguments->path = argument;
      }
    }
  }

  if (arguments->is_now_negative && !arguments->is_json)
  {
    (void)fputs("error: --now needs a time in seconds since the Unix epoch, written with digits only\n", stderr);
    return false;
  }

  if ((arguments->audience != NULL) && arguments->skip_audience_check)
  {
    (void)fputs("error: --audience and --skip-audience-check cannot be used together\n", stderr);
    return false;
  }

  if ((arguments->nonce != NULL) && arguments->skip_nonce_check)
  {
    (void)fputs("error: --nonce and --skip-nonce-check cannot be used together\n", stderr);
    return false;
  }

  if (arguments->kind == INPUT_KIND_STATUS_LIST)
  {
    return check_status_arguments(arguments);
  }

  if ((arguments->entry_list != NULL) || (arguments->entry_index != NULL) || (arguments->entry_purpose != NULL))
  {
    (void)fputs("error: --entry-list, --entry-index and --entry-purpose are for a status list given with --status-check\n", stderr);
    return false;
  }

  if (arguments->is_json && (arguments->status_list_count > 0U))
  {
    (void)fputs("error: --json writes the result of one check, so --status-list cannot be used with it: check a status list with --status-check\n", stderr);
    return false;
  }

  if ((arguments->status_list_count > 0U) && (arguments->status_key_path == NULL))
  {
    (void)fputs("error: --status-list needs --status-key, the key the status lists must be signed with\n", stderr);
    return false;
  }

  if ((arguments->status_list_count == 0U) && ((arguments->status_key_path != NULL) || (arguments->status_key_id != NULL)))
  {
    (void)fputs("error: --status-key and --status-kid are for the status lists given with --status-list\n", stderr);
    return false;
  }

  return true;
}

/**
 * \brief Checks that the options for a presentation fit what the input is.
 *
 * A presentation must come with the audience and the nonce to compare, or with the explicit
 * choice not to compare them. A credential has neither, so the options are refused for it
 * instead of being ignored.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] arguments The command line.
 * \param[in] is_presentation Whether the input is a presentation.
 *
 * \return true if the options fit.
 */
static bool
check_presentation_arguments(const arguments_t* arguments, const bool is_presentation)
{
  const bool has_any = (arguments->audience != NULL) || (arguments->nonce != NULL) || arguments->skip_audience_check || arguments->skip_nonce_check;

  if (!is_presentation)
  {
    if (has_any)
    {
      (void)fputs("error: the input is a credential, and --audience, --nonce and the skip options are for a presentation\n", stderr);
    }

    return !has_any;
  }

  if ((arguments->audience == NULL) && !arguments->skip_audience_check)
  {
    (void)fputs("error: the input is a presentation, which needs --audience, or --skip-audience-check to accept any audience\n", stderr);
    return false;
  }

  if ((arguments->nonce == NULL) && !arguments->skip_nonce_check)
  {
    (void)fputs("error: the input is a presentation, which needs --nonce, or --skip-nonce-check to accept any nonce\n", stderr);
    return false;
  }

  return true;
}

/**
 * \brief Tells whether a character is white space the tool trims.
 *
 * \param[in] c The character.
 *
 * \return true for a space, a tab, a line feed, a carriage return, a vertical tab and a form
 *         feed.
 */
static bool
is_white_space(const char c)
{
  return (c == ' ') || (c == '\t') || (c == '\n') || (c == '\r') || (c == '\v') || (c == '\f');
}

/**
 * \brief Reads the whole input, or another file the tool takes, into memory.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] what What is read, for the report of a problem.
 * \param[in] path Path of the file to read, or NULL to read the standard input.
 * \param[out] input Receives the memory that holds the input, to be released with free. It is
 *             NULL on failure.
 * \param[out] text Receives the start of the input without the white space around it. It
 *             points into \p input.
 * \param[out] length Receives the number of characters in \p text. It is not zero on success.
 *
 * \return true if the input was read, is not larger than \ref MAX_INPUT_SIZE and is not empty.
 */
static bool
read_input(const char* what, const char* path, char** input, const char** text, size_t* length)
{
  FILE* stream = stdin;
  char* buffer = NULL;
  bool  is_ok  = true;

  *input  = NULL;
  *text   = NULL;
  *length = 0U;

  if (path != NULL)
  {
    stream = fopen(path, "rb");

    if (stream == NULL)
    {
      (void)fprintf(stderr, "error: %s file cannot be opened\n", what);
      return false;
    }
  }

  buffer = (char*)malloc((size_t)MAX_INPUT_SIZE + 1U);

  if (buffer == NULL)
  {
    (void)fputs("error: not enough memory\n", stderr);
    is_ok = false;
  }
  else
  {
    size_t size = fread(buffer, 1U, (size_t)MAX_INPUT_SIZE + 1U, stream);

    if (ferror(stream) != 0)
    {
      (void)fprintf(stderr, "error: %s cannot be read\n", what);
      is_ok = false;
    }
    else if (size > (size_t)MAX_INPUT_SIZE)
    {
      (void)fprintf(stderr, "error: %s is larger than 256 KiB\n", what);
      is_ok = false;
    }
    else
    {
      size_t start = 0U;

      while ((start < size) && is_white_space(buffer[start]))
      {
        ++start;
      }

      while ((size > start) && is_white_space(buffer[size - 1U]))
      {
        --size;
      }

      if (size == start)
      {
        (void)fprintf(stderr, "error: %s is empty\n", what);
        is_ok = false;
      }
      else
      {
        *input  = buffer;
        *text   = &buffer[start];
        *length = size - start;
      }
    }
  }

  if (path != NULL)
  {
    (void)fclose(stream);
  }

  if (!is_ok)
  {
    free(buffer);
  }

  return is_ok;
}

/**
 * \brief Releases everything a run allocated.
 *
 * \param[in,out] memory The memory. Every pointer is NULL afterwards.
 */
static void
release_memory(memory_t* memory)
{
  free(memory->input);
  free(memory->status_key);
  free(memory->status_key_tokens);
  free(memory->status.workspace.text);
  free(memory->status.workspace.tokens);
  free(memory->status.workspace.bytes);

  for (size_t i = 0U; i < (size_t)MAX_STATUS_LISTS; ++i)
  {
    free(memory->status.lists[i].input);
  }

  free(memory->workspace.text);
  free(memory->workspace.tokens);
  free(memory->workspace.disclosures);
  free(memory->credentials);
  free(memory->work);
  free(memory->json);

  (void)memset(memory, 0, sizeof(*memory));
}

/**
 * \brief Allocates the workspace for an input of a given length.
 *
 * The sizes are the upper bounds the library documents, so the workspace cannot be too small
 * for the input. The bounds of a presentation are used for both kinds of input, because they
 * are the larger ones and the kind is not always known yet. A presentation can carry no more
 * credentials than one for every four of its characters, which is what a JSON string and the
 * comma after it take once they are encoded.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] length Number of characters of the input. It is at most \ref MAX_INPUT_SIZE.
 * \param[in,out] memory Receives the workspace and the credential array.
 *
 * \return true if the memory was allocated.
 */
static bool
allocate_workspace(const size_t length, memory_t* memory)
{
  twdiw_verify_workspace_t* workspace = &memory->workspace;

  workspace->text_size        = TWDIW_PRESENTATION_MAX_TEXT_SIZE(length);
  workspace->tokens_size      = TWDIW_PRESENTATION_MAX_TOKENS(length);
  workspace->disclosures_size = TWDIW_PRESENTATION_MAX_DISCLOSURES(length) + 1U;
  memory->credentials_size    = (length / 4U) + 1U;

  workspace->text        = (char*)malloc(workspace->text_size);
  workspace->tokens      = (twdiw_json_token_t*)malloc(workspace->tokens_size * sizeof(twdiw_json_token_t));
  workspace->disclosures = (twdiw_sd_jwt_disclosure_t*)malloc(workspace->disclosures_size * sizeof(twdiw_sd_jwt_disclosure_t));
  memory->credentials    = (twdiw_credential_t*)malloc(memory->credentials_size * sizeof(twdiw_credential_t));

  if ((workspace->text == NULL) || (workspace->tokens == NULL) || (workspace->disclosures == NULL) || (memory->credentials == NULL))
  {
    (void)fputs("error: not enough memory\n", stderr);
    return false;
  }

  return true;
}

/**
 * \brief Allocates the memory the library checks a status list in.
 *
 * The sizes are the upper bounds the library documents for the largest file the tool reads,
 * so the workspace cannot be too small for a status list.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[out] workspace Receives the workspace.
 *
 * \return true if the memory was allocated.
 */
static bool
allocate_status_workspace(twdiw_status_list_workspace_t* workspace)
{
  workspace->text_size   = TWDIW_STATUS_LIST_MAX_TEXT_SIZE((size_t)MAX_INPUT_SIZE);
  workspace->tokens_size = TWDIW_STATUS_LIST_MAX_TOKENS((size_t)MAX_INPUT_SIZE);
  workspace->bytes_size  = TWDIW_STATUS_LIST_MAX_BYTES_SIZE((size_t)MAX_INPUT_SIZE);

  workspace->text   = (char*)malloc(workspace->text_size);
  workspace->tokens = (twdiw_json_token_t*)malloc(workspace->tokens_size * sizeof(twdiw_json_token_t));
  workspace->bytes  = (byte_t*)malloc(workspace->bytes_size);

  if ((workspace->text == NULL) || (workspace->tokens == NULL) || (workspace->bytes == NULL))
  {
    (void)fputs("error: not enough memory\n", stderr);
    return false;
  }

  return true;
}

/**
 * \brief Reads and parses the file that holds the status list key.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] path Path of the file.
 * \param[in,out] memory Receives the file and the storage of its JSON values.
 * \param[out] keys Receives the parsed file, a JSON object. It refers to \p memory.
 *
 * \return true if the file was read and is a JSON object.
 */
static bool
load_status_key(const char* path, memory_t* memory, twdiw_json_t* keys)
{
  const char* text   = NULL;
  size_t      length = 0U;

  if (!read_input("the status key", path, &memory->status_key, &text, &length))
  {
    return false;
  }

  memory->status_key_tokens = (twdiw_json_token_t*)malloc(length * sizeof(twdiw_json_token_t));

  if (memory->status_key_tokens == NULL)
  {
    (void)fputs("error: not enough memory\n", stderr);
    return false;
  }

  if ((twdiw_json_parse(text, length, memory->status_key_tokens, length, keys) != TWDIW_SUCCESS) || (keys->tokens[0].type != TWDIW_JSON_TYPE_OBJECT))
  {
    (void)fputs("error: the status key is not a JWK or a key set: it is not a JSON object\n", stderr);
    return false;
  }

  return true;
}

/**
 * \brief Reads the key id a status list names in its header.
 *
 * The header is not trusted. The key id only chooses among the keys the caller gave, and the
 * signature of the list is then verified with the key it chose.
 *
 * \param[in] token The status list token.
 * \param[in] workspace Memory to decode the header in.
 * \param[out] key_id Buffer of \ref MAX_KEY_ID_SIZE bytes that receives the key id.
 * \param[out] key_id_length Receives the number of bytes of the key id.
 *
 * \return true if the header has a \c kid member that is a string and fits \p key_id.
 */
static bool
read_key_id(const twdiw_slice_t token, const twdiw_status_list_workspace_t* workspace, char* key_id, size_t* key_id_length)
{
  static const char kid_name[] = "kid";

  twdiw_jws_t  jws           = { 0 };
  twdiw_json_t header        = { 0 };
  size_t       header_length = 0U;
  size_t       kid_index     = 0U;

  if (twdiw_jws_parse(token.text, token.length, &jws) != TWDIW_SUCCESS)
  {
    return false;
  }

  if (twdiw_jws_decode_header(&jws, workspace->text, workspace->text_size, &header_length) != TWDIW_SUCCESS)
  {
    return false;
  }

  if (twdiw_json_parse(workspace->text, header_length, workspace->tokens, workspace->tokens_size, &header) != TWDIW_SUCCESS)
  {
    return false;
  }

  if (twdiw_json_object_get(&header, 0U, kid_name, sizeof(kid_name) - 1U, &kid_index) != TWDIW_SUCCESS)
  {
    return false;
  }

  return twdiw_json_string_copy(&header, kid_index, key_id, (size_t)MAX_KEY_ID_SIZE, key_id_length) == TWDIW_SUCCESS;
}

/**
 * \brief Takes the key a status list must be signed with from the status key file.
 *
 * A file that is one JWK gives its key to every list, and a key id the caller named along
 * with it is refused, because there is no key set to look it up in. A key set gives the key
 * with the key id the caller named, or else with the key id the list names in its header.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] keys The parsed status key file, a JSON object.
 * \param[in] key_id The key id the caller named, or NULL.
 * \param[in] workspace Memory to decode the header of the list in.
 * \param[in] number Position of the list on the command line, starting at one, for the report
 *            of a problem.
 * \param[in,out] list The status list. Receives the key.
 *
 * \return true if the key was found and is a P-256 public key.
 */
static bool
find_status_key(
  const twdiw_json_t*                  keys,
  const char*                          key_id,
  const twdiw_status_list_workspace_t* workspace,
  const size_t                         number,
  status_list_t*                       list)
{
  static const char keys_name[] = "keys";

  char        header_key_id[MAX_KEY_ID_SIZE] = { 0 };
  const char* wanted                         = key_id;
  size_t      wanted_length                  = 0U;
  size_t      keys_index                     = 0U;

  if (twdiw_json_object_get(keys, 0U, keys_name, sizeof(keys_name) - 1U, &keys_index) == TWDIW_ERROR_ELEMENT_NOT_FOUND)
  {
    if (key_id != NULL)
    {
      (void)fputs("error: --status-kid names a key in a key set, but the status key file is a single JWK\n", stderr);
      return false;
    }

    if (twdiw_jwk_to_es256_public_key(keys, 0U, list->key, sizeof(list->key)) != TWDIW_SUCCESS)
    {
      (void)fputs("error: the status key is not a key set and not a P-256 public key as a JWK\n", stderr);
      return false;
    }

    return true;
  }

  if (wanted != NULL)
  {
    wanted_length = strlen(wanted);
  }
  else if (read_key_id(list->token, workspace, header_key_id, &wanted_length))
  {
    wanted = header_key_id;
  }
  else
  {
    (void)fprintf(stderr, "error: status list %lu names no key id in its header, give the key id with --status-kid\n", (unsigned long)number);
    return false;
  }

  const twdiw_error_t result = twdiw_jwk_set_get_es256_public_key(keys, 0U, wanted, wanted_length, list->key, sizeof(list->key));

  if (result == TWDIW_ERROR_ELEMENT_NOT_FOUND)
  {
    (void)fprintf(stderr, "error: the status key file has no key with the key id of status list %lu\n", (unsigned long)number);
    return false;
  }

  if (result != TWDIW_SUCCESS)
  {
    (void)fprintf(stderr, "error: the key of status list %lu cannot be read from the status key file (%s)\n", (unsigned long)number, twdiw_error_to_string(result));
    return false;
  }

  return true;
}

/**
 * \brief Reads the status lists and the status list key named on the command line.
 *
 * Nothing is verified here. Each list is only located in its file and given the key it must
 * be signed with.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] arguments The command line.
 * \param[in,out] memory Receives the files, the workspace and the lists.
 *
 * \return true if no status list was given, or if every file was read and every list has its
 *         key.
 */
static bool
load_status_lists(const arguments_t* arguments, memory_t* memory)
{
  status_check_t* status = &memory->status;
  twdiw_json_t    keys   = { 0 };

  if (arguments->status_list_count == 0U)
  {
    return true;
  }

  if (!allocate_status_workspace(&status->workspace))
  {
    return false;
  }

  if (!load_status_key(arguments->status_key_path, memory, &keys))
  {
    return false;
  }

  for (size_t i = 0U; i < arguments->status_list_count; ++i)
  {
    status_list_t* list   = &status->lists[i];
    const char*    text   = NULL;
    size_t         length = 0U;

    if (!read_input("the status list", arguments->status_list_paths[i], &list->input, &text, &length))
    {
      return false;
    }

    if (twdiw_status_list_get_token(text, length, status->workspace.tokens, status->workspace.tokens_size, &list->token) != TWDIW_SUCCESS)
    {
      (void)fprintf(
        stderr,
        "error: status list %lu is not a status list: it is neither a JWS in compact serialization nor a JSON object with one as its statusList member\n",
        (unsigned long)(i + 1U));
      return false;
    }

    if (!find_status_key(&keys, arguments->status_key_id, &status->workspace, i + 1U, list))
    {
      return false;
    }
  }

  status->list_count = arguments->status_list_count;

  return true;
}

/**
 * \brief Tells whether an input is a credential or a presentation from its shape.
 *
 * A presentation is one JWS in compact serialization, which cannot hold a tilde. A credential
 * is a JWS followed by a tilde for each disclosure, so an input with a tilde is a credential.
 * A credential with no disclosures may come without any tilde: such an input is a credential
 * when the \c typ of its header is \c vc+sd-jwt. Any other JWS in compact serialization is
 * taken for a presentation, and the library then says what is wrong with it. An input that is
 * not such a JWS is neither.
 *
 * Nothing the header says is trusted here. A wrong guess makes the verification fail, it
 * cannot make it succeed.
 *
 * \param[in] text The input.
 * \param[in] length Number of characters in \p text.
 * \param[in] workspace Memory to decode the header in.
 *
 * \return \ref INPUT_KIND_CREDENTIAL, \ref INPUT_KIND_PRESENTATION, or
 *         \ref INPUT_KIND_UNKNOWN if the input has no tilde and is not a JWS in compact
 *         serialization.
 */
static input_kind_t
detect_kind(const char* text, const size_t length, const twdiw_verify_workspace_t* workspace)
{
  static const char typ_name[]        = "typ";
  static const char credential_type[] = "vc+sd-jwt";

  twdiw_jws_t  jws           = { 0 };
  twdiw_json_t header        = { 0 };
  size_t       header_length = 0U;
  size_t       typ_index     = 0U;

  if (memchr(text, '~', length) != NULL)
  {
    return INPUT_KIND_CREDENTIAL;
  }

  if (twdiw_jws_parse(text, length, &jws) != TWDIW_SUCCESS)
  {
    return INPUT_KIND_UNKNOWN;
  }

  if (twdiw_jws_decode_header(&jws, workspace->text, workspace->text_size, &header_length) != TWDIW_SUCCESS)
  {
    return INPUT_KIND_PRESENTATION;
  }

  if (twdiw_json_parse(workspace->text, header_length, workspace->tokens, workspace->tokens_size, &header) != TWDIW_SUCCESS)
  {
    return INPUT_KIND_PRESENTATION;
  }

  if (twdiw_json_object_get(&header, 0U, typ_name, sizeof(typ_name) - 1U, &typ_index) != TWDIW_SUCCESS)
  {
    return INPUT_KIND_PRESENTATION;
  }

  if (twdiw_json_string_equals(&header, typ_index, credential_type, sizeof(credential_type) - 1U))
  {
    return INPUT_KIND_CREDENTIAL;
  }

  return INPUT_KIND_PRESENTATION;
}

/**
 * \brief Reads one UTF-8 encoded character.
 *
 * Only the shortest encoding of a character is accepted, and surrogates and values above
 * U+10FFFF are refused.
 *
 * \param[in] text The text.
 * \param[in] length Number of bytes in \p text. It is not zero.
 * \param[out] code_point Receives the character, or the first byte when it does not start a
 *             valid encoding.
 *
 * \return Number of bytes the character takes, or zero if the first byte does not start a
 *         valid encoding.
 */
static size_t
decode_utf8(const char* text, const size_t length, uint32_t* code_point)
{
  const uint32_t first   = (uint32_t)(unsigned char)text[0];
  size_t         size    = 0U;
  uint32_t       value   = 0U;
  uint32_t       minimum = 0U;

  *code_point = first;

  if (first < 0x80U)
  {
    return 1U;
  }

  if ((first & 0xE0U) == 0xC0U)
  {
    size    = 2U;
    value   = first & 0x1FU;
    minimum = 0x80U;
  }
  else if ((first & 0xF0U) == 0xE0U)
  {
    size    = 3U;
    value   = first & 0x0FU;
    minimum = 0x800U;
  }
  else if ((first & 0xF8U) == 0xF0U)
  {
    size    = 4U;
    value   = first & 0x07U;
    minimum = 0x10000U;
  }
  else
  {
    return 0U;
  }

  if (size > length)
  {
    return 0U;
  }

  for (size_t i = 1U; i < size; ++i)
  {
    const uint32_t next = (uint32_t)(unsigned char)text[i];

    if ((next & 0xC0U) != 0x80U)
    {
      return 0U;
    }

    value = (value << 6U) | (next & 0x3FU);
  }

  if ((value < minimum) || (value > 0x10FFFFU) || ((value >= 0xD800U) && (value <= 0xDFFFU)))
  {
    return 0U;
  }

  *code_point = value;

  return size;
}

/**
 * \brief Tells whether a character must not reach the terminal as it is.
 *
 * \param[in] code_point The character.
 *
 * \return true if the character is in one of the \ref UNSAFE_RANGES.
 */
static bool
is_unsafe(const uint32_t code_point)
{
  for (size_t i = 0U; i < (sizeof(UNSAFE_RANGES) / sizeof(UNSAFE_RANGES[0])); ++i)
  {
    if ((code_point >= UNSAFE_RANGES[i].first) && (code_point <= UNSAFE_RANGES[i].last))
    {
      return true;
    }
  }

  return false;
}

/**
 * \brief Writes text that comes from the input in a way that cannot disturb the terminal.
 *
 * The content of a credential is chosen by whoever made it. A character that \ref is_unsafe
 * names is written as the escape sequence \c \\uXXXX, or \c \\UXXXXXXXX when it is above
 * U+FFFF, and a byte that is not valid UTF-8 as \c \\xXX, all as visible characters.
 * Everything else is written as it is.
 *
 * \param[in] text The text. It may be NULL when \p length is zero.
 * \param[in] length Number of bytes in \p text.
 */
static void
print_text(const char* text, const size_t length)
{
  size_t position = 0U;

  while (position < length)
  {
    uint32_t     code_point = 0U;
    const size_t size       = decode_utf8(&text[position], length - position, &code_point);

    if (size == 0U)
    {
      (void)printf("\\x%02X", (unsigned int)code_point);
      ++position;
    }
    else if (is_unsafe(code_point))
    {
      (void)printf((code_point > 0xFFFFU) ? "\\U%08X" : "\\u%04X", (unsigned int)code_point);
      position += size;
    }
    else
    {
      (void)fwrite(&text[position], 1U, size, stdout);
      position += size;
    }
  }
}

/**
 * \brief Writes a line with a label and a piece of text of the input.
 *
 * \param[in] label What the text is, with its indentation.
 * \param[in] slice The text.
 */
static void
print_slice(const char* label, const twdiw_slice_t slice)
{
  (void)printf("%s: ", label);
  print_text(slice.text, slice.length);
  (void)fputc('\n', stdout);
}

/**
 * \brief Writes a line with a label and a time, in seconds and, when it has one the tool can
 *        write, as a date in UTC.
 *
 * \param[in] label What the time is, with its indentation.
 * \param[in] seconds The time in seconds since the Unix epoch.
 * \param[in] source Where the time comes from, written after it, or NULL to write nothing.
 */
static void
print_time(const char* label, const int64_t seconds, const char* source)
{
  char             date[DATE_SIZE] = { 0 };
  const struct tm* parts           = NULL;

  if ((seconds >= 0) && (seconds <= MAX_DATE_TIME))
  {
    const time_t time_value = (time_t)seconds;

    parts = gmtime(&time_value);
  }

  (void)printf("%s: %lld", label, (long long)seconds);

  if ((parts != NULL) && (strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%SZ", parts) != 0U))
  {
    (void)printf(" (%s)", date);
  }

  if (source != NULL)
  {
    (void)printf(" (%s)", source);
  }

  (void)fputc('\n', stdout);
}

/**
 * \brief Writes a line with a label and a P-256 public key in hexadecimal.
 *
 * \param[in] label What the key is, with its indentation.
 * \param[in] key The key: X then Y, 32 bytes each.
 */
static void
print_key(const char* label, const byte_t* key)
{
  const size_t coordinate_size = (size_t)TWDIW_ES256_PUBLIC_KEY_SIZE / 2U;

  (void)printf("%s: x=", label);

  for (size_t i = 0U; i < coordinate_size; ++i)
  {
    (void)printf("%02x", (unsigned int)key[i]);
  }

  (void)fputs(" y=", stdout);

  for (size_t i = coordinate_size; i < (size_t)TWDIW_ES256_PUBLIC_KEY_SIZE; ++i)
  {
    (void)printf("%02x", (unsigned int)key[i]);
  }

  (void)fputc('\n', stdout);
}

/**
 * \brief Records that the bit of a status entry is set.
 *
 * \param[in] entry The status entry.
 * \param[in,out] status The outcome of the status checks.
 */
static void
record_set_bit(const twdiw_credential_status_t* entry, status_check_t* status)
{
  static const char revocation[] = "revocation";
  static const char suspension[] = "suspension";

  if ((entry->purpose.length == (sizeof(revocation) - 1U)) && (memcmp(entry->purpose.text, revocation, entry->purpose.length) == 0))
  {
    status->is_revoked = true;
  }
  else if ((entry->purpose.length == (sizeof(suspension) - 1U)) && (memcmp(entry->purpose.text, suspension, entry->purpose.length) == 0))
  {
    status->is_suspended = true;
  }
  else
  {
    status->is_flagged = true;
  }
}

/**
 * \brief Checks a status entry against the status lists the caller gave and writes what its
 *        bit is.
 *
 * Every list is tried. A list with another address or another purpose is not the list of the
 * entry and is passed over. Every list the library accepts for the entry is read: the bit of
 * the entry is set when any of them has it set, so a list in which the bit is clear cannot
 * hide another in which it is set, whatever the order they were given in. A list the library
 * refuses for another reason, such as its signature or its validity period, cannot be told
 * apart from the list of the entry, so when no list is accepted the bit is reported as
 * unknown, which makes the result invalid.
 *
 * \param[in] entry The status entry of a verified credential.
 * \param[in,out] status The status lists and the outcome of the checks.
 */
static void
check_status_entry(const twdiw_credential_status_t* entry, status_check_t* status)
{
  twdiw_status_list_options_t options        = { 0 };
  twdiw_error_t               failure        = TWDIW_SUCCESS;
  size_t                      failure_number = 0U;
  size_t                      accepted_count = 0U;
  size_t                      clear_number   = 0U;
  size_t                      set_number     = 0U;

  options.clock_skew = status->clock_skew;

  ++status->entry_count;

  for (size_t i = 0U; i < status->list_count; ++i)
  {
    status_list_t* list   = &status->lists[i];
    bool           is_set = true;

    const twdiw_error_t result = twdiw_status_list_check(
      list->token.text,
      list->token.length,
      list->key,
      sizeof(list->key),
      entry,
      status->now,
      &options,
      &status->workspace,
      &is_set);

    if (result == TWDIW_SUCCESS)
    {
      list->is_used = true;
      ++accepted_count;

      if (is_set && (set_number == 0U))
      {
        set_number = i + 1U;
      }
      else if (!is_set && (clear_number == 0U))
      {
        clear_number = i + 1U;
      }
    }
    else if ((result != TWDIW_ERROR_STATUS_LIST_MISMATCH) && (failure_number == 0U))
    {
      failure        = result;
      failure_number = i + 1U;
    }
  }

  if (accepted_count > 0U)
  {
    ++status->checked_count;

    if (set_number != 0U)
    {
      record_set_bit(entry, status);

      (void)printf("    Status: bit 1, SET in status list %lu\n", (unsigned long)set_number);
    }
    else
    {
      (void)printf("    Status: bit 0, not set in status list %lu\n", (unsigned long)clear_number);
    }

    if (accepted_count > 1U)
    {
      (void)printf(
        "    Status lists: %lu of the lists given are the list of this entry. The bit is set when any of them has it set.\n",
        (unsigned long)accepted_count);
    }
  }
  else if (failure_number != 0U)
  {
    ++status->checked_count;

    if (!status->is_unknown)
    {
      status->is_unknown = true;
      status->failure    = failure;
    }

    status->lists[failure_number - 1U].is_used = true;

    (void)printf("    Status: UNKNOWN, status list %lu was refused (%s)\n", (unsigned long)failure_number, twdiw_error_to_string(failure));
  }
  else
  {
    (void)fputs("    Status: NOT CHECKED, none of the status lists given is the list of this entry\n", stdout);
  }
}

/**
 * \brief Writes what a verified credential says.
 *
 * A claim is written as its name and its value, both as the JSON text of its disclosure. When
 * status lists were given, each status entry is checked against them and its bit is written
 * after it.
 *
 * \param[in] credential The credential.
 * \param[in,out] status The status lists and the outcome of their checks.
 */
static void
print_credential(const twdiw_credential_t* credential, status_check_t* status)
{
  print_slice("  Issuer DID", credential->issuer);
  print_slice("  Holder DID", credential->subject);
  print_key("  Holder key (P-256)", credential->holder_public_key);
  print_slice("  Credential id", credential->id);

  for (size_t i = 0U; i < credential->type_count; ++i)
  {
    print_slice("  Type", credential->types[i]);
  }

  print_time("  Valid from", credential->not_before, NULL);
  print_time("  Valid until", credential->expires_at, NULL);

  if (credential->schema.text != NULL)
  {
    print_slice("  Schema", credential->schema);
  }
  else
  {
    (void)fputs("  Schema: none\n", stdout);
  }

  for (size_t i = 0U; i < credential->status_count; ++i)
  {
    (void)printf("  Status entry %lu of %lu:\n", (unsigned long)(i + 1U), (unsigned long)credential->status_count);
    print_slice("    List URL", credential->status[i].list);
    print_slice("    Index", credential->status[i].index);
    print_slice("    Purpose", credential->status[i].purpose);

    if (status->list_count > 0U)
    {
      check_status_entry(&credential->status[i], status);
    }
  }

  (void)printf("  Disclosed claims: %lu\n", (unsigned long)credential->claim_count);

  for (size_t i = 0U; i < credential->claim_count; ++i)
  {
    twdiw_sd_jwt_claim_t claim = { 0 };

    if (twdiw_credential_get_claim(credential, i, &claim) == TWDIW_SUCCESS)
    {
      (void)fputs("    \"", stdout);
      print_text(claim.raw_name, claim.raw_name_length);
      (void)fputs("\": ", stdout);
      print_text(claim.value, claim.value_length);
      (void)fputc('\n', stdout);
    }
  }
}

/**
 * \brief Writes what a verified presentation says, with every credential it carries.
 *
 * \param[in] presentation The presentation.
 * \param[in] arguments The command line, for the checks the caller chose to skip.
 * \param[in,out] status The status lists and the outcome of their checks.
 */
static void
print_presentation(const twdiw_presentation_t* presentation, const arguments_t* arguments, status_check_t* status)
{
  (void)fputs("Presentation\n", stdout);
  print_slice("  Holder DID", presentation->holder);
  print_key("  Holder key (P-256)", presentation->holder_public_key);
  print_slice("  Presentation id", presentation->id);
  print_slice("  Audience", presentation->audience);
  print_slice("  Nonce", presentation->nonce);
  print_time("  Valid from", presentation->not_before, NULL);
  print_time("  Valid until", presentation->expires_at, NULL);

  if (arguments->skip_audience_check)
  {
    (void)fputs("  The audience was NOT compared (--skip-audience-check).\n", stdout);
  }

  if (arguments->skip_nonce_check)
  {
    (void)fputs("  The nonce was NOT compared (--skip-nonce-check).\n", stdout);
  }

  for (size_t i = 0U; i < presentation->credential_count; ++i)
  {
    (void)printf("\nCredential %lu of %lu\n", (unsigned long)(i + 1U), (unsigned long)presentation->credential_count);
    print_credential(&presentation->credentials[i], status);
  }
}

/**
 * \brief Writes what neither the tool nor the library checks, and how to check it by hand.
 *
 * Revocation and suspension are among it unless a status entry was checked against a status
 * list the caller gave. What stays unchecked then is whether the key of the caller is the
 * status list key of the issuer, and the entries no list was given for.
 *
 * \param[in] status The outcome of the status checks.
 */
static void
print_not_checked(const status_check_t* status)
{
  const bool   is_status_checked = status->checked_count > 0U;
  const size_t unchecked_count   = status->entry_count - status->checked_count;

  if (!is_status_checked)
  {
    (void)fputs("\nNOT CHECKED: issuer trust, revocation, suspension and the credential schema.\n", stdout);
  }
  else if (unchecked_count > 0U)
  {
    (void)printf(
      "\nNOT CHECKED: issuer trust, the origin of the status list key, %lu of %lu status entries and the credential schema.\n",
      (unsigned long)unchecked_count,
      (unsigned long)status->entry_count);
  }
  else
  {
    (void)fputs("\nNOT CHECKED: issuer trust, the origin of the status list key and the credential schema.\n", stdout);
  }

  (void)fputs(
    "This tool and the library do not use the network. A valid result means the input is\n"
    "authentic and well formed. It does not mean it is to be accepted. To finish the checks:\n"
    "  - Issuer trust: look each issuer DID up in the trust registry with an HTTP GET of\n"
    "      <registry URL>/<issuer DID>\n"
    "    where the registry URL ends in /api/did/. The wallet uses\n"
    "      <registry host>/api/did/<issuer DID>\n"
    "    Accept the issuer only when data.status of the answer is 1 (0 not yet on chain,\n"
    "    1 effective, 2 revoked, 3 failed qualification).\n",
    stdout);

  if (is_status_checked)
  {
    (void)fputs(
      "  - Status list key: the status lists were verified with the key given with\n"
      "    --status-key. Whether that key is the status list key of the issuer is for you to\n"
      "    make sure of, from where you took it. Whether a list is the newest one the issuer\n"
      "    published cannot be told either: a list is accepted until its validity period ends.\n",
      stdout);
  }

  if (!is_status_checked || (unchecked_count > 0U))
  {
    (void)fputs(
      "  - Revocation and suspension: download the list of each status entry, verify it and\n"
      "    read the bit at the index of the entry. A bit of 1 means revoked or suspended.\n",
      stdout);
  }

  (void)fputs(
    "  - Schema: download the schema and check the disclosed claims against it.\n"
    "\n",
    stdout);

  for (size_t i = 0U; i < status->list_count; ++i)
  {
    if (!status->lists[i].is_used)
    {
      (void)printf("Status list %lu is not the list of any status entry that was read and was not used.\n", (unsigned long)(i + 1U));
    }
  }
}

/**
 * \brief Writes the last line of the output.
 *
 * An input the library accepted is still invalid when a status list says one of its
 * credentials is revoked or suspended, or when the list of a status entry was refused, so that
 * the status is not known.
 *
 * \param[in] result What the library returned for the input.
 * \param[in] status The outcome of the status checks.
 *
 * \return true if the result written is valid.
 */
static bool
print_result(const twdiw_error_t result, const status_check_t* status)
{
  bool is_valid = false;

  if (result != TWDIW_SUCCESS)
  {
    (void)printf("RESULT: INVALID (%s)\n", twdiw_error_to_string(result));
  }
  else if (status->is_revoked)
  {
    (void)fputs("RESULT: INVALID (Revoked: the bit of a revocation entry is set in its status list.)\n", stdout);
  }
  else if (status->is_suspended)
  {
    (void)fputs("RESULT: INVALID (Suspended: the bit of a suspension entry is set in its status list.)\n", stdout);
  }
  else if (status->is_flagged)
  {
    (void)fputs("RESULT: INVALID (The bit of a status entry is set in its status list.)\n", stdout);
  }
  else if (status->is_unknown)
  {
    (void)printf("RESULT: INVALID (Status unknown, a status list was refused: %s)\n", twdiw_error_to_string(status->failure));
  }
  else
  {
    (void)fputs("RESULT: VALID\n", stdout);
    is_valid = true;
  }

  return is_valid;
}

/**
 * \brief Verifies a credential and writes what it says.
 *
 * \param[in] text The credential.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The time to verify at.
 * \param[in] clock_skew Number of seconds the validity period is widened by on both sides.
 * \param[in,out] memory The workspace, and the status lists with the outcome of their checks.
 *
 * \return What the library returned.
 */
static twdiw_error_t
verify_credential(const char* text, const size_t length, const int64_t now, const uint32_t clock_skew, memory_t* memory)
{
  twdiw_credential_options_t options    = { 0 };
  twdiw_credential_t         credential = { 0 };

  options.clock_skew = clock_skew;

  const twdiw_error_t result = twdiw_credential_verify(text, length, now, &options, &memory->workspace, &credential);

  if (result == TWDIW_SUCCESS)
  {
    (void)fputs("Credential\n", stdout);
    print_credential(&credential, &memory->status);
  }

  return result;
}

/**
 * \brief Verifies a presentation and writes what it says.
 *
 * \param[in] text The presentation.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The time to verify at.
 * \param[in] arguments The command line, for the audience and the nonce to compare and for the
 *            clock skew, which widens the validity period of the presentation and of every
 *            credential it carries.
 * \param[in,out] memory The workspace and the credential array, and the status lists with
 *                the outcome of their checks.
 *
 * \return What the library returned.
 */
static twdiw_error_t
verify_presentation(
  const char*        text,
  const size_t       length,
  const int64_t      now,
  const arguments_t* arguments,
  memory_t*          memory)
{
  twdiw_presentation_options_t options      = { 0 };
  twdiw_presentation_t         presentation = { 0 };

  options.skip_audience_check   = arguments->skip_audience_check;
  options.skip_nonce_check      = arguments->skip_nonce_check;
  options.clock_skew            = arguments->clock_skew;
  options.credential.clock_skew = arguments->clock_skew;

  if (arguments->audience != NULL)
  {
    options.audience        = arguments->audience;
    options.audience_length = strlen(arguments->audience);
  }

  if (arguments->nonce != NULL)
  {
    options.nonce        = arguments->nonce;
    options.nonce_length = strlen(arguments->nonce);
  }

  const twdiw_error_t result = twdiw_presentation_verify(
    text,
    length,
    now,
    &options,
    &memory->workspace,
    memory->credentials,
    memory->credentials_size,
    &presentation);

  if (result == TWDIW_SUCCESS)
  {
    print_presentation(&presentation, arguments, &memory->status);
  }

  return result;
}

/**
 * \brief Tells whether the document of a status list says the bit of the entry is not set.
 *
 * \param[in] json The document.
 * \param[in] length Number of characters in \p json.
 *
 * \return true if the \c set member of the document is \c false.
 */
static bool
is_bit_clear(const char* json, const size_t length)
{
  static const char set_name[] = "set";
  static const char clear[]    = "false";

  twdiw_json_token_t tokens[STATUS_DOCUMENT_TOKENS];
  twdiw_json_t       document = { 0 };
  size_t             index    = 0U;

  if (twdiw_json_parse(json, length, tokens, (size_t)STATUS_DOCUMENT_TOKENS, &document) != TWDIW_SUCCESS)
  {
    return false;
  }

  if (twdiw_json_object_get(&document, 0U, set_name, sizeof(set_name) - 1U, &index) != TWDIW_SUCCESS)
  {
    return false;
  }

  return (tokens[index].length == (sizeof(clear) - 1U)) && (memcmp(&json[tokens[index].start], clear, sizeof(clear) - 1U) == 0);
}

/**
 * \brief Allocates the two buffers of a function that writes a JSON document.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] work_size Size of the work buffer in bytes, as the library gives it.
 * \param[in] json_size Size of the buffer of the document, as the library gives it.
 * \param[in,out] memory Receives the buffers.
 *
 * \return true if the memory was allocated.
 */
static bool
allocate_buffers(const size_t work_size, const size_t json_size, memory_t* memory)
{
  memory->work = (byte_t*)malloc(work_size);
  memory->json = (char*)malloc(json_size);

  if ((memory->work == NULL) || (memory->json == NULL))
  {
    (void)fputs("error: not enough memory\n", stderr);
    return false;
  }

  return true;
}

/**
 * \brief Writes a JSON document of the library to the standard output, followed by a line
 *        feed.
 *
 * \param[in] json The document.
 * \param[in] length Number of characters in \p json. Zero means the library wrote none, which
 *            is reported on the standard error stream.
 * \param[in] is_valid Whether the document tells of an input that is valid.
 *
 * \return The exit code of the tool.
 */
static int
print_document(const char* json, const size_t length, const bool is_valid)
{
  if (length == 0U)
  {
    (void)fputs("error: the library wrote no document\n", stderr);
    return EXIT_CODE_FAILURE;
  }

  (void)fwrite(json, 1U, length, stdout);
  (void)fputc('\n', stdout);

  return is_valid ? EXIT_CODE_VALID : EXIT_CODE_INVALID;
}

/**
 * \brief Verifies a credential and writes the JSON document of the library for it.
 *
 * \param[in] text The credential.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The time to verify at.
 * \param[in] arguments The command line, for the clock skew.
 * \param[in,out] memory Receives the buffers.
 *
 * \return The exit code of the tool.
 */
static int
print_credential_document(const char* text, const size_t length, const int64_t now, const arguments_t* arguments, memory_t* memory)
{
  const size_t work_size   = twdiw_simple_credential_get_work_size(length);
  const size_t json_size   = twdiw_simple_credential_get_json_size(length);
  size_t       json_length = 0U;

  if (!allocate_buffers(work_size, json_size, memory))
  {
    return EXIT_CODE_FAILURE;
  }

  const int32_t result = twdiw_simple_credential_verify(text, length, now, arguments->clock_skew, memory->work, work_size, memory->json, json_size, &json_length);

  return print_document(memory->json, json_length, result == (int32_t)TWDIW_SUCCESS);
}

/**
 * \brief Verifies a presentation and writes the JSON document of the library for it.
 *
 * \param[in] text The presentation.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The time to verify at.
 * \param[in] arguments The command line, for the audience and the nonce to compare and for the
 *            clock skew.
 * \param[in,out] memory Receives the buffers.
 *
 * \return The exit code of the tool.
 */
static int
print_presentation_document(const char* text, const size_t length, const int64_t now, const arguments_t* arguments, memory_t* memory)
{
  const size_t   work_size       = twdiw_simple_presentation_get_work_size(length);
  const size_t   json_size       = twdiw_simple_presentation_get_json_size(length);
  const size_t   audience_length = (arguments->audience != NULL) ? strlen(arguments->audience) : 0U;
  const size_t   nonce_length    = (arguments->nonce != NULL) ? strlen(arguments->nonce) : 0U;
  const uint32_t audience_flag   = arguments->skip_audience_check ? TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK : 0U;
  const uint32_t nonce_flag      = arguments->skip_nonce_check ? TWDIW_SIMPLE_SKIP_NONCE_CHECK : 0U;
  size_t         json_length     = 0U;

  if (!allocate_buffers(work_size, json_size, memory))
  {
    return EXIT_CODE_FAILURE;
  }

  const int32_t result = twdiw_simple_presentation_verify(
    text,
    length,
    arguments->audience,
    audience_length,
    arguments->nonce,
    nonce_length,
    audience_flag | nonce_flag,
    now,
    arguments->clock_skew,
    memory->work,
    work_size,
    memory->json,
    json_size,
    &json_length);

  return print_document(memory->json, json_length, result == (int32_t)TWDIW_SUCCESS);
}

/**
 * \brief Checks a status list for one status entry and writes the JSON document of the
 *        library for it.
 *
 * The status list is valid for the exit code only when the library accepted it and the bit of
 * the entry is not set.
 *
 * A problem is reported on the standard error stream.
 *
 * \param[in] text The status list.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The time to check at.
 * \param[in] arguments The command line, for the key, the status entry and the clock skew.
 * \param[in,out] memory Receives the key file and the buffers.
 *
 * \return The exit code of the tool.
 */
static int
print_status_list_document(const char* text, const size_t length, const int64_t now, const arguments_t* arguments, memory_t* memory)
{
  const char* key           = NULL;
  size_t      key_length    = 0U;
  size_t      json_length   = 0U;
  size_t      key_id_length = 0U;

  if (!read_input("the status key", arguments->status_key_path, &memory->status_key, &key, &key_length))
  {
    return EXIT_CODE_FAILURE;
  }

  const size_t work_size = twdiw_simple_status_list_get_work_size(length, key_length);
  const size_t json_size = twdiw_simple_status_list_get_json_size();

  if (!allocate_buffers(work_size, json_size, memory))
  {
    return EXIT_CODE_FAILURE;
  }

  if (arguments->status_key_id != NULL)
  {
    key_id_length = strlen(arguments->status_key_id);
  }

  const int32_t result = twdiw_simple_status_list_check(
    text,
    length,
    key,
    key_length,
    arguments->status_key_id,
    key_id_length,
    arguments->entry_list,
    strlen(arguments->entry_list),
    arguments->entry_index,
    strlen(arguments->entry_index),
    arguments->entry_purpose,
    strlen(arguments->entry_purpose),
    now,
    arguments->clock_skew,
    memory->work,
    work_size,
    memory->json,
    json_size,
    &json_length);

  return print_document(memory->json, json_length, (result == (int32_t)TWDIW_SUCCESS) && is_bit_clear(memory->json, json_length));
}

/**
 * \brief Reads the input, runs the one check it asks for through the function of the library
 *        that answers with a JSON document, and writes that document.
 *
 * The buffers have the sizes the library gives for the input, so they cannot be too small.
 * Nothing but the document is written to the standard output.
 *
 * \param[in] arguments The command line.
 * \param[in] now The time to verify at.
 * \param[in,out] memory Receives everything the run allocates. The caller releases it.
 *
 * \return The exit code of the tool.
 */
static int
run_json(const arguments_t* arguments, const int64_t now, memory_t* memory)
{
  const char*  text   = NULL;
  size_t       length = 0U;
  input_kind_t kind   = arguments->kind;

  if (!read_input("the input", arguments->path, &memory->input, &text, &length))
  {
    return EXIT_CODE_FAILURE;
  }

  if (kind == INPUT_KIND_STATUS_LIST)
  {
    return print_status_list_document(text, length, now, arguments, memory);
  }

  if (kind == INPUT_KIND_UNKNOWN)
  {
    if (!allocate_workspace(length, memory))
    {
      return EXIT_CODE_FAILURE;
    }

    kind = detect_kind(text, length, &memory->workspace);
  }

  if (kind == INPUT_KIND_UNKNOWN)
  {
    (void)fputs("error: the input is not a credential or a presentation: it is not a JWS in compact serialization\n", stderr);
    return EXIT_CODE_FAILURE;
  }

  if (!check_presentation_arguments(arguments, kind == INPUT_KIND_PRESENTATION))
  {
    return EXIT_CODE_FAILURE;
  }

  if (kind == INPUT_KIND_PRESENTATION)
  {
    return print_presentation_document(text, length, now, arguments, memory);
  }

  return print_credential_document(text, length, now, arguments, memory);
}

/**
 * \brief Reads the input and the status lists, verifies the input and writes the report.
 *
 * \param[in] arguments The command line.
 * \param[in,out] memory Receives everything the run allocates. The caller releases it.
 *
 * \return The exit code of the tool.
 */
static int
run(const arguments_t* arguments, memory_t* memory)
{
  const char*  text   = NULL;
  size_t       length = 0U;
  int64_t      now    = arguments->now;
  input_kind_t kind   = arguments->kind;

  if (!arguments->has_now)
  {
    const time_t system_time = time(NULL);

    if (system_time < (time_t)0)
    {
      (void)fputs("error: the system clock cannot be read, give the time with --now\n", stderr);
      return EXIT_CODE_FAILURE;
    }

    now = (int64_t)system_time;
  }

  if (arguments->is_json)
  {
    return run_json(arguments, now, memory);
  }

  if (!read_input("the input", arguments->path, &memory->input, &text, &length))
  {
    return EXIT_CODE_FAILURE;
  }

  if (!allocate_workspace(length, memory))
  {
    return EXIT_CODE_FAILURE;
  }

  if (!load_status_lists(arguments, memory))
  {
    return EXIT_CODE_FAILURE;
  }

  memory->status.now        = now;
  memory->status.clock_skew = arguments->clock_skew;

  if (kind == INPUT_KIND_UNKNOWN)
  {
    kind = detect_kind(text, length, &memory->workspace);
  }

  if (kind == INPUT_KIND_UNKNOWN)
  {
    (void)fputs("error: the input is not a credential or a presentation: it is not a JWS in compact serialization\n", stderr);
    return EXIT_CODE_FAILURE;
  }

  if (!check_presentation_arguments(arguments, kind == INPUT_KIND_PRESENTATION))
  {
    return EXIT_CODE_FAILURE;
  }

  (void)printf(
    "Input: %s, %lu characters%s\n",
    (kind == INPUT_KIND_PRESENTATION) ? "presentation" : "credential",
    (unsigned long)length,
    (arguments->kind == INPUT_KIND_UNKNOWN) ? " (kind decided from the input)" : "");
  print_time("Verified at", now, arguments->has_now ? "given with --now" : "system clock");
  (void)printf("Clock skew allowed, in seconds: %lu\n", (unsigned long)arguments->clock_skew);
  (void)fputc('\n', stdout);

  twdiw_error_t result = TWDIW_ERROR_GENERIC;

  if (kind == INPUT_KIND_PRESENTATION)
  {
    result = verify_presentation(text, length, now, arguments, memory);
  }
  else
  {
    result = verify_credential(text, length, now, arguments->clock_skew, memory);
  }

  if (result != TWDIW_SUCCESS)
  {
    (void)fputs("Nothing is shown from an input that failed verification.\n", stdout);
  }

  print_not_checked(&memory->status);

  return print_result(result, &memory->status) ? EXIT_CODE_VALID : EXIT_CODE_INVALID;
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Verifies the credential or presentation named on the command line.
 *
 * \param[in] argc Number of entries in \p argv.
 * \param[in] argv The command line.
 *
 * \return 0 if the input is valid, 1 if the library refused it or a status list that was given
 *         makes it invalid, 2 if the verification could not be run.
 */
int
main(int argc, char** argv)
{
  arguments_t arguments = { 0 };
  memory_t    memory    = { 0 };

#if defined(_WIN32)
  /* The C library of Windows writes a carriage return before each line feed that goes to a stream
   * opened as text. The JSON document has to reach the caller byte for byte, so standard output is
   * switched to binary. */
  (void)_setmode(_fileno(stdout), _O_BINARY);
#endif

  if (!parse_arguments(argc, argv, &arguments))
  {
    (void)fputs("Run twdiw-verify-cli --help for the options.\n", stderr);
    return EXIT_CODE_FAILURE;
  }

  if (arguments.show_help)
  {
    print_usage();
    return EXIT_CODE_VALID;
  }

  const int exit_code = run(&arguments, &memory);

  release_memory(&memory);

  if (fflush(stdout) != 0)
  {
    return EXIT_CODE_FAILURE;
  }

  return exit_code;
}
