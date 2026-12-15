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
 * \brief Exit code when every check the library does has passed.
 */
#define EXIT_CODE_VALID 0

/**
 * \brief Exit code when the library refused the input.
 */
#define EXIT_CODE_INVALID 1

/**
 * \brief Exit code when the tool could not run the verification: bad arguments, an input that
 *        cannot be read, an input that is neither a credential nor a presentation or not
 *        enough memory.
 */
#define EXIT_CODE_FAILURE 2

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
  INPUT_KIND_PRESENTATION = 2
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
 * \brief Everything the tool allocates for one run.
 */
typedef struct
{
    /**
     * \brief The input as read, with its white space.
     */
    char* input;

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
    "                          is 0.\n"
    "  --audience <text>       The audience a presentation must be made for: the client_id of the\n"
    "                          request it answers.\n"
    "  --nonce <text>          The nonce a presentation must carry: the nonce of that request.\n"
    "  --skip-audience-check   Accept a presentation made for any audience.\n"
    "  --skip-nonce-check      Accept a presentation with any nonce.\n"
    "  --help                  Show this text.\n"
    "\n"
    "A presentation needs --audience and --nonce, unless the matching skip option is given.\n"
    "\n"
    "The last line of the output is 'RESULT: VALID' or 'RESULT: INVALID (<reason>)'.\n"
    "Exit code: 0 valid, 1 invalid, 2 the verification could not be run.\n"
    "\n"
    "Text taken from the input is written with its control characters and its invisible\n"
    "characters as escape sequences, such as \\u001B.\n"
    "\n"
    "Issuer trust, revocation, suspension and the credential schema are NOT checked. They need\n"
    "the network, which this tool does not use.\n",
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
 * \return true if \p text is one or more digits and the number fits an unsigned 32 bit value,
 *         which is what the library takes.
 */
static bool
parse_clock_skew(const char* text, uint32_t* seconds)
{
  int64_t value = 0;

  *seconds = 0U;

  if (!parse_time(text, &value) || (value > (int64_t)UINT32_MAX))
  {
    return false;
  }

  *seconds = (uint32_t)value;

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

      arguments->kind = INPUT_KIND_CREDENTIAL;
    }
    else if (strcmp(argument, "--presentation") == 0)
    {
      if (arguments->kind == INPUT_KIND_CREDENTIAL)
      {
        (void)fputs("error: --credential and --presentation cannot be used together\n", stderr);
        return false;
      }

      arguments->kind = INPUT_KIND_PRESENTATION;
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
      (strcmp(argument, "--nonce") == 0))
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
      else if (strcmp(argument, "--clock-skew") == 0)
      {
        if (!parse_clock_skew(argv[i], &arguments->clock_skew))
        {
          (void)fputs("error: --clock-skew needs a number of seconds from 0 to 4294967295, written with digits only\n", stderr);
          return false;
        }
      }
      else if (parse_time(argv[i], &arguments->now))
      {
        arguments->has_now = true;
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
 * \brief Reads the whole input into memory.
 *
 * A problem is reported on the standard error stream.
 *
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
read_input(const char* path, char** input, const char** text, size_t* length)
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
      (void)fputs("error: the input file cannot be opened\n", stderr);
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
      (void)fputs("error: the input cannot be read\n", stderr);
      is_ok = false;
    }
    else if (size > (size_t)MAX_INPUT_SIZE)
    {
      (void)fputs("error: the input is larger than 256 KiB\n", stderr);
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
        (void)fputs("error: the input is empty\n", stderr);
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
  free(memory->workspace.text);
  free(memory->workspace.tokens);
  free(memory->workspace.disclosures);
  free(memory->credentials);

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
 * \brief Writes what a verified credential says.
 *
 * A claim is written as its name and its value, both as the JSON text of its disclosure.
 *
 * \param[in] credential The credential.
 */
static void
print_credential(const twdiw_credential_t* credential)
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
 */
static void
print_presentation(const twdiw_presentation_t* presentation, const arguments_t* arguments)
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
    print_credential(&presentation->credentials[i]);
  }
}

/**
 * \brief Writes what neither the tool nor the library checks, and how to check it by hand.
 */
static void
print_not_checked(void)
{
  (void)fputs(
    "\n"
    "NOT CHECKED: issuer trust, revocation, suspension and the credential schema.\n"
    "This tool and the library do not use the network. A valid result means the input is\n"
    "authentic and well formed. It does not mean it is to be accepted. To finish the checks:\n"
    "  - Issuer trust: look each issuer DID up in the trust registry with an HTTP GET of\n"
    "      <registry URL>/<issuer DID>\n"
    "    where the registry URL ends in /api/did/. The wallet uses\n"
    "      <registry host>/api/did/<issuer DID>\n"
    "    Accept the issuer only when data.status of the answer is 1 (0 not yet on chain,\n"
    "    1 effective, 2 revoked, 3 failed qualification).\n"
    "  - Revocation and suspension: download the list of each status entry, verify it and\n"
    "    read the bit at the index of the entry. A bit of 1 means revoked or suspended.\n"
    "  - Schema: download the schema and check the disclosed claims against it.\n"
    "\n",
    stdout);
}

/**
 * \brief Writes the last line of the output.
 *
 * \param[in] result What the library returned.
 */
static void
print_result(const twdiw_error_t result)
{
  if (result == TWDIW_SUCCESS)
  {
    (void)fputs("RESULT: VALID\n", stdout);
  }
  else
  {
    (void)printf("RESULT: INVALID (%s)\n", twdiw_error_to_string(result));
  }
}

/**
 * \brief Verifies a credential and writes what it says.
 *
 * \param[in] text The credential.
 * \param[in] length Number of characters in \p text.
 * \param[in] now The time to verify at.
 * \param[in] clock_skew Number of seconds the validity period is widened by on both sides.
 * \param[in] memory The workspace.
 *
 * \return What the library returned.
 */
static twdiw_error_t
verify_credential(const char* text, const size_t length, const int64_t now, const uint32_t clock_skew, const memory_t* memory)
{
  twdiw_credential_options_t options    = { 0 };
  twdiw_credential_t         credential = { 0 };

  options.clock_skew = clock_skew;

  const twdiw_error_t result = twdiw_credential_verify(text, length, now, &options, &memory->workspace, &credential);

  if (result == TWDIW_SUCCESS)
  {
    (void)fputs("Credential\n", stdout);
    print_credential(&credential);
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
 * \param[in] memory The workspace and the credential array.
 *
 * \return What the library returned.
 */
static twdiw_error_t
verify_presentation(
  const char*        text,
  const size_t       length,
  const int64_t      now,
  const arguments_t* arguments,
  const memory_t*    memory)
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
    print_presentation(&presentation, arguments);
  }

  return result;
}

/**
 * \brief Reads the input, verifies it and writes the report.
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

  if (!read_input(arguments->path, &memory->input, &text, &length))
  {
    return EXIT_CODE_FAILURE;
  }

  if (!allocate_workspace(length, memory))
  {
    return EXIT_CODE_FAILURE;
  }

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

  print_not_checked();
  print_result(result);

  return (result == TWDIW_SUCCESS) ? EXIT_CODE_VALID : EXIT_CODE_INVALID;
}

/* DEFINITIONS ***************************************************************/

/**
 * \brief Verifies the credential or presentation named on the command line.
 *
 * \param[in] argc Number of entries in \p argv.
 * \param[in] argv The command line.
 *
 * \return 0 if the input is valid, 1 if the library refused it, 2 if the verification could
 *         not be run.
 */
int
main(int argc, char** argv)
{
  arguments_t arguments = { 0 };
  memory_t    memory    = { 0 };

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
