# Shared test data

The cases in this folder are the ones every language binding of the library is tested with. A binding wraps
the functions of `twdiw/simple/simple.h`, which answer with a JSON document, and **must reproduce the expected
output of every case byte for byte**. That is what makes a credential that is accepted from C accepted from
every other language, and one that is refused refused everywhere, with the same result code.

Everything here is synthetic and signed with test-only keys that are published in
`scripts/generate-test-credentials.py`. None of it was issued by a ministry system.

## Layout

| Path | Content |
|------|---------|
| `manifest.json` | The list of cases. |
| `inputs/` | The credentials, presentations, status lists and keys the cases read. |
| `expected/` | The expected output of each case: the JSON document the library writes for it. |

Every file in `inputs/` and `expected/` is UTF-8 and holds one value on one line, followed by a single line
feed. The line feed is not part of the value: drop it before giving an input to the library, and before
comparing an expected output with the document the library wrote, or append one to that document.

## The document

An expected output is the JSON document `twdiw/simple/simple.h` describes. What a binding has to know to
reproduce and to read it:

- **One line, no insignificant white space.** A document has no space, tab, line feed or carriage return
  outside a string, and no line feed or carriage return at all. Its members always come in the same order.
- **Claim values are the issuer's JSON.** The `value` of an object of `claims` is copied from the disclosure,
  not written again. The only change is that white space outside its strings is left out: every space, tab,
  line feed and carriage return JSON allows between the parts of a value. Everything else is kept byte for
  byte. A number keeps its digits, sign, fraction and exponent as written, a string keeps its escape sequences
  and the white space inside it, and the members of an object keep their order, repeated names included.
- **A claim value may not survive a JSON reader.** It can hold a number outside the range of a double, such as
  `1e999`, an integer with more digits than a 64 bit number has, or an object with the same member name twice.
  A binding that needs the value exactly as the issuer wrote it should keep it as text and not as what the
  JSON reader of its language makes of it. The case `credential_claim_white_space` has such values.
- **The `claims` array keeps the order of the disclosures** in the credential.
- **Nesting is limited.** The value of a claim may be nested `TWDIW_SIMPLE_MAX_CLAIM_DEPTH` arrays and objects
  deep, which is 32. The count starts at the value itself: a string, a number or a literal has depth 0 and
  `[]` has depth 1. A credential with a deeper value is refused with `TWDIW_ERROR_UNSUPPORTED`, on its own and
  in a presentation. A document has 3 arrays and objects around a claim value of a credential and 5 around one
  of a presentation, so no document is nested deeper than 37, which the JSON readers in common use take with
  their default settings.

## Texts, lengths and numbers

- **Every length is a number of UTF-8 bytes**, not of characters and not of UTF-16 units. The library takes
  each text as a pointer and a length. A binding must encode a string of its language as UTF-8 and give the
  number of bytes of the result. The cases with `outside_ascii` in their name have an audience and a nonce for
  which the numbers differ, and the cases with `normalization_form` show that texts are compared byte for
  byte, with no normalization.
- **`now` is a signed 64 bit number.** Some cases have a time of 2^32 or more, which a binding that keeps the
  time in 32 bits gets wrong, and some have the time -1, which the library refuses with
  `TWDIW_ERROR_INVALID_ARGUMENT`. No time in the manifest is beyond 2^53, so a JSON reader that keeps numbers
  as doubles reads the manifest exactly. An expected output can hold a larger number: compare it as text.
- **`clock_skew` is a number from 0 to 86400**, which is `TWDIW_MAX_CLOCK_SKEW`, one day, and some cases have
  the largest one. The library refuses a larger clock skew with `TWDIW_ERROR_INVALID_ARGUMENT`, and a binding
  refuses it as misuse before calling the library, so no case has one. The cases with `clock_skew` in their
  name give another result when the clock skew is left at zero.

## The manifest

`manifest.json` is one object whose `cases` member is an array. Every case has the same members:

| Member | Type | Meaning |
|--------|------|---------|
| `name` | string | The name of the case. It is unique. |
| `operation` | string | `credential`, `presentation` or `status_list`: the function to call, see below. |
| `input` | string | The file that holds the credential, the presentation or the status list. |
| `now` | number | The current time, in seconds since the Unix epoch. |
| `clock_skew` | number | The clock skew, in seconds. |
| `audience` | string or null | For a presentation, the expected audience. It is null when the check is skipped. |
| `nonce` | string or null | For a presentation, the expected nonce. It is null when the check is skipped. |
| `skip_audience_check` | boolean | For a presentation, whether `TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK` is set. |
| `skip_nonce_check` | boolean | For a presentation, whether `TWDIW_SIMPLE_SKIP_NONCE_CHECK` is set. |
| `key` | string or null | For a status list, the file that holds the key: one JWK or a JWK Set. |
| `key_id` | string or null | For a status list, the key id. Null means no key id is given, which is a NULL pointer. |
| `status_list` | string or null | For a status list, the address of the list in the status entry. |
| `status_index` | string or null | For a status list, the index of the status entry. |
| `status_purpose` | string or null | For a status list, the purpose of the status entry. |
| `result` | string | The name of the result code the case was built for. The expected output holds the same name in `error`. |
| `expected` | string | The file that holds the expected output. |

File names are relative to this folder. A member that does not apply to the operation of a case is null, or
false for the two flags.

| Operation | Function | Arguments from the case |
|-----------|----------|-------------------------|
| `credential` | `twdiw_simple_credential_verify` | `input`, `now`, `clock_skew` |
| `presentation` | `twdiw_simple_presentation_verify` | `input`, `audience`, `nonce`, the two flags, `now`, `clock_skew` |
| `status_list` | `twdiw_simple_status_list_check` | `input`, `key`, `key_id`, `status_list`, `status_index`, `status_purpose`, `now`, `clock_skew` |

The buffers are the ones the library asks for: the work buffer has the size the matching `get_work_size`
function gives for the input, and the JSON buffer the size the matching `get_json_size` function gives. With
those sizes no case reports a buffer that is too small.

## Where the files come from

The inputs and the manifest are written by the script that generates the fixtures of the unit tests. Signatures
are deterministic, so running it again gives the same files:

```bash
./scripts/generate-test-credentials.py lib/tests/fixtures/credentials.h tools/twdiw-verify-cli/tests/fixtures testdata
```

The expected outputs are written by the library itself, through the command line tool and its `--json` option:

```bash
./scripts/update-testdata-expected.sh
```

That script stops when the document of a case does not hold the result the manifest names for it, so an
expected output cannot silently say something else than the case was built for. The expected outputs are
committed: run the script only when the cases or the document change, and review the differences before
committing them.

## What checks the files

- The unit tests of the library run every case through the C functions and compare the documents with the
  expected outputs.
- The tests of the command line tool run every case through `twdiw-verify-cli --json` and compare its output
  with the same files.
