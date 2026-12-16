# twdiw-verify

C library for verifying Taiwan Digital Identity Wallet (數位憑證皮夾) credentials.

**Unofficial.** This library is not affiliated with or endorsed by the Ministry of Digital Affairs.

[繁體中文](README.zh-TW.md)

## Status

Early development. The library verifies a credential and a presentation offline: signatures, validity
periods, holder binding, disclosures, and the audience and nonce of a presentation. Given a status list the
caller downloaded and the key the caller trusts for it, it also verifies the list and reads whether a
credential was revoked or suspended. A command line tool runs a credential or a presentation from a file
through the library, with status lists from files when they are given. A small layer on top takes text and
answers with one JSON document, so that the library is easy to wrap from other languages, see
[For language bindings](#for-language-bindings).

**It does not use the network, so it does not check whether the issuer is trusted, and it checks revocation
and suspension only against a status list the caller supplies.** A successful verification returns the issuer
identifier and the status list entries of each credential. Downloading each status list, obtaining the key it
is signed with and deciding whether that key is to be trusted stay with the caller. See
[What is checked and what is not](#what-is-checked-and-what-is-not).

**It has been run against one credential issued by the ministry sandbox, the status list of that
credential, and one presentation of it made by the wallet app.** On December 16, 2026 the command line tool verified the signed
part of a sandbox credential: issuer signature, validity period and holder binding. On the same day it checked
that credential against its revocation list, downloaded from the address in its status entry, with the key set
downloaded from the address the list names: the list verified, the bit of the credential was not set and the
result was valid. Also on that day it verified a presentation of that credential made by the wallet app on
an iPhone and received by a test verifier: holder signature, binding to the credential, audience, nonce and
two disclosed claims. A revoked credential, a status list with a set bit, a suspension list and a presentation
from the Android app have not been exercised on real data. Every credential, presentation and status list in the tests is synthetic, built
from the layout in [docs/credential-format.md](docs/credential-format.md), which was derived from the
ministry's source code. [docs/testing-with-the-sandbox.md](docs/testing-with-the-sandbox.md) describes the
runs and how to repeat them.

| Component | State |
|-----------|-------|
| Base64url encoding and decoding | Done |
| Base64 decoding with padding | Done |
| GZIP decompression, with the inflate of puff | Done |
| Base58 decoding | Done |
| JSON parsing | Done |
| JWS compact parsing and ES256 verification, P-256 keys from JWK | Done |
| P-256 keys from did:key identifiers | Done |
| P-256 keys from a JWK Set, by key id | Done |
| SD-JWT parsing | Done |
| Issuer signature verification (ES256) | Done |
| Disclosure digest checks | Done |
| Holder key binding | Done |
| Credential verification: issuer signature, validity period, holder binding, disclosures | Done |
| Presentation verification: holder signature, audience, nonce, every credential it carries | Done |
| Status list check: signature, validity period, address, purpose and the bit of a credential | Done |
| Command line tool | Done |
| Revocation and suspension status | Checked offline against a status list and a status list key the caller supplies. The download of both, and trust in the key, are left to the caller. |
| Issuer trust registry | Not checked. The issuer identifier is returned for the caller to look up. |
| Credential schema | Not checked. The schema identifier is returned for the caller to check. |

## Goals

The wallet's reference verifier is a set of Java services. This library aims to provide the same checks as
portable C99 with no heap allocation, so that credentials can be verified on embedded devices and from other
languages through bindings. [What the library needs from the platform](#what-the-library-needs-from-the-platform)
says how far that goes today.

## Building

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DTESTING_ENABLED=ON
cmake --build build
ctest --test-dir build
```

The tests need GoogleTest and a C++17 compiler. The library itself needs a C99 compiler and the headers of a
hosted C library, see [What the library needs from the platform](#what-the-library-needs-from-the-platform).

Add `-DTOOLS_ENABLED=ON` to build the command line tool, `build/tools/twdiw-verify-cli`. It is off by default.
With `-DTESTING_ENABLED=ON` as well, `ctest` also runs the tool on the files in
`tools/twdiw-verify-cli/tests/fixtures`.

### Installing and linking

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cmake --install build --prefix /usr/local
```

This installs the static library as `lib/libtwdiw-verify.a` and the headers under `include/twdiw`, both below
the prefix. With `-DTOOLS_ENABLED=ON` the command line tool is installed as `bin/twdiw-verify-cli`. No CMake
package file and no pkg-config file is installed, so a program names the include path and the archive itself:

```bash
cc -I/usr/local/include app.c /usr/local/lib/libtwdiw-verify.a -o app
```

### What the library needs from the platform

The sources of the library, in `lib/src`, do not allocate, do no input or output and call no function of the
C library. The archive needs more than that, because of the code vendored under `lib/external`: HACL* for the
cryptography and puff, the inflate implementation from the contrib folder of zlib, for the bit string of a
status list:

- **Symbols at link time.** `nm -u libtwdiw-verify.a` lists `malloc`, `calloc`, `free`, `memcpy` and `memset`.
  The three allocation functions are named by the streaming hash functions of `Hacl_Hash_SHA2.c`. The library
  never calls those, so no memory is allocated at run time, but the symbols must resolve when the program is
  linked. They are not needed only when the library is compiled with `-ffunction-sections` and the program is
  linked with `--gc-sections`, so that the linker discards the functions that are not used. `memcpy` and
  `memset` are needed in every case. A compiler with hardening turned on adds symbols of its own, such as
  `__stack_chk_fail` and `__memcpy_chk` with the gcc of Ubuntu, and a build without optimization also names
  `fprintf`, `exit` and `stderr`.
- **`setjmp` and `longjmp`.** puff leaves a compressed stream that is cut short with `longjmp`, so the archive
  also names `_setjmp` and `longjmp`, or `__longjmp_chk` with hardening turned on. Only
  `twdiw_gzip_decompress`, `twdiw_gzip_initialize` and `twdiw_status_list_check` reach that code. A platform
  without `setjmp` and `longjmp` cannot link the status list check as is.
- **Writable static storage, and a call to `twdiw_gzip_initialize` in a program with threads.** puff keeps
  the tables of the fixed deflate codes in about 750 bytes of static storage and builds them the first time a
  block that uses them is inflated. Everything else in the library works on the memory of the caller only. A
  call that fails before the bit string is inflated, or whose bit string has no such block, does not build the
  tables. Two threads that inflate their first such block at the same time write the tables at the same time
  and can leave them wrong for as long as the program runs, after which status lists are refused or, where
  the checksum of the bit string does not catch it, read wrongly. **A program with more than one thread must
  call `twdiw_gzip_initialize` once, from one thread, before any other thread calls `twdiw_gzip_decompress` or
  `twdiw_status_list_check`.** It inflates a small block the library carries, so the tables are built when it
  returns and are only read afterwards. Calling it more than once is harmless. A program with a single thread
  does not need to call it.
- **A hosted C library to build.** The vendored KaRaMeL headers include `stdio.h`, `stdlib.h`, `string.h` and,
  on Linux, `endian.h`. A freestanding build does not work as is.
- **No other copy of HACL\* or of puff.** The archive exports 60 global `Hacl_*` symbols and the symbol `puff`.
  They clash with another copy of HACL* or of puff linked into the same program. zlib itself does not define
  `puff`.
- **Stack.** With a wallet credential, `twdiw_credential_verify` was measured at 5.5 to 7.5 kilobytes of stack
  and `twdiw_presentation_verify` at 6 to 8 kilobytes when the library is built with optimization, and at about
  9 and 9.6 kilobytes when it is built without. Most of it is used by the HACL* code. With a status list of the
  wallet, `twdiw_status_list_check` was measured at 5.3 to 7.5 kilobytes with optimization and at about 8.7
  without: the signature check is its deepest part too, and the decompression, which runs after it, stays
  below it at 2 to 2.7 kilobytes with optimization and 1.3 to 2.1 without. The measurements were
  taken on x86-64 Linux with gcc 11 and clang 14. They are not guarantees: the need changes with the compiler,
  its options and the target, so measure on the target when the stack is tight. The headers give the figure of
  each function. The functions for language bindings need 0.2 to 0.8 kilobytes more than the ones they call.
- **Tested platforms.** Only gcc 11 and clang 14 on x86-64 Linux are tested. MSVC, 32 bit, big endian and
  freestanding targets are untested, although the build files have branches for MSVC.

## Usage

### From C

The library does not allocate. The caller provides a workspace of three arrays, and what a verification
returns points into them. The macros below give sizes that cannot be too small for a credential of up to the
given length. They are upper bounds: a wallet credential needs about 1.4 times its length in text storage and,
with 30 claims, 128 tokens. A workspace that is too small is reported with
`TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE` and is never written past its end.

```c
#include <twdiw/twdiw.h>

#define MAX_CREDENTIAL_LENGTH 8192U

static char                      text[TWDIW_CREDENTIAL_MAX_TEXT_SIZE(MAX_CREDENTIAL_LENGTH)];
static twdiw_json_token_t        tokens[TWDIW_CREDENTIAL_MAX_TOKENS(MAX_CREDENTIAL_LENGTH)];
static twdiw_sd_jwt_disclosure_t disclosures[TWDIW_CREDENTIAL_MAX_DISCLOSURES(MAX_CREDENTIAL_LENGTH)];

twdiw_error_t verify(const char* credential_text, size_t length, int64_t now);

twdiw_error_t
verify(const char* credential_text, size_t length, int64_t now)
{
  twdiw_verify_workspace_t workspace  = { 0 };
  twdiw_credential_t       credential = { 0 };

  workspace.text             = text;
  workspace.text_size        = sizeof(text);
  workspace.tokens           = tokens;
  workspace.tokens_size      = sizeof(tokens) / sizeof(tokens[0]);
  workspace.disclosures      = disclosures;
  workspace.disclosures_size = sizeof(disclosures) / sizeof(disclosures[0]);

  twdiw_error_t result = twdiw_credential_verify(credential_text, length, now, NULL, &workspace, &credential);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  for (size_t i = 0U; i < credential.claim_count; ++i)
  {
    twdiw_sd_jwt_claim_t claim = { 0 };

    result = twdiw_credential_get_claim(&credential, i, &claim);

    if (result != TWDIW_SUCCESS)
    {
      return result;
    }
  }

  return TWDIW_SUCCESS;
}
```

`now` is the current time in seconds since the Unix epoch. The library has no clock. The result points into the
workspace and into `credential_text`, so both must be kept while it is in use.

Inside the loop, `claim.name` and `claim.value` are the name and the JSON value of one disclosed claim. When
the function returns `TWDIW_SUCCESS` there is still work to do with the network: look `credential.issuer` up in
the trust registry and check every entry of `credential.status` against its status list, as shown under
[Checking revocation and suspension](#checking-revocation-and-suspension).

A presentation is verified the same way with `twdiw_presentation_verify`, the `TWDIW_PRESENTATION_MAX_*`
macros, an array of `twdiw_credential_t` for the credentials it carries, and options that hold the audience and
the nonce of the request it answers. [lib/include/twdiw/verify.h](lib/include/twdiw/verify.h) lists every check
in the order it runs and the error code each failure gives.

### Checking revocation and suspension

Each entry of `credential.status` names a status list by its address, the index of the credential in it and
what the list tells: `revocation` or `suspension`. The caller downloads what the issuer serves at that address
and the key the list is signed with, and the library does the rest offline. It verifies the signature of the
list before it reads anything from it, checks its validity period, checks that the list has the address and
the purpose of the entry, decompresses its bit string and reads the bit of the credential.

```c
#include <twdiw/twdiw.h>

#define MAX_STATUS_LIST_LENGTH 4096U

static char               list_text[TWDIW_STATUS_LIST_MAX_TEXT_SIZE(MAX_STATUS_LIST_LENGTH)];
static twdiw_json_token_t list_tokens[TWDIW_STATUS_LIST_MAX_TOKENS(MAX_STATUS_LIST_LENGTH)];
static byte_t             list_bytes[TWDIW_STATUS_LIST_MAX_BYTES_SIZE(MAX_STATUS_LIST_LENGTH)];

bool is_in_good_standing(
  const twdiw_credential_status_t* status,
  const char*                      answer,
  size_t                           answer_length,
  const byte_t*                    status_list_key,
  int64_t                          now);

bool
is_in_good_standing(
  const twdiw_credential_status_t* status,
  const char*                      answer,
  size_t                           answer_length,
  const byte_t*                    status_list_key,
  int64_t                          now)
{
  twdiw_status_list_workspace_t workspace = { 0 };
  twdiw_slice_t                 token     = { 0 };
  bool                          is_set    = true;

  workspace.text        = list_text;
  workspace.text_size   = sizeof(list_text);
  workspace.tokens      = list_tokens;
  workspace.tokens_size = sizeof(list_tokens) / sizeof(list_tokens[0]);
  workspace.bytes       = list_bytes;
  workspace.bytes_size  = sizeof(list_bytes);

  if (answer_length > MAX_STATUS_LIST_LENGTH)
  {
    return false;
  }

  if (twdiw_status_list_get_token(answer, answer_length, list_tokens, workspace.tokens_size, &token) != TWDIW_SUCCESS)
  {
    return false;
  }

  const twdiw_error_t result = twdiw_status_list_check(
    token.text,
    token.length,
    status_list_key,
    TWDIW_ES256_PUBLIC_KEY_SIZE,
    status,
    now,
    NULL,
    &workspace,
    &is_set);

  return (result == TWDIW_SUCCESS) && !is_set;
}
```

`answer` is what the issuer serves at `status->list`: a JSON object whose `statusList` member is the list, a
JWT. `status_list_key` is the P-256 key the list must be signed with, X then Y. The function is called once for
every entry of every credential, and a credential is in good standing only when it returns true for all of
them.

A program that checks status lists from more than one thread must call `twdiw_gzip_initialize` once, from one
thread, before any other thread calls `twdiw_status_list_check` or `twdiw_gzip_decompress`. See
[What the library needs from the platform](#what-the-library-needs-from-the-platform).

The check fails closed. `is_set` is false only when the function returns `TWDIW_SUCCESS` and the bit is 0. Any
other result means the status is not known, and a credential whose status is not known is not to be accepted.

The status list key is not the key of the issuer identifier. The header of a status list names it: `jku` is
the address of a key set, a JSON object with a `keys` array, and `kid` is the key id of the key in it.
`twdiw_jwk_set_get_es256_public_key` reads the key with a given id out of such a set once it is downloaded and
parsed with `twdiw_json_parse`. The library does not decide whether that key is to be trusted. A key fetched
from an address that the list itself names proves nothing on its own, so the caller needs a reason to trust
the address, or a copy of the key obtained some other way.

The bit string may be up to 64 KiB once decompressed, `TWDIW_STATUS_LIST_MAX_SIZE`, four times the 16 KiB the
issuer writes. A list that expands to more is refused before anything is written past that bound, whatever
memory the workspace has. A workspace sized with the macros above is never too small. One that is sized for
the lists of the wallet can be much smaller: about 1.3 times the length of the list in text, 64 tokens, and
the 16 KiB of the bit string plus the few dozen bytes it compresses to.
[lib/include/twdiw/status/status_list.h](lib/include/twdiw/status/status_list.h) lists every check in the order
it runs and the error code each failure gives.

### For language bindings

The functions above hand back structures of pointers into memory the caller manages, which is tedious to wrap
from another language. [lib/include/twdiw/simple/simple.h](lib/include/twdiw/simple/simple.h) is a small layer
on top of them that every binding wraps instead. Its functions take only numbers and pointers to text with a
length, pass no structure and no callback, and answer with one JSON document. Every text is UTF-8 and every
length is a number of bytes, not of characters:

| Function | What it does |
|----------|--------------|
| `twdiw_simple_credential_verify` | Verifies a credential. |
| `twdiw_simple_presentation_verify` | Verifies a presentation and its credentials. Flags skip the audience check or the nonce check. It takes up to 16 credentials. |
| `twdiw_simple_status_list_check` | Checks one status entry against a status list, the answer of the issuer or the token, with the key given as a JWK or as a JWK Set. |
| `twdiw_simple_*_get_work_size`, `twdiw_simple_*_get_json_size` | Give the sizes of the two buffers for an input of a given length. |
| `twdiw_simple_initialize` | Prepares the library for a program with threads. |
| `twdiw_simple_get_version`, `twdiw_simple_get_error_name` | Give the version of the library and the name of a result code. The version comes from [lib/include/twdiw/version.h](lib/include/twdiw/version.h), so it is known however the sources are built. |

**Two buffers.** Each call takes one work buffer and one buffer for the document, both from the caller. Ask
the size functions for their sizes, allocate, call, read the document, release:

```c
size_t  work_size   = twdiw_simple_credential_get_work_size(length);
size_t  json_size   = twdiw_simple_credential_get_json_size(length);
byte_t* work        = malloc(work_size);
char*   json        = malloc(json_size);
size_t  json_length = 0U;

int32_t result = twdiw_simple_credential_verify(text, length, now, 0U, work, work_size, json, json_size, &json_length);
```

The sizes are upper bounds, about 82 bytes of work buffer and 12 bytes of document for each byte of a
credential, so a call that is given them never reports a buffer that is too small. The work buffer is scratch
space: writable memory of at least the size asked for, which nothing else reads or writes during the call. A
block from an allocator is the intended use. It may start at any address, because the library aligns what it
keeps there itself, it needs no initialization, and nothing points into it afterwards. A work buffer that is
smaller than asked for is refused and never written to. A buffer that is too small for the document receives
an empty string, never a document that is cut short.

**One document.** The document is a JSON object on one line with no insignificant white space, whose members
always come in the same order, so two documents can be compared byte for byte. It starts with `valid`, `error`, `error_code` and
`message`. When `valid` is `false` that is all it holds: nothing from an input the library refused is ever
written.

```json
{"valid":false,"error":"TWDIW_ERROR_INVALID_SIGNATURE","error_code":6,"message":"Invalid signature."}
```

When `valid` is `true` the verified data follows. For a credential, shortened and wrapped here:

```json
{"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation.",
 "issuer":"did:key:z2dmzD81...","subject":"did:key:z2dmzD81...","id":"https://issuer.example/api/credential/...",
 "not_before":1767225600,"expires_at":1798761599,"types":["VerifiableCredential","ExampleMemberCredential"],
 "schema":"https://issuer.example/api/schema/ExampleMemberCredential",
 "status":[{"list":"https://issuer.example/api/status-list/ExampleMemberCredential/r0","index":"7","purpose":"revocation"}],
 "holder_public_key":"4267411d...","claims":[{"name":"memberId","value":"A000000001"},{"name":"age","value":30}]}
```

The `claims` array keeps the order of the disclosures in the credential. A claim value is the JSON value of
the disclosure, not wrapped in a string. It is JSON the issuer wrote, and the library copies it and does not
write it again. The only change is that white space outside its strings, which is every space, tab, line feed
and carriage return JSON allows between the parts of a value, is left out. Everything else stays byte for
byte: a number keeps the way it is written, a string keeps its escape sequences and the white space inside
it, and the members of an object keep their order, repeated names included. A value can therefore hold what a
JSON reader does not keep, such as the number `1e999`, which is outside the range of a double, or the same
member name twice, so a binding that needs the value exactly should keep it as text. A value may be nested 32
arrays and objects deep, counted from the value itself. A credential with a deeper one is refused with
`TWDIW_ERROR_UNSUPPORTED`, which keeps every document within 37 levels, a depth the JSON readers in common use
take by default.

A presentation has `holder`, `audience`, `nonce`, `id`, `not_before`, `expires_at`, `holder_public_key` and
`credentials`, an array of objects with the members of a credential from `issuer` on. A status list check has
one more member, `set`. There `valid` tells whether the check itself succeeded, and `set` is `false` only when
it did and the bit is 0: on every failure `set` is `true`, so a caller that reads `set` alone fails closed.

The return value of each function is the `error_code` of the document. As with the functions underneath, a
valid document is not a decision to accept: issuer trust, the schema and the download of status lists and
keys stay with the caller, see [What is checked and what is not](#what-is-checked-and-what-is-not).

**Threads.** A program with more than one thread must call `twdiw_simple_initialize` once, from one thread,
before any other thread calls `twdiw_simple_status_list_check`. After that every function can be called from
several threads at the same time, each call with its own buffers. A program with a single thread needs
nothing.

**Shared test data.** The [testdata](testdata) folder holds input files, a manifest that lists the cases with
their arguments, and the expected document of each case. The unit tests run every case through the C
functions and the tests of the command line tool run them through `--json`. Every language binding must
reproduce the same documents byte for byte, which is what keeps their verdicts identical.
[testdata/README.md](testdata/README.md) describes the format.

### From other languages

Language bindings live in [bindings](bindings), one folder for each language. Each wraps only the layer above
and reproduces the shared test data byte for byte. [bindings/README.md](bindings/README.md) has the rules they
follow.
[bindings/ADDING-A-BINDING.md](bindings/ADDING-A-BINDING.md) is the guide for adding a binding for another language.

| Language | State |
|----------|-------|
| TypeScript and JavaScript | Available in [bindings/typescript](bindings/typescript): the library as WebAssembly, for Node, browsers, Deno and Bun. |
| Python | Available in [bindings/python](bindings/python): the library compiled into an extension module when the package is installed, for Python 3.10 and newer. |
| Rust | Available in [bindings/rust](bindings/rust): the library compiled into the crate when it is built, with no dependency at run time, for Rust 1.85 and newer. |
| Java and Kotlin | Available in [bindings/java](bindings/java): the library compiled into a native library the jar carries, reached through JNI, with no dependency at run time, for Java 11 and newer. |
| Go | Available in [bindings/go](bindings/go): the library compiled into the package by cgo when it is built, with no dependency outside the standard library, for Go 1.21 and newer. |
| C# and .NET | Available in [bindings/dotnet](bindings/dotnet): the library compiled into a native library the package carries, reached through P/Invoke, with no dependency at run time, for .NET 8 and newer. |
| Other languages | Planned. |

### From the command line

```bash
cmake -S . -B build -DTOOLS_ENABLED=ON
cmake --build build

./build/tools/twdiw-verify-cli credential.txt
./build/tools/twdiw-verify-cli presentation.txt --audience "<client_id of the request>" --nonce "<nonce of the request>"
```

The tool reads a credential or a presentation from a file, or from the standard input, and ignores white space
around it. It prints the issuer identifier, the validity period, the status list entries, the holder key and
the disclosed claims, then what it did not check, and ends with `RESULT: VALID` or
`RESULT: INVALID (<reason>)`:

```
$ ./build/tools/twdiw-verify-cli tools/twdiw-verify-cli/tests/fixtures/credential-tampered.txt --now 1781000000
Input: credential, 2520 characters (kind decided from the input)
Verified at: 1781000000 (2026-06-09T10:13:20Z) (given with --now)
Clock skew allowed, in seconds: 0

Nothing is shown from an input that failed verification.

NOT CHECKED: issuer trust, revocation, suspension and the credential schema.
...
RESULT: INVALID (Invalid signature.)
```

| Option | Meaning |
|--------|---------|
| `--now <seconds>` | The time to verify at, in seconds since the Unix epoch. The default is the system clock. The `Verified at` line says which of the two was used. |
| `--clock-skew <seconds>` | How far the clock that gives the time may be from the clock of the issuer or of the wallet. A credential or a presentation is accepted this many seconds before its validity period starts and this many seconds after it ends. The default is 0, as in the library, and the `Clock skew allowed` line shows the value used. A presentation made on a phone whose clock is a little ahead is `Not yet valid` without it. |
| `--credential`, `--presentation` | Say what the input is. Without either, an input with a `~`, or whose header has the `typ` `vc+sd-jwt`, is a credential, and any other JWS in compact serialization is a presentation. An input that is neither is refused. |
| `--audience <text>`, `--nonce <text>` | The audience and the nonce a presentation must carry. Both are required for a presentation. |
| `--skip-audience-check`, `--skip-nonce-check` | Accept a presentation made for any audience, or with any nonce. Only for a presentation the wallet makes with no request, as it does over NFC. |
| `--status-list <file>` | A status list downloaded from the address a status entry names: the answer of the issuer, or the JWT inside it. Every status entry the list belongs to is checked against it, and a `Status:` line under the entry says whether its bit is set. The option can be given up to 8 times, once for each list. It needs `--status-key`. When several of the lists belong to one entry, all of them are read and the bit is set when any of them has it set. |
| `--status-key <file>` | The key the status lists must be signed with: one JWK, or a key set, which is what the issuer serves at the address the `jku` of a status list header names. The tool takes the key as given. Whether it is to be trusted is for the user to decide. |
| `--status-kid <text>` | The key id of the status list key in a key set. The default is the `kid` of the header of each status list. It is an error when the file given with `--status-key` is a single JWK, which has no key set to look the key id up in. |
| `--json` | Write the result as one line of JSON and nothing else: the document the library gives its language bindings for the same input, see [For language bindings](#for-language-bindings). The exit code stays the same. Status lists are not checked along with a credential then, so `--status-list` is refused. A time before the Unix epoch, written with a minus sign, is handed to the library then, and the document names the error. |
| `--status-check` | The input is a status list, the answer of the issuer or the token, to be checked for one status entry. It needs `--json`, `--status-key`, `--entry-list`, `--entry-index` and `--entry-purpose`, and takes `--status-kid`. The exit code is 0 only when the list was accepted and the bit of the entry is not set. |
| `--entry-list <text>`, `--entry-index <digits>`, `--entry-purpose <text>` | The status entry a status list is checked for with `--status-check`: the address of its list, its index and its purpose. |

Without `--status-list` the tool checks no status list and says so. With it, the tool reads the lists from the
files, checks each status entry of each credential against the list that has its address and its purpose, and
makes the result invalid when a bit is set or when a list was refused, so that the status is not known:

```
$ cd tools/twdiw-verify-cli/tests/fixtures
$ ../../../../build/tools/twdiw-verify-cli credential.txt --now 1781000000 \
    --status-list status-list-revocation-set.json --status-list status-list-suspension.txt \
    --status-key status-keys.json
...
  Status entry 1 of 2:
    List URL: https://issuer.example/api/status-list/ExampleMemberCredential/r0
    Index: 7
    Purpose: revocation
    Status: bit 1, SET in status list 1
  Status entry 2 of 2:
    List URL: https://issuer.example/api/status-list/ExampleMemberCredential/s0
    Index: 7
    Purpose: suspension
    Status: bit 0, not set in status list 2
...
NOT CHECKED: issuer trust, the origin of the status list key and the credential schema.
...
RESULT: INVALID (Revoked: the bit of a revocation entry is set in its status list.)
```

A status entry that none of the given lists belongs to is reported as `NOT CHECKED` and is counted in the
notice at the end. It does not make the result invalid.

When more than one of the given lists belongs to a status entry, the tool reads all of them, whatever their
order, and says so in a `Status lists:` line under the entry. The bit of the entry is set when any of them has
it set, so an older list in which the bit is clear does not hide a newer one in which it is set.

The exit code is 0 when the input is valid, 1 when the library refused it, or when a status list that was given
says a credential is revoked or suspended or was itself refused, and 2 when the verification could not be
run: bad arguments, a file that cannot be read, an empty input, one larger than 256 KiB, an input that
is neither a credential nor a presentation when its kind was not named, a status list file that holds no status
list, or a status key file the key cannot be taken from. Control characters, invisible
characters and characters that change the direction of text in the content of a credential are printed as
escape sequences such as `\u202E`. The tool does not use the network.

With `--json` the tool writes the document of the library instead of the report:

```
$ cd testdata
$ ../build/tools/twdiw-verify-cli --json inputs/credential-tampered.txt --now 1781000000
{"valid":false,"error":"TWDIW_ERROR_INVALID_SIGNATURE","error_code":6,"message":"Invalid signature."}
$ ../build/tools/twdiw-verify-cli --json --status-check inputs/status-list-revocation.json \
    --status-key inputs/status-keys.json --now 1781000000 --entry-index 7 --entry-purpose revocation \
    --entry-list https://issuer.example/api/status-list/ExampleMemberCredential/r0
{"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation.","set":false}
```

## Examples

[examples](examples) has a small verifier service for the Python binding and one for the TypeScript binding.
It shows a link and a QR code, receives the presentation a wallet sends in answer, verifies it with the
binding and stores the result in a SQLite database. Each is a few files, and both follow one description,
[examples/SPEC.md](examples/SPEC.md). A mock wallet in [e2e](e2e) runs every example through the same
scenarios, and the document an example stores is compared byte for byte with the one the command line tool
writes for the same presentation.

**The examples are demonstrations, not services to deploy.** They are not hardened, are not registered with
any trust registry, check neither issuer trust nor revocation, and must not be exposed to the Internet as they
are. They have been run with the mock wallet only, not with a real wallet.
[examples/README.md](examples/README.md) says how to run them.

## What is checked and what is not

Checked, offline, for a credential:

- The text is an SD-JWT in the form the wallet uses: a JWT and its disclosures.
- The issuer identifier `iss` is a `did:key` that carries a P-256 key, and the ES256 signature is valid under
  that key. The key is taken from the identifier only. The `jku` and `kid` of the header are not read and no
  key is ever downloaded.
- The header has the `typ` `vc+sd-jwt`.
- Every disclosure has its digest in the `_sd` array the issuer signed, so every disclosed claim is one the
  issuer made.
- The time given by the caller is inside the validity period `nbf` to `exp`.
- The holder identifier `sub` and `cnf.jwk` carry the same P-256 key.
- `vc.type`, `vc.credentialStatus` and, when present, `vc.credentialSchema` are well formed.

Checked, offline, for a presentation:

- The ES256 signature is valid under the key of the holder identifier `sub`, and `iss` carries the same key.
- The header has the `typ` `JWT`, and the time given by the caller is inside the validity period.
- Every credential it carries passes the checks above and is bound to the key that signed the presentation.
- `aud` and `nonce` are the audience and the nonce the caller expects, unless the caller turns those checks
  off.

Checked, offline, for a status list the caller downloaded, with the status list key the caller supplies:

- The ES256 signature is valid under that key. Nothing is read from the list before the signature is verified.
- The header has the `typ` `JWT`, and the time given by the caller is inside the validity period `nbf` to `exp`
  of the list.
- The list names the address of the status entry as its own identifier, `jti`, and tells the purpose of the
  entry: a revocation list is not accepted for a suspension entry, nor a list for the entry of another list.
- `vc.type` holds `StatusList2021Credential`.
- `encodedList` is base64 with padding of a GZIP file with a single member, whose checksum and size match, and
  it decompresses to no more than 64 KiB.
- The index of the entry is inside the bit string. The bit at the index is then read, most significant bit
  first, and reported.

Not checked. Each of these needs the network and is left to the caller:

- **Issuer trust.** The key that verifies a credential comes from the credential itself, so anyone can make a
  credential that verifies. The caller must look the issuer identifier up in the wallet's trust registry and
  accept it only when its status is 1.
- **The download of status lists and of their key.** The caller must download every status list a credential
  names and hand it to `twdiw_status_list_check`, for every status entry. A credential is to be refused when any
  bit is set and when any check fails.
- **Trust in the status list key.** The list is verified with the key the caller supplies. The library does not
  read the `jku` and `kid` of the list and does not tell whether the key belongs to the issuer.
- **Whether a status list is the newest one.** A list is accepted until its validity period, one day at the
  issuer, ends. A list downloaded before a credential was revoked still verifies during that time.
- **The credential schema.** The disclosed claims are not compared with the schema of the credential type.
- **Nonce reuse.** The library keeps no record of the nonces it has seen. The caller must issue a new nonce
  for every request and accept it once.

A successful verification therefore means that the input is authentic and well formed. It does not mean that
it is to be accepted.

Not required. The ministry's verifier refuses a credential without a `nonce` claim, without `jku` and `kid` in
its header, or without `vc.credentialSchema`. This library accepts it, because none of them takes part in the
checks done here. For the same reason it accepts a status list without `iss`, `sub` or `nonce`, and without
`jku` and `kid` in its header, which the ministry's verifier refuses.

The ministry's readers take an `encodedList` that does not decode to GZIP data as the bit string itself. This
library refuses it, because the issuer always compresses the bit string.

Selective disclosure is supported only where the wallet issuer puts it: in the `_sd` array of
`vc.credentialSubject`. Array element disclosures, disclosures inside a disclosed value and a key binding JWT after
the disclosures are refused as unsupported.

## How the code is checked

| Check | Tool | Command |
|-------|------|---------|
| Unit tests | GoogleTest | `ctest --test-dir build` |
| Memory errors and undefined behaviour | AddressSanitizer, UBSan | `-DSANITIZERS_ENABLED=ON` |
| Memory leaks | Valgrind | `valgrind ./build/lib/twdiw-verify-tests` |
| Coding standard | cppcheck with MISRA C:2012 | see [MISRA.md](MISRA.md) |
| Static analysis | cppcheck, clang-tidy | `-DCLANG_TIDY_ENABLED=ON` |
| Fuzzing | libFuzzer | `-DCMAKE_BUILD_TYPE=Fuzz` |
| Bounded proofs | CBMC | `./scripts/run-cbmc.sh` |

### What the proofs cover

The harnesses in `proofs/cbmc` are bounded model checking proofs. Each one states its bounds, and holds for
every input within them:

- `base64url_decode_harness.c`: the decoder is free of out of bounds access, overflow and undefined shifts for
  all inputs of up to 9 characters and all output buffer sizes up to 8 bytes, and reports the correct length.
- `base64url_round_trip_harness.c`: decoding inverts encoding for all byte strings of up to 6 bytes.
- `base64_decode_harness.c`: the decoder of base64 with padding is free of the same errors for all inputs of up
  to 13 characters and all output buffer sizes up to 10 bytes. Accepted input is a whole number of groups of four
  characters, and the decoded length fits the buffer and is at most two less than the largest length the input
  can decode to.
- `gzip_decompress_harness.c`: the reader of the GZIP container is free of the same errors for all inputs of up
  to 64 bytes and all output buffer sizes up to 8 bytes, with every combination of flags and optional fields.
  The inflate itself is not part of the proof: a stand-in gives every outcome an inflate that keeps to its
  contract can have. The range handed to the inflate is not empty and lies inside the input, before the
  trailer, and the length reported on success fits the buffer.
- `base58_decode_harness.c`: the base58 decoder is free of the same errors for all inputs of up to 24 characters and
  all output buffer sizes up to 24 bytes. A decoded result fits the buffer and has no more bytes than the input has
  characters.
- `json_parse_harness.c`: the JSON parser is free of out of bounds access, overflow and undefined shifts for all
  texts of up to 8 characters and all token arrays of up to 3 tokens. When it accepts a text, every token lies
  inside the text and links only to tokens of the document. When it rejects one, the document holds no tokens.
- `json_object_get_harness.c`: the object lookup, the array lookup, the string comparison and the string copy are
  free of the same errors for all documents of up to 5 tokens over a text of up to 12 characters, with names of up
  to 4 characters and output buffers of up to 6 characters. The tokens are arbitrary, so the proof covers documents
  the parser would never produce, with offsets, lengths and links that point anywhere. A value that is found is a
  token of the document, and a copied string fits the buffer and ends with a terminator.
- `jws_parse_harness.c`: the splitting of a JWS is free of the same errors for all tokens of up to 10 characters.
  When it accepts a token, the three parts are not empty, lie inside the token and cover it completely. When it
  rejects one, the view holds nothing. Decoding the header and the payload into buffers of up to 6 bytes is free of
  the same errors, and a decoded part fits the buffer and ends with a terminator.
- `sd_jwt_parse_harness.c`: the splitting of an SD-JWT credential is free of the same errors for all texts of up to
  11 characters and disclosure arrays of up to 3 entries. When it accepts a text, the token and the disclosures are
  not empty, lie inside the text one after the other and cover it except for an optional final tilde. When it
  rejects one, the view holds nothing. The check of the disclosures against the payload is not part of the proof.

They are not proofs for inputs of unbounded length.

### Contributing checks

CI checks the format with clang-format 15, and another version may format a line differently, so use the same
one: `CLANG_FORMAT=/usr/bin/clang-format-15 ./scripts/run-clang-format.sh`. Without `CLANG_FORMAT` the script
runs `/usr/bin/clang-format`, whatever version that is. The script formats the sources in place and then
fails when `git diff` shows any change, so run it on a tree with no uncommitted changes: it reports those as
differences too. `.githooks/pre-commit` checks the staged files before each commit and changes nothing. It is
not active until it is enabled with `git config core.hooksPath .githooks`, and it always runs
`/usr/bin/clang-format`.

## License

Apache License 2.0. See [LICENSE](LICENSE).
