# twdiw-verify

C library for verifying Taiwan Digital Identity Wallet (數位憑證皮夾) credentials.

**Unofficial.** This library is not affiliated with or endorsed by the Ministry of Digital Affairs.

[繁體中文](README.zh-TW.md)

## Status

Early development. The library verifies a credential and a presentation offline: signatures, validity
periods, holder binding, disclosures, and the audience and nonce of a presentation. A command line tool runs a
credential or a presentation from a file through the library.

**It does not check whether the issuer is trusted, or whether a credential was revoked or suspended.** Those
checks need the network. A successful verification returns the issuer identifier and the status list entries
of each credential so the caller can do them. See [What is checked and what is not](#what-is-checked-and-what-is-not).

**It has been run against one credential issued by the ministry sandbox, and against no real presentation.**
On December 16, 2026 the command line tool verified the signed part of a sandbox credential: issuer signature,
validity period and holder binding. Presentations and disclosures have not been exercised on real data. Every
credential and presentation in the tests is synthetic, built from the layout in
[docs/credential-format.md](docs/credential-format.md), which was derived from the ministry's source code.
[docs/testing-with-the-sandbox.md](docs/testing-with-the-sandbox.md) describes the run and how to repeat it.

| Component | State |
|-----------|-------|
| Base64url encoding and decoding | Done |
| Base58 decoding | Done |
| JSON parsing | Done |
| JWS compact parsing and ES256 verification, P-256 keys from JWK | Done |
| P-256 keys from did:key identifiers | Done |
| SD-JWT parsing | Done |
| Issuer signature verification (ES256) | Done |
| Disclosure digest checks | Done |
| Holder key binding | Done |
| Credential verification: issuer signature, validity period, holder binding, disclosures | Done |
| Presentation verification: holder signature, audience, nonce, every credential it carries | Done |
| Command line tool | Done |
| Revocation and suspension status | Not checked. The status list entries are returned for the caller to check. |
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
C library. The archive needs more than that, mostly because of the HACL* code vendored under `lib/external`:

- **Symbols at link time.** `nm -u libtwdiw-verify.a` lists `malloc`, `calloc`, `free`, `memcpy` and `memset`.
  The three allocation functions are named by the streaming hash functions of `Hacl_Hash_SHA2.c`. The library
  never calls those, so no memory is allocated at run time, but the symbols must resolve when the program is
  linked. They are not needed only when the library is compiled with `-ffunction-sections` and the program is
  linked with `--gc-sections`, so that the linker discards the functions that are not used. `memcpy` and
  `memset` are needed in every case. A compiler with hardening turned on adds symbols of its own, such as
  `__stack_chk_fail` and `__memcpy_chk` with the gcc of Ubuntu, and a build without optimization also names
  `fprintf`, `exit` and `stderr`.
- **A hosted C library to build.** The vendored KaRaMeL headers include `stdio.h`, `stdlib.h`, `string.h` and,
  on Linux, `endian.h`. A freestanding build does not work as is.
- **No other copy of HACL\*.** The archive exports 60 global `Hacl_*` symbols. They clash with another copy of
  HACL* linked into the same program.
- **Stack.** With a wallet credential, `twdiw_credential_verify` was measured at 5.5 to 7.5 kilobytes of stack
  and `twdiw_presentation_verify` at 6 to 8 kilobytes when the library is built with optimization, and at about
  9 and 9.6 kilobytes when it is built without. Most of it is used by the HACL* code. The measurements were
  taken on x86-64 Linux with gcc 11 and clang 14. They are not guarantees: the need changes with the compiler,
  its options and the target, so measure on the target when the stack is tight. The headers give the figure of
  each function.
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
the trust registry and check every entry of `credential.status` against its status list.

A presentation is verified the same way with `twdiw_presentation_verify`, the `TWDIW_PRESENTATION_MAX_*`
macros, an array of `twdiw_credential_t` for the credentials it carries, and options that hold the audience and
the nonce of the request it answers. [lib/include/twdiw/verify.h](lib/include/twdiw/verify.h) lists every check
in the order it runs and the error code each failure gives.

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

The exit code is 0 when the input is valid, 1 when the library refused it and 2 when the verification could not
be run: bad arguments, a file that cannot be read, an empty input, one larger than 256 KiB, or an input that
is neither a credential nor a presentation when its kind was not named. Control characters, invisible
characters and characters that change the direction of text in the content of a credential are printed as
escape sequences such as `\u202E`. The tool does not use the network.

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

Not checked. Each of these needs the network and is left to the caller:

- **Issuer trust.** The key that verifies a credential comes from the credential itself, so anyone can make a
  credential that verifies. The caller must look the issuer identifier up in the wallet's trust registry and
  accept it only when its status is 1.
- **Revocation and suspension.** The caller must download every status list a credential names, verify it and
  read the bit at the credential's index.
- **The credential schema.** The disclosed claims are not compared with the schema of the credential type.
- **Nonce reuse.** The library keeps no record of the nonces it has seen. The caller must issue a new nonce
  for every request and accept it once.

A successful verification therefore means that the input is authentic and well formed. It does not mean that
it is to be accepted.

Not required. The ministry's verifier refuses a credential without a `nonce` claim, without `jku` and `kid` in
its header, or without `vc.credentialSchema`. This library accepts it, because none of them takes part in the
checks done here.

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
