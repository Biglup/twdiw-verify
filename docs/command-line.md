# Command line tool

`twdiw-verify-cli` runs a credential, a presentation or a status list through the library and prints what
it verified. It is for testing, auditing and scripting. It makes no network calls.

## Build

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

## Options

| Option | Meaning |
|--------|---------|
| `--now <seconds>` | The time to verify at, in seconds since the Unix epoch. The default is the system clock. The `Verified at` line says which of the two was used. |
| `--clock-skew <seconds>` | How far the clock that gives the time may be from the clock of the issuer or of the wallet. A credential or a presentation is accepted this many seconds before its validity period starts and this many seconds after it ends. The default is 0, as in the library, and the largest value is 86400, one day. The `Clock skew allowed` line shows the value used. A presentation made on a phone whose clock is a little ahead is `Not yet valid` without it. |
| `--credential`, `--presentation` | Say what the input is. Without either, an input with a `~`, or whose header has the `typ` `vc+sd-jwt`, is a credential, and any other JWS in compact serialization is a presentation. An input that is neither is refused. |
| `--audience <text>`, `--nonce <text>` | The audience and the nonce a presentation must carry. Both are required for a presentation. |
| `--skip-audience-check`, `--skip-nonce-check` | Accept a presentation made for any audience, or with any nonce. Only for a presentation the wallet makes with no request, as it does over NFC. |
| `--status-list <file>` | A status list downloaded from the address a status entry names: the answer of the issuer, or the JWT inside it. Every status entry the list belongs to is checked against it, and a `Status:` line under the entry says whether its bit is set. The option can be given up to 8 times, once for each list. It needs `--status-key`. When several of the lists belong to one entry, all of them are read and the bit is set when any of them has it set. |
| `--status-key <file>` | The key the status lists must be signed with: one JWK, or a key set, which is what the issuer serves at the address the `jku` of a status list header names. The tool takes the key as given. Whether it is to be trusted is for the user to decide. |
| `--status-kid <text>` | The key id of the status list key in a key set. The default is the `kid` of the header of each status list. It is an error when the file given with `--status-key` is a single JWK, which has no key set to look the key id up in. |
| `--json` | Write the result as one line of JSON and nothing else: the document the library gives its language bindings for the same input, see the binding interface in [simple.h](../lib/include/twdiw/simple/simple.h). The exit code stays the same. Status lists are not checked along with a credential then, so `--status-list` is refused. A time before the Unix epoch, written with a minus sign, is handed to the library then, and the document names the error. |
| `--status-check` | The input is a status list, the answer of the issuer or the token, to be checked for one status entry. It needs `--json`, `--status-key`, `--entry-list`, `--entry-index` and `--entry-purpose`, and takes `--status-kid`. The exit code is 0 only when the list was accepted and the bit of the entry is not set. |
| `--entry-list <text>`, `--entry-index <digits>`, `--entry-purpose <text>` | The status entry a status list is checked for with `--status-check`: the address of its list, its index and its purpose. |

## Checking status lists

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

## Exit codes and output safety

| Exit code | Meaning |
|-----------|---------|
| 0 | The input is valid, and no given status list marks a credential revoked or suspended |
| 1 | The library refused the input, or a given status list marks a credential revoked or suspended, or was itself refused |
| 2 | The check could not run: bad arguments, unreadable or empty input, input over 256 KiB, unknown input kind, or an unusable status list or key file |

The exit code is 0 when the input is valid, 1 when the library refused it, or when a status list that was given
says a credential is revoked or suspended or was itself refused, and 2 when the verification could not be
run: bad arguments, a file that cannot be read, an empty input, one larger than 256 KiB, an input that
is neither a credential nor a presentation when its kind was not named, a status list file that holds no status
list, or a status key file the key cannot be taken from. Control characters, invisible
characters and characters that change the direction of text in the content of a credential are printed as
escape sequences such as `\u202E`. The tool does not use the network.

## JSON output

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
