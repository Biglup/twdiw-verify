# twdiw-verify for Go

Go binding of [twdiw-verify](../../README.en.md), the C library for verifying Taiwan Digital Identity Wallet
(數位憑證皮夾) credentials. It carries the C library compiled in, so a credential that is accepted from C is
accepted here, and one that is refused is refused with the same result code.

- One package, `twdiwverify`, with no dependency outside the standard library.
- The C sources are compiled by cgo when the package is built. That needs Go and a C compiler and nothing
  else: no CMake and no library installed beforehand.
- Offline. The binding never opens a connection: status lists and keys are downloaded by the caller.
- A check that fails is a result, never an error.
- The functions can be called from several goroutines at once, and the options and the results can be shared
  between goroutines that do not change them.
- All cgo and all unsafe code is in one internal package, the one that calls the C library.

## Requirements

Go 1.21 or newer, with cgo enabled, and a C compiler that the go tool finds, such as gcc or clang. See
[Platforms](#platforms) for what cgo means for a build.

Go 1.21 is the first release that enforces the `go` line of a module, which is what lets the module state a
minimum at all, and the first with the stricter of the two checks of cgo the tests run with. The versions the
tests are meant for are Go 1.21 and Go 1.27, on x86-64 Linux, and Go 1.27 also on arm64 Linux, arm64 and
x86-64 macOS and x86-64 Windows. See [Tests](#tests) for what was run.

## Getting it

The module is the repository: its `go.mod` is at the root, because the C sources the package compiles are in
[lib](../../lib) and a module has to hold everything it builds. The package is in this folder, so its import
path ends in `go`, and it is imported under its own name:

```go
import twdiwverify "github.com/Biglup/twdiw-verify/bindings/go"
```

Each version is a tag `v<version>` of the repository, which the release workflow also asks the Go module proxy
to fetch, so it is on proxy.golang.org and pkg.go.dev:

```bash
go get github.com/Biglup/twdiw-verify/bindings/go@latest
```

To try a change that is not in a release yet, name a branch or a commit hash, which the go tool resolves to a
pseudo-version:

```bash
go get github.com/Biglup/twdiw-verify/bindings/go@main
```

The module can also be used from a checkout of the repository, with a `replace` line in the `go.mod` of the
program that uses it:

```
require github.com/Biglup/twdiw-verify v0.0.0

replace github.com/Biglup/twdiw-verify => ../twdiw-verify
```

Either way the go tool gets the whole repository, about 4.5 MB of files, and compiles the C sources where
they are. No copy of them is kept in this folder: the internal package has one small C file for each source of
the library, which includes that source by its path in the repository. The sources are compiled one by one,
as [lib/CMakeLists.txt](../../lib/CMakeLists.txt) compiles them, as C99 without extensions.

**Vendoring is not supported.** `go mod vendor` copies the folders of the packages a program imports and
nothing else of a module, so the `vendor` folder gets the small C files of the internal package and not the
[lib](../../lib) folder they include, and `go build -mod=vendor` then fails at the first `#include`. Build
from the module cache, which is what the go tool does unless it is told otherwise and which holds the whole
module, or point a `replace` line at a checkout as above.

cgo compiles C with `-g -O2` unless `CGO_CFLAGS` says otherwise, so the library is optimized in every build,
also under `go test`.

The tests run from the root of the repository or from this folder:

```bash
go test ./...
```

## Usage

Every function is synchronous. The first call prepares the C library, see [Concurrency](#concurrency).

Every text a function takes, which is the credential, the presentation, the status list, the key and the
members of a status entry, is a `[]byte`. Each function has a twin whose name ends in `String` and which takes
a `string` in its place, see [Time and text](#time-and-text). The time, the clock skew, the input limit and
what a presentation is checked against are set in the options of the call, whose zero value means the
defaults. The options are passed by pointer, and for a credential and a status list the pointer may be nil.

Each example below is a complete function. Its inputs are samples of the
[shared test data](../../testdata/README.md), read by a path from this folder, and its `Now` is a time those
samples are valid at. A service sets the current time instead, or leaves `Now` out. The examples of the
package documentation, which `go test` runs, do the same things, see [Tests](#tests).

### A credential

```go
package main

import (
	"bytes"
	"fmt"
	"os"

	twdiwverify "github.com/Biglup/twdiw-verify/bindings/go"
)

func main() {
	file, err := os.ReadFile("../../testdata/inputs/credential.txt")

	if err != nil {
		panic(err)
	}

	options := &twdiwverify.CredentialOptions{Now: twdiwverify.At(1781000000)}
	result, err := twdiwverify.VerifyCredential(bytes.TrimSpace(file), options)

	if err != nil {
		panic(err)
	}

	if !result.Valid() {
		fmt.Println(result.ErrorName(), result.Message())

		return
	}

	credential := result.Credential()

	fmt.Println(credential.Issuer, credential.Types, credential.ExpiresAt)

	for _, claim := range credential.Claims {
		fmt.Println(claim.Name, claim.Value, claim.RawValue)
	}
}
```

### A presentation

The audience is the `client_id` of the request the verifier sent to the wallet, and the nonce is the `nonce`
of that request, new for every request. Both are set in the options, as bytes.

```go
func verifyPresentation(presentation []byte, clientID, requestNonce string) error {
	options := &twdiwverify.PresentationOptions{
		Audience: []byte(clientID),
		Nonce:    []byte(requestNonce),
		Now:      twdiwverify.At(1781000000),
	}
	result, err := twdiwverify.VerifyPresentation(presentation, options)

	if err != nil {
		return err
	}

	if !result.Valid() {
		return fmt.Errorf("the presentation is not accepted: %s", result.ErrorName())
	}

	for _, credential := range result.Presentation().Credentials {
		fmt.Println(credential.Issuer, credential.Claims)
	}

	return nil
}
```

`SkipAudienceCheck` and `SkipNonceCheck` accept a presentation made for any audience or with any nonce, and
the audience or the nonce may then be left out. Without the audience check a presentation made for one
verifier is accepted by another, and without the nonce check a presentation that was seen once is accepted
again until it expires. Skipping a check has to be a deliberate choice. Options that set no audience or no
nonce while its check is not skipped are misuse, and the call gives `ErrMissingAudience` or `ErrMissingNonce`.
So do nil options. No audience is a nil slice. A slice that is empty and not nil, such as `[]byte("")`, is an
empty audience: it reaches the library, which refuses the presentation with `TWDIW_ERROR_INVALID_ARGUMENT`.

### A status list

This is the offline half of the revocation and suspension check. The caller downloads the list from the
address a status entry of a verified credential names, obtains the key the list is signed with, and asks for
one entry at a time.

```go
func checkStatus(credential *twdiwverify.Credential, downloaded map[string]string, trustedKeySet string) bool {
	options := &twdiwverify.StatusListOptions{Now: twdiwverify.At(1781000000)}

	for _, entry := range credential.Status {
		statusList, found := downloaded[entry.List]

		if !found {
			fmt.Println("Not accepted: the list of", entry.Purpose, "was not downloaded.")

			return false
		}

		status, err := twdiwverify.CheckStatusListString(statusList, trustedKeySet, entry.List, entry.Index, entry.Purpose, options)

		if err != nil {
			fmt.Println("Not accepted:", err)

			return false
		}

		if status.Set() {
			fmt.Println("Not accepted:", entry.Purpose, "is set or could not be checked:", status.ErrorName())

			return false
		}
	}

	return true
}
```

`Set()` is false only when the check succeeded and the bit of the entry is 0. On every failure it is true, so
a caller that reads `Set()` alone fails closed. A call that gives an error gives no result, and the credential
is then not one in good standing either. The key is the JSON text of one JSON Web Key or of a JSON Web Key Set.
With a set, `KeyID` of the options chooses the key, and when it is nil the key id the status list names is
used.

`Version()` gives the version of the C library the package was built from.

## Results

A result is an opaque value that is read through its methods: it has no exported field. Every result has
`Valid()`, `ErrorName()`, `ErrorCode()`, `Message()`, `JSON()` and `JSONText()`:

| Method | Meaning |
|--------|---------|
| `Valid()` | True only when the result code is `TWDIW_SUCCESS`. |
| `ErrorName()` | The name of the result code, such as `TWDIW_ERROR_INVALID_SIGNATURE`. It does not change between versions, so it can be compared. |
| `ErrorCode()` | The result code as an `int32`. |
| `Message()` | A sentence for people. It may be reworded. |
| `JSON()` | The JSON document exactly as the C library wrote it, as a `[]byte`. Every binding gives the same document for the same input, byte for byte. Each call gives a new copy, which the caller may change. |
| `JSONText()` | The same document as a `string`. |

Next to those, a `CredentialResult` has `Credential()`, a `PresentationResult` has `Presentation()` and a
`StatusListResult` has `Set()`. `Credential()` and `Presentation()` give a pointer that is nil when the result
is not valid: nothing from a text the library refused is handed out. When the result is valid they give what
the text says, as plain structs with exported fields:

- A `Credential` has `Issuer`, `Subject`, `ID`, `NotBefore`, `ExpiresAt`, `Types`, `Schema`, `Status`,
  `HolderPublicKey` and `Claims`. `Schema` is a `*string`, nil when the credential names no schema, and
  `Status` is a slice of `StatusEntry`, each with `List`, `Index` and `Purpose`.
- A `Presentation` has `Holder`, `Audience`, `Nonce`, `ID`, `NotBefore`, `ExpiresAt`, `HolderPublicKey` and
  `Credentials`, a slice of credentials with the fields above.

**Holder.** `Holder` is the `sub` the issuer signed into the credentials. Every credential of a presentation
must have the same one, byte for byte: a presentation whose credentials name the holder by two different
identifiers is refused with `TWDIW_ERROR_HOLDER_MISMATCH`. One key can be written as more than one `did:key`,
so to recognize the same holder across presentations, for a limit per person or to find a repeat, compare
`HolderPublicKey`, which is the stable identity of the holder key. A presentation in which two credentials
have the same issuer-signed header and payload is refused with `TWDIW_ERROR_DECODING`, whatever their
disclosures or the encoding of their signature.

Every call of `Credential()` or `Presentation()` gives the same pointer, to the data the result holds, so do
not change what it points to while the result is shared.

Every binding calls the name of the result code `errorName`, in the case of its language: it goes with
`ErrorCode`, and a refused credential is a result, not an error. Here the name also keeps a result from having
an `Error` method, so it is not an `error` of Go: a result that is valid cannot be returned or compared as an
error by mistake. The error of a call is its second return value. The redacted forms of `log/slog` and
`encoding/json` keep the name `error` for the same value, as the document of the library does.

The zero value of a result is not valid and holds nothing, and the zero value of a `StatusListResult` has
`Set()` true.

**Logging.** A result is safe to print, to log and to encode. What it gives through `JSON()`, `JSONText()`,
`Credential()` and `Presentation()` is not.

What is guaranteed for a result, and tested for each of the three kinds:

- **`fmt`.** With a verb that prints a value, such as `%v`, `%+v` and `%s`, a result gives its type, validity,
  error name and error code, such as
  `CredentialResult{Valid: false, ErrorName: TWDIW_ERROR_INVALID_SIGNATURE, ErrorCode: 6}`, with `%#v` the
  same in the syntax of Go, and with any other verb the same inside the note `fmt` writes for a wrong verb.
- **`log/slog`.** A result that is the value of an attribute is logged as the group `valid`, `error` and
  `error_code`. A result inside another value is not asked by `log/slog` for its attributes: the JSON handler
  then writes what `encoding/json` writes and the text handler what `%+v` prints.
- **`encoding/json` and encoders that ask for text.** A result is encoded as
  `{"type":"CredentialResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}`, which is not the document
  of the library, and as a text it is what `%v` prints.
- **In every nesting.** The document, the claims, the identifiers and the keys are not fields of the result:
  it holds them behind a function, and a printer or an encoder that walks a value by reflection gets nothing
  from a function but its address. So none of the above writes them however the result is reached: as a
  value, through a pointer or a pointer to a pointer, in an exported or an unexported field of another struct,
  in a slice, an array, a map or an interface. Where the methods of the result cannot be called, which is the
  case for `fmt` in an unexported field, what is written is the validity, the error name, the error code, the
  message and addresses.

What is not guaranteed:

- `Credential`, `Presentation`, `Claim` and `StatusEntry` are plain data, and they are what the caller asked
  for. Printing, logging or encoding one of them, or what `JSON()` and `JSONText()` give, writes everything in
  it: the claims, the identifiers of the issuer and of the holder, and the key of the holder. Only results are
  safe to log.
- Code that reads the memory of a value with `unsafe`, or a debugger, finds what a result holds.

**Claims.** `Claims` keeps the order of the disclosures in the credential. Each `Claim` has `Name`, `Value`
and `RawValue`. `RawValue` is the JSON text of the value as the issuer wrote it, but for the white space
outside its strings. `Value` is that text read the way `encoding/json` reads into an `any`: nil, `bool`,
`string`, `[]any` and `map[string]any`, with every number as a `json.Number`, which keeps the text of the
number. So `1e999` and an integer of 30 digits are not lost before the caller chooses a type, and
`Float64()` and `Int64()` give an error where the number does not fit. An object does not keep the order of
its members, and of a member name that is repeated it keeps the last one. Read `RawValue` when the value is
needed exactly.

**Errors.** A function gives an error for misuse and when memory runs out, and then no result. `errors.Is`
finds what happened and `errors.As` gives the details:

| `errors.Is` | `errors.As` | Meaning |
|-------------|-------------|---------|
| `ErrInputTooLong` | `*InputTooLongError`, with `Name` and `Limit` | A text is longer than the [input limit](#input-limit). |
| `ErrMaxInputLengthOutOfRange` | `*MaxInputLengthError`, with `MaxInputLength` | The limit is negative or beyond the largest one. |
| `ErrClockSkewOutOfRange` | `*ClockSkewError`, with `ClockSkew` | The clock skew is beyond `MaxClockSkew`, one day. |
| `ErrMissingAudience`, `ErrMissingNonce` | | The options of a presentation name none while the check is on. |
| `ErrOutOfMemory` | `*OutOfMemoryError`, with `Size` | There is no memory for a buffer of the call. |
| `ErrInternal` | `*InternalError`, with `Code` | A defect, see below. |

A time cannot be out of range, because an `int64` is exactly what the library takes.

**Defects.** `ErrInternal` is apart from the others. It means the C library did what it never does: its
one-time initialization failed, a call wrote no document, or the document is not one the library writes. That
is a defect of the library or of the binding, not a fault of what the caller handed in, and it is worth
reporting. It is an error and not a panic, so a service is not stopped by it: the call verified nothing and
is to be treated as a failure. The error carries the result code of the library and nothing from the input.
A failed initialization is kept, and every later call gives the same error. The package has no panic of its
own.

## Time and text

- **The time is given, not read.** `Now` is the current time in seconds since the Unix epoch. It reaches the
  library as the full 64 bit number it is: nothing is cut off at 32 bits. A negative time is handed to the
  library, which refuses it with `TWDIW_ERROR_INVALID_ARGUMENT`.
- **`Now` is a pointer, so that zero is a time.** The zero value of an `int64` could not be told from a time
  that was left out, so the options hold a `*int64`, which `At(seconds)` makes. `At(0)` is the first second of
  1970 and reaches the library. Only when `Now` is nil is the clock of the platform read, with
  `time.Now().Unix()`, in whole seconds rounded down.
- **`AtTime` takes a `time.Time`.** `AtTime(moment)` is `At(moment.Unix())`: the whole seconds of the time,
  with the fraction of a second dropped, which rounds down before 1970 as well. A time before 1970 gives a
  negative number, which the library refuses, and a time after 2038 is not cut off.
- **Times in a result are `int64`.** `NotBefore` and `ExpiresAt` are written in full by the library and read
  in full.
- **`ClockSkew`** is the number of seconds the clock may differ from the clock of the issuer and of the
  wallet, as a `uint32` from 0 to `MaxClockSkew`, 86400, which is one day. A larger one is refused with
  `ErrClockSkewOutOfRange`. Zero is what the wallet verifier applies.
- **Texts are compared as bytes.** The lengths the library gets are numbers of bytes, not of characters.
  Nothing is normalized: an audience in another Unicode normalization form is another audience.
- **Bytes are handed over unchanged.** The bytes of a `[]byte` reach the library as they are. This is the way
  to verify a text exactly as it was received from the network. Bytes that are not UTF-8 are for the library
  to refuse, with a result.
- **Byte inputs are copied.** The library reads a copy of every text given as a `[]byte`, the audience, the
  nonce and the key id of the options included. The copy is made once the input limit is checked, so a write
  to the slice while the call runs does not change what is verified. For the sample credential of 2520 bytes
  the copy took 0.43 microseconds of a call of 373, on the machine named under [Concurrency](#concurrency).
- **A `string` is bytes too.** A string of Go is a sequence of bytes that is UTF-8 by convention and not by
  rule, and the functions whose name ends in `String` hand those bytes over as they are, with no copy and no
  check. There is no encoding step in which something could be replaced, so nothing is repaired, and a string
  that is not UTF-8 is refused by the library with a result, as the same bytes in a slice are. What a caller
  does before the call is its own: `strings.ToValidUTF8` and a conversion through `[]rune` replace what is not
  UTF-8, so do not pass a received text through them.

## Input limit

Each text handed to a call may have up to `MaxInputLength` bytes, which is 1 MiB when it is zero
(`DefaultMaxInputLength`, 1048576). A longer text is refused with `ErrInputTooLong`, whose error names the
text and the limit and says how the limit is changed, before anything is allocated for it. The limit applies
to each text on its own: the credential, the presentation, the status list, the key, the key id, the audience,
the nonce and the members of a status entry.

```go
options := &twdiwverify.CredentialOptions{MaxInputLength: 64 * 1024}
result, err := twdiwverify.VerifyCredential(text, options)

if errors.Is(err, twdiwverify.ErrInputTooLong) {
	return fmt.Errorf("the credential is refused unread: %w", err)
}
```

`MaxInputLength` is a number from 1 to `LargestMaxInputLength`, which is 4 MiB (4194304), or 0 for the
default. Because zero means the default, a limit of no bytes at all cannot be set. A wallet credential or
presentation is a few kilobytes and a status list a few tens of kilobytes, so a service that takes texts from
outside does well to lower the limit. The limit exists because of what a text costs, see [Memory](#memory).

## Concurrency

The C library has one step that must come before any other in a program with threads: it builds the tables of
its inflater. The package takes that step through a `sync.Once` before the first call that verifies or checks,
whichever goroutine makes it. A goroutine that arrives while another one builds the tables waits until they
are built, so no goroutine reaches the library before that.

This holds by construction and not because a caller or another part of the package remembers it. The step and
every call of the C library are in one internal package, and each of its functions goes through the
`sync.Once` before it calls the library.

After that every function can be called from several goroutines at the same time. Each call has its own
buffers, and the library keeps no other state. Nothing is locked while the C library works, so the calls of
several goroutines run in parallel. A call into C holds its thread until it returns, as every cgo call does,
and it cannot be cancelled: the functions take no `context.Context`. A call is short: with the samples of the
shared test data, verifying a credential took 0.37 ms, verifying a presentation 0.76 ms and checking a status
list 0.47 ms, as the mean of 500 calls on x86-64 Linux with gcc 11 on a Core i7-1265U.

A call only reads its options and its texts, so the same options can be used by several goroutines. Do not
change a text or the options while a call that was given them runs: the library reads a copy of a text given
as bytes, so such a write cannot change a text between two reads of the library, but it is still a data race
with the copy, and which bytes are verified is then not defined. A result is not changed after it is returned,
and goroutines that only read it can share it.

## What is checked and what is not

The checks are the ones of the C library, see [What is checked and what is
not](../../docs/integration.md#responsibilities). In short, for a credential: the issuer signature under the
`did:key` of the issuer, the validity period, that `sub` and `cnf.jwk` name the same key, and the digest of
every disclosure. A credential alone does not prove that its presenter holds that key: only a presentation
does. For a presentation: the holder signature, the audience, the nonce, the validity period and every
credential it carries. For a status list: its signature under the key the caller gives, its validity period,
its address and purpose, and the bit of the entry.

A valid result is not a decision to accept. These stay with the caller:

- **Issuer trust.** The issuer identifier is returned for the caller to look up. Any issuer can sign a
  credential that verifies.
- **Key trust.** The key of a status list is whatever the caller gives. A key downloaded from the address the
  list itself names proves nothing unless the caller has a reason to trust that address.
- **The network.** Nothing is downloaded. Status lists and keys are fetched by the caller, and a status entry
  is not looked up unless the caller calls `CheckStatusList` for it.
- **The schema.** The schema identifier is returned and not checked.

## Memory

Each call allocates two buffers with the allocator of C, of the sizes the library asks for, and releases them
before it returns, on every path. They are C memory, so the garbage collector of Go neither moves nor counts
them, and `GOMEMLIMIT` does not bound them. The buffers are sized for the worst case of a text of the given
length. On a 64 bit platform that is about 94 bytes for each byte of a credential, 143 for each byte of a
presentation, and for a status list 51 for each byte of the list and 48 for each byte of the key. The document
is then copied once, out of its buffer into a slice of its own length, which the result keeps, and `JSON()`
gives a copy of that slice each time it is called.

A text given as a `[]byte` is copied once into memory of Go before the call, and a text given as a `string` is
not copied. The library gets a pointer to the bytes of the copy or of the string for the time of the call,
reads them, and keeps no pointer when it returns. This is within the rules of cgo, because those bytes hold
no pointer of Go.

The buffers belong to the call. Nothing is shared between calls or kept for the next one, so calls that run
at the same time each hold their own buffers, and the memory a service needs is the size for one call times
the number of calls it lets run at once. These are the sizes the library asked for on x86-64 Linux, for texts
that are as long as the limit allows:

| Call | At the default limit of 1 MiB | At the largest limit of 4 MiB |
|------|-------------------------------|-------------------------------|
| `VerifyCredential` | 98567223 bytes, 94.0 MiB | 394265655 bytes, 376.0 MiB |
| `VerifyPresentation` | 149961479 bytes, 143.0 MiB | 599800583 bytes, 572.0 MiB |
| `CheckStatusList`, with a list and a key of that length | 103874727 bytes, 99.1 MiB | 415301799 bytes, 396.1 MiB |

Sixteen goroutines that each verify a presentation of 1 MiB therefore ask for about 2.2 GiB together. The
buffers are not cleared, so the system backs only the pages the library writes to, which for a text that is
refused early is a small part of them. A service bounds the total by lowering `MaxInputLength` and by limiting
how many calls run at once.

When a buffer cannot be allocated the call gives `ErrOutOfMemory` and leaves nothing behind. That covers the
two buffers of the call, which are the large allocations. The copy of the document and the typed result are
memory of Go, and their size is proportional to the document. Those allocations follow the rule of every Go
program: when one of them fails, the program stops.

## Platforms

The package is cgo, and that decides where it builds:

- **cgo must be enabled.** With `CGO_ENABLED=0` the package does not build: the go tool reports that build
  constraints exclude all Go files of the internal package. There is no implementation without C to fall back
  on.
- **A C compiler is needed at build time**, on the machine that builds and not on the one that runs. A program
  that uses the package is one binary with the library inside, and needs no shared library of twdiw-verify at
  run time. Like every cgo program on Linux it is linked against the C library of the system unless it is
  built to be static.
- **Cross compilation needs a C cross compiler.** The go tool switches cgo off when `GOOS` or `GOARCH` name
  another platform, so a cross build sets `CGO_ENABLED=1` and `CC` to a compiler for the target, such as
  `CC=aarch64-linux-gnu-gcc CGO_ENABLED=1 GOOS=linux GOARCH=arm64 go build`. This was not tried.
- **Another library with the same C symbols cannot be linked into the same program.** The functions of
  twdiw-verify, of HACL\* and of puff are ordinary C symbols of the binary, so a second package that compiles
  its own HACL\* or its own puff gives duplicate symbols at link time.

The workflow builds and tests the package on Linux on x86-64 and arm64 with gcc, on macOS on arm64 and x86-64
with Apple clang, and on Windows on x86-64 with the MinGW-w64 gcc of the GitHub runner, which is what cgo
uses on Windows. cgo has no compiler option for a single file, so `-std=c99` applies to the C that cgo itself
generates for the internal package as well as to the sources of the library, and that C compiles on all five.
On 64 bit Windows, `internal/native/puff.c` asks the MinGW-w64 headers for a `setjmp` that records no frame,
so that the `longjmp` puff leaves a cut-short stream with restores registers instead of unwinding the stack
the way Windows unwinds it for an exception. That unwinding crashed the process on the threads the Go runtime
runs C code on when several goroutines checked such a status list at once. Other platforms were not built or
run.

## Tests

`go test ./...` builds the two packages and runs, with the standard `testing` package only:

- Every case of the [shared test data](../../testdata/README.md) through the binding, comparing the bytes of
  `JSON()` with the expected document, once with the texts as slices and once as strings. One of the cases has a
  status list whose compressed data ends early, which takes the inflater through its `longjmp`.
- The typed interface: the shape of the results, times beyond 32 bits and negative times, the time 0 and no
  time, every clock skew up to one day, an audience and a nonce outside ASCII, bytes and strings that are not
  UTF-8, the value of a claim as text and as a value, the input limit and its override, misuse, the errors,
  `AtTime` before 1970 and beyond 2038, the zero values of the results, and that `JSON()` gives a copy.
- That a result discloses nothing: each of the three kinds of result is held in 22 ways, which are a value, a
  pointer, a pointer to a pointer, exported and unexported fields by value and by pointer, slices, arrays, maps
  and interfaces, and printed with 16 verbs of `fmt`, one of which is no verb, 1056 combinations. What is
  printed is searched for the document, the value of every claim, a claim name, the identifiers of the issuer
  and of the holder, the key of the holder and the identifier of the credential, as text and as the hexadecimal
  digits and numbers `fmt` prints bytes in. The same 66 values are encoded with `encoding/json` and logged with
  the JSON and the text handler of `log/slog`, and searched in the same way. Another test checks that the
  search finds those texts in a value that does not hide them.
- The reader of the documents, on its own, with texts the library never writes: documents that lack a member
  or have one too many, a value nested deeper than the library allows, and valid documents cut at every byte
  and with every byte replaced, 25816 texts. Each is read or reported as `ErrInternal`, and none makes the
  reader panic.
- The internal package: a call that writes no document, a length beyond the buffer and an initialization that
  fails each give a defect, and a size no buffer has and a size the allocator refuses each give the error of
  no memory. The C library does none of these, so the tests put a stand-in in the place of the call. Another
  test checks that the folder has one C file for each source `lib/CMakeLists.txt` names.
- Concurrency: 16 goroutines run every case 6 times at the same moment, 12096 calls of which 3552 are status
  list checks, and each document is compared. Another test starts the test program again, so that the library
  was never used in it, and has 16 goroutines check a status list as their first act.
- Memory: every case runs 200 more times after a warm-up, 25600 calls with some misuse among them, and the
  resident set size the system reports may grow by 64 MiB. Another test starts the test program again, has it
  limit its own address space to 256 MiB more than it has, and must get `ErrOutOfMemory` for the largest
  presentation, and a working library afterwards. Both run on Linux only.
- The examples of the package documentation, each with the output it must print.

What that does and does not show:

- The memory test is coarse. It catches a call that keeps a buffer: with the release of the buffer of the
  document or of the work buffer taken out, the resident set grew by 626 MiB and by 2.6 GiB, and the test
  failed each time. Without that the resident set grew by less than 1 MiB, and by about 24 MiB under the race
  detector, which is memory of the detector. The test misses a leak of a few bytes for each call, and it
  cannot tell memory Go holds from memory the C library holds.
- The sanitizers of gcc 11 were run once, by hand, with Go 1.21 and Go 1.27: the C sources built with
  `CGO_CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"` and the same sanitizers in
  `CGO_LDFLAGS`. The shared test data, the concurrency tests, the memory tests, the reader of the documents
  and the largest texts ran without a report, and a buffer made too small on purpose was reported. The leak
  detector does not work this way: a Go program ends without running the exit handlers of C, and a release
  taken out on purpose was not reported. Under AddressSanitizer the tests need
  `ASAN_OPTIONS=allocator_may_return_null=1`: the test of running out of memory asks for more than the address
  space allows, and without the option the allocator of the sanitizer stops the program where the allocator of
  C returns null. The sanitizers are not part of the workflow, and valgrind was not used.
- The race detector, which the workflow runs the tests with, sees the Go code of the binding and of the
  tests. It does not see inside the C library, so it would not notice two threads in the inflater tables.
- The checks of cgo, `GODEBUG=cgocheck=1` and the stricter `GOEXPERIMENT=cgocheck2`, gave no report. They
  look for pointers of Go that C must not be given or must not keep. The binding gives C only pointers to
  bytes, which hold no pointer, so there is little for the checks to find: that the library keeps no pointer
  after a call is a property of the C code, which was read, not something a check of Go observes.
- The concurrency tests show correct results under concurrency on one machine. They are not a proof that no
  race exists.
- No test proves the one-time initialization. That two goroutines never build the tables of the inflater at
  the same time is guaranteed by construction, see [Concurrency](#concurrency). The test whose goroutines
  start with a status list check shows that goroutines which arrive during the first call all wait, go on and
  get the right document. It would pass without the initialization as well: the tables are the ones for the
  fixed codes of the inflater, and every status list of the shared test data is compressed with dynamic
  codes, which do not read them.
- The defects are tested with stand-ins. No test makes the C library itself write no document.
- The module was used from a program outside the repository in two ways, by hand: through a `replace` line
  that points at an export of the files git tracks, and through `go get` from a module proxy made of local
  files from the same export, so that the sources were compiled from the read-only module cache. The workflow
  repeats the first. `go get` from the hosted repository was not run.
- The examples of this file are not compiled by the tests. The examples of the package documentation are.
- The workflow of the repository builds and tests the package with Go 1.21 and Go 1.27 on x86-64 Linux with
  gcc, and with Go 1.27 on the other platforms of [Platforms](#platforms), with the race detector and both
  checks of cgo, runs `go vet` and `gofmt`, and uses the binding from a module away from the checkout. Outside
  the workflow these were run: Go 1.21.13 and Go 1.27.5 with gcc 11 and with clang 14 on x86-64 Linux.
  staticcheck was not run. See [Platforms](#platforms) for what was not run.
- The C sources of the library are compiled as C99 without extensions, as its CMake build compiles them, and
  gcc 11 and clang 14 gave no warning with the options cgo applies, which do not include the warnings of the
  CMake build.

## License

Apache License 2.0. See [LICENSE](../../LICENSE). A program built with the package includes third-party
material in compiled form, see [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md).
