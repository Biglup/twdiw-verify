# twdiw-verify for .NET

C# binding of [twdiw-verify](../../README.en.md), the C library for verifying Taiwan Digital Identity Wallet
(數位憑證皮夾) credentials. It carries the C library compiled as a native library, so a credential that is
accepted from C is accepted here, and one that is refused is refused with the same result code. It is used
the same way from F# and Visual Basic.

- One package, `Biglup.TwdiwVerify`, with no dependency at run time. Its only test dependencies are xUnit and
  the test SDK of .NET.
- The C sources are compiled by a script before the package is built. That needs the .NET SDK, bash and a C
  compiler, and nothing else: no CMake and no library installed beforehand.
- The native library is reached through P/Invoke with source generated declarations. No text is marshaled:
  every text crosses as bytes with a length.
- Offline. The binding never opens a connection: status lists and keys are downloaded by the caller.
- A check that fails is a result, never an exception.
- A result is safe to log: what a credential discloses is handed out by methods only, and is not reachable
  from the properties or the fields of a result.
- The methods can be called from several threads at once, and the options and the results can be shared
  between threads.

## Requirements

The .NET SDK of version 8 or newer, bash and a C compiler that is found as `cc`, such as gcc or clang. On
Windows the script runs in the Git for Windows shell and uses the MinGW-w64 `gcc`. Running needs .NET 8 or
newer and nothing else.

The assembly targets `net8.0`, so a program for .NET 8, 9, 10 or 11 can use it. Microsoft ended its support
for .NET 8 on 10 November 2026. The target stays there because systems move on slowly and an assembly for
.NET 8 runs unchanged on the release lines that are supported, .NET 10 and .NET 11. The versions the tests
are meant for are .NET 8, .NET 10 and .NET 11, on x86-64 Linux, and .NET 11 also on arm64 Linux, arm64 and
x86-64 macOS and x86-64 Windows. See [Tests](#tests) for what was run, and
[Platforms](#platforms) for what a package covers.

## Installing

The package is on nuget.org:

```bash
dotnet add package Biglup.TwdiwVerify
```

The published package carries the native library of `linux-x64` and `linux-arm64` (glibc 2.17 or newer),
`osx-arm64` and `osx-x64` (macOS 11 or newer) and `win-x64`, and the binding loads the one of the platform it
runs on. It was checked on each of the five before it was published. [RELEASING.md](../../RELEASING.md)
describes how a release is made.

## Building from a checkout

To try a change, the package is built from a checkout of the repository. A package built this way carries the
native library of the platform it was built on only.

```bash
cd bindings/dotnet
./build-native.sh
dotnet restore --locked-mode
dotnet build --no-restore --configuration Release
dotnet test --no-build --configuration Release
dotnet pack src/Biglup.TwdiwVerify/Biglup.TwdiwVerify.csproj --no-build --configuration Release --output /tmp/packages
```

`build-native.sh` compiles the C sources in [lib](../../lib) where they are. `dotnet restore` downloads the
test packages, `dotnet test` runs the tests and `dotnet pack` writes `Biglup.TwdiwVerify.0.1.0.nupkg`. A
build stops with a message that names the script when the native library is not there yet.

Another program uses the package from the folder it was written to, which is named as a package source in
the `NuGet.Config` of that program:

```xml
<PackageReference Include="Biglup.TwdiwVerify" Version="0.1.0" />
```

[consumer-check.sh](consumer-check.sh) does exactly that with a small console program in a folder away from
the checkout, and is how the package is checked, see [Tests](#tests).

The version is the one of the [VERSION](../../VERSION) file of the repository, which the build reads. A test
compares it with the version of the assembly and with the version the C library gives.

The assembly is built deterministically and holds no path of the build: the same sources built in two
folders with the same SDK gave the same assembly byte for byte. An assembly built in a checkout carries the
commit of the checkout in its informational version, so it differs from one commit to the next. The package
files of two builds were not compared.

**Packages come from nuget.org only.** [NuGet.Config](NuGet.Config) clears every package source it inherits
and names `https://api.nuget.org/v3/index.json` alone, and the build is told to read that file and no other,
so a feed configured for the user or for the machine is never consulted. The version of every package is
pinned exactly, the `packages.lock.json` files record the content hash of each, and `--locked-mode` fails the
restore when one of them differs.

### How the native library is built

[build-native.sh](build-native.sh) compiles the C sources of the library and the two vendored libraries into
one shared library, with the sources and the options [lib/CMakeLists.txt](../../lib/CMakeLists.txt) gives:
C99 without extensions and `-O2`. A script that calls the compiler was chosen over CMake because it needs
nothing but the compiler, which is what the other bindings need as well. There is no C code of the binding
in it: the functions of `twdiw/simple/simple.h` are called as they are.

`CC` chooses the compiler, `CFLAGS` replaces `-O2` and `LDFLAGS` is added to the link. When the compiler is
not found the script stops and says so. On Linux the sources are compiled with `-fstack-protector-strong` and
the library is linked with `-Wl,-z,relro,-z,now`.

Only the twelve functions of `twdiw/simple/simple.h` are exported. On Linux the linker gets
[native-exports.map](native-exports.map), which keeps every other symbol of the library, of HACL\* and of
puff local, so they cannot clash with another library in the same process.

The shared library is written to `runtimes/<runtime identifier>/native`, such as
`runtimes/linux-x64/native/libtwdiw_verify.so`, which is where a package carries a native library. It holds
no time and no path of the build: building the same sources twice with the same compiler, in two folders,
gave the same file byte for byte.

### How the native library is found

When the binding is first used it looks for the native library in these folders, in this order, and loads the
first one it finds by its full path:

1. The folder of the `Biglup.TwdiwVerify.dll` assembly.
2. The folder `runtimes/<runtime identifier>/native` below it. This is where the build of a program copies
   the library from the package, and where it is when the binding is built from a checkout.
3. The folders the .NET host lists for the native libraries of the program, which are the folders of the
   native libraries its packages carry, the folder of the program and the folder of the runtime.

The runtime identifier is worked out from the operating system and the architecture of the process, and is
one of `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64` and `win-x64`. The file is `libtwdiw_verify.so` on
Linux, `libtwdiw_verify.dylib` on macOS and `twdiw_verify.dll` on Windows.

**No other place is searched.** The system loader is never asked to look for the name, so a library called
`libtwdiw_verify.so` in a folder of `LD_LIBRARY_PATH`, of `PATH` or of the system is not picked up, also when
the real one is missing. The assembly carries `DefaultDllImportSearchPaths` with the assembly folder and the
safe folders as well, which is what .NET would apply on Windows if it were left to search.

When the library is in none of the folders, the first call throws a `DllNotFoundException` whose message
names the runtime identifier, the file and the folders that were searched. A service that installs the
library itself puts it next to the assembly.

## Usage

Everything is in the namespace `Biglup.TwdiwVerify`, and the three operations are static methods of
`TwdiwVerifier`. Every method is synchronous. The first call loads and prepares the C library, see
[Threads](#threads).

Every text a method takes, which is the credential, the presentation, the status list, the key and the
members of a status entry, is a `string` or a `ReadOnlySpan<byte>` of its UTF-8 encoding, which a `byte[]`
converts to, see [Time and text](#time-and-text). The time, the clock skew, the input limit and what a
presentation is checked against are set in the options of the call, which are set when they are created and
cannot be changed afterwards.

Each example below is a complete program that runs as written from the root of the repository. Its inputs
are samples of the [shared test data](../../testdata/README.md), and its `Now` is a time those samples are
valid at. A service sets the current time instead, or leaves `Now` out.

### A credential

```csharp
using System;
using System.IO;
using Biglup.TwdiwVerify;

string credentialText = File.ReadAllText("testdata/inputs/credential.txt").Trim();
CredentialOptions options = new() { Now = 1781000000 };
CredentialResult result = TwdiwVerifier.VerifyCredential(credentialText, options);
Credential? credential = result.GetCredential();

if (credential is null)
{
    Console.WriteLine($"{result.ErrorName} {result.Message}");

    return;
}

Console.WriteLine($"{credential.Issuer} {string.Join(",", credential.Types)} {credential.ExpiresAt}");

foreach (Claim claim in credential.Claims)
{
    Console.WriteLine($"{claim.Name} {claim.RawValue}");
}
```

### A presentation

The audience is the `client_id` of the request the verifier sent to the wallet, and the nonce is the `nonce`
of that request, new for every request. Both are set in the options.

```csharp
using System;
using System.IO;
using Biglup.TwdiwVerify;

byte[] presentationBytes = File.ReadAllBytes("testdata/inputs/presentation.txt")[..^1];
PresentationOptions options = new()
{
    Audience = "https://verifier.example/api/oidvp/response",
    Nonce = "n-0S6_WzA2Mj",
    Now = 1781000000,
};
PresentationResult result = TwdiwVerifier.VerifyPresentation(presentationBytes, options);
Presentation? presentation = result.GetPresentation();

if (presentation is null)
{
    Console.WriteLine($"{result.ErrorName} {result.Message}");

    return;
}

foreach (Credential credential in presentation.Credentials)
{
    Console.WriteLine($"{credential.Issuer} {credential.Claims.Count}");
}
```

`SkipAudienceCheck` and `SkipNonceCheck` accept a presentation made for any audience or with any nonce, and
the audience or the nonce may then be left out. Without the audience check a presentation made for one
verifier is accepted by another, and without the nonce check a presentation that was seen once is accepted
again until it expires. Skipping a check has to be a deliberate choice. Options that set no audience or no
nonce while its check is not skipped are misuse, and the call throws an `ArgumentException`. Options that
are null are misuse as well. An audience or a nonce that is set but empty while its check is on is not
refused by the binding: it reaches the library, which refuses the presentation with a result of
`TWDIW_ERROR_INVALID_ARGUMENT`.

The audience and the nonce are each set as a string, with `Audience` and `Nonce`, or as bytes, with
`AudienceBytes` and `NonceBytes`. Setting both forms of one text throws an `ArgumentException`.

### A status list

This is the offline half of the revocation and suspension check. The caller downloads the list from the
address a status entry of a verified credential names, obtains the key the list is signed with, and asks for
one entry at a time.

```csharp
using System;
using System.Collections.Generic;
using System.IO;
using Biglup.TwdiwVerify;

string credentialText = File.ReadAllText("testdata/inputs/credential.txt").Trim();
byte[] trustedKeySet = File.ReadAllBytes("testdata/inputs/status-keys.json")[..^1];
Dictionary<string, byte[]> downloadedStatusLists = new()
{
    ["https://issuer.example/api/status-list/ExampleMemberCredential/r0"] =
        File.ReadAllBytes("testdata/inputs/status-list-revocation.json")[..^1],
    ["https://issuer.example/api/status-list/ExampleMemberCredential/s0"] =
        File.ReadAllBytes("testdata/inputs/status-list-suspension.txt")[..^1],
};
CredentialResult result = TwdiwVerifier.VerifyCredential(credentialText, new CredentialOptions { Now = 1781000000 });
Credential? credential = result.GetCredential();

if (credential is null)
{
    Console.WriteLine($"{result.ErrorName} {result.Message}");

    return;
}

foreach (StatusEntry entry in credential.Status)
{
    if (!downloadedStatusLists.TryGetValue(entry.List, out byte[]? statusList))
    {
        Console.WriteLine($"Not accepted: the list of {entry.Purpose} was not downloaded.");

        continue;
    }

    StatusListResult status = TwdiwVerifier.CheckStatusList(
        statusList,
        trustedKeySet,
        entry.List,
        entry.Index,
        entry.Purpose,
        new StatusListOptions { Now = 1781000000 });

    Console.WriteLine(status.IsSet
        ? $"Not accepted: {entry.Purpose} is set or could not be checked ({status.ErrorName})."
        : $"The {entry.Purpose} bit is not set.");
}
```

`IsSet` is false only when the check succeeded and the bit of the entry is 0. On every failure it is true, so
a caller that reads `IsSet` alone fails closed. A call that throws gives no result, and the credential is
then not one in good standing either. The key is the JSON text of one JSON Web Key or of a JSON Web Key Set.
With a set, `KeyId` or `KeyIdBytes` of the options chooses the key, and when neither is set the key id the
status list names is used.

`CheckStatusList` takes its five texts all as `string`, all as bytes, or the list and the key as bytes and
the three members of the status entry as `string`, which is what a caller has who downloaded the first two
and read the others from a verified credential. For any other mix, encode the strings with
`Encoding.UTF8.GetBytes`.

`TwdiwVerifier.Version` gives the version of the C library the package was built from, which is also the
version of the package.

## Results

A result is read through its members and cannot be changed. Every result is a `VerificationResult`:

| Member | Meaning |
|--------|---------|
| `Valid` | True only when the result code is `TWDIW_SUCCESS`. |
| `ErrorName` | The name of the result code, such as `TWDIW_ERROR_INVALID_SIGNATURE`. It does not change between versions, so it can be compared. |
| `ErrorCode` | The result code as an `int`. |
| `Message` | A sentence for people. It may be reworded. |
| `GetJson()` | The JSON document exactly as the C library wrote it, as a `byte[]`. Every binding gives the same document for the same input, byte for byte. Each call gives a copy, so changing the array does not change the result. `GetJsonText()` is the same document as a `string`. |

Next to those, a `CredentialResult` has `GetCredential()`, a `PresentationResult` has `GetPresentation()` and
a `StatusListResult` has `IsSet`. `GetCredential()` and `GetPresentation()` give null when `Valid` is false:
nothing from a text the library refused is handed out. When `Valid` is true they give what the text says:

- A `Credential` has `Issuer`, `Subject`, `Id`, `NotBefore`, `ExpiresAt`, `Types`, `Schema`, `Status`,
  `HolderPublicKey` and `Claims`. `Schema` is null when the credential names no schema, and `Status` is a
  list of `StatusEntry`, each with `List`, `Index` and `Purpose`.
- A `Presentation` has `Holder`, `Audience`, `Nonce`, `Id`, `NotBefore`, `ExpiresAt`, `HolderPublicKey` and
  `Credentials`, a list of credentials with the members above.

**Holder.** `Holder` is the `sub` the issuer signed into the credentials. Every credential of a presentation
must have the same one, byte for byte: a presentation whose credentials name the holder by two different
identifiers is refused with `TWDIW_ERROR_HOLDER_MISMATCH`. One key can be written as more than one `did:key`,
so to recognize the same holder across presentations, for a limit per person or to find a repeat, compare
`HolderPublicKey`, which is the stable identity of the holder key. A presentation in which two credentials
have the same issuer-signed header and payload is refused with `TWDIW_ERROR_DECODING`, whatever their
disclosures or the encoding of their signature.

No list can be changed. The classes do not override `Equals` or `GetHashCode`.

Every binding calls the name of the result code `errorName`, in the case of its language, and here it is the
property `ErrorName`: it goes with `ErrorCode`, a refused credential is a result, not an error, and a property
named `Error` would read as an exception in .NET. The serialized form keeps the name `error` for the same
value, as the document of the library does. The document, the credential and the
presentation are methods and not properties, which is what keeps them out of logs, see below. The bit of a
status list is the property `IsSet`: the `set` of the other bindings with the prefix .NET gives a boolean.

### Logging

A result is safe to print, to log and to serialize. What it gives through `GetJson()`, `GetJsonText()`,
`GetCredential()` and `GetPresentation()` is not.

In .NET, data leaves an object through its text, through its public properties and fields, which serializers
and structured logging read by reflection, and through its private fields, which object dumpers walk. A
result is made so that none of the three leads to what a credential discloses:

- **Text.** `ToString()` gives the kind of result, the validity, the name of the result code and the result
  code, such as `CredentialResult { Valid = False, ErrorName = TWDIW_ERROR_INVALID_SIGNATURE, ErrorCode = 6 }`.
  A result is not a record and does not implement `IFormattable`, so string interpolation, `string.Format`
  and a format string of any kind give that same text. The debugger shows it as well.
- **Properties.** The public properties of a result are `Valid`, `ErrorName`, `ErrorCode` and `Message`, and
  `IsSet` for a status list. It has no public field. A serializer or a logging library that writes the
  properties of an object finds those and nothing else, because the document and the verified data are
  reached through methods.
- **System.Text.Json.** A result is written as
  `{"type":"CredentialResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}`, which is not the document
  of the library. The result types name the converter that writes this themselves, so no option has to be
  set. A result cannot be read back from JSON.
- **Fields.** The document and the verified data are not fields of a result, and no field of a result leads
  to them: they are kept in a `ConditionalWeakTable` that is keyed by the result and lets go of them when the
  result is collected. Code that walks every field from a result, public or not, reaches the four values
  above and nothing else. A function stored in a field would not do the same: a delegate holds the object
  its closure captured in a field of its own, and a walk finds it there. A test shows that.
- **In every nesting.** All of this holds however a result is reached: as a value, in a property or a field
  of another object, in an array, a list, a dictionary, a tuple, an anonymous type or a record.

What is not guaranteed:

- `Credential`, `Presentation`, `Claim` and `StatusEntry` are plain data with public properties, and they are
  what the caller asked for. Serializing or dumping one of them, or printing its members or the bytes
  `GetJson()` gives, writes everything in it: the claims, the identifiers of the issuer and of the holder,
  and the key of the holder. Only results are safe to log.
- Code that calls the methods of the objects it is given, as a dumper that invokes everything would, gets
  what the methods give. So does code that reads the static state of the library, a debugger and a memory
  dump.

Only System.Text.Json was tested as a serializer. No test uses Newtonsoft.Json, Serilog or
Microsoft.Extensions.Logging: the binding has no dependency on them. They read the public properties of an
object, and the tests check by reflection which those are.

### Claims

`Claims` keeps the order of the disclosures in the credential. Each `Claim` has `Name`, `RawValue` and
`Value`. `RawValue` is the JSON text of the value as the issuer wrote it, but for the white space outside its
strings. `Value` is that text as a `JsonElement` of System.Text.Json, which says what it is with `ValueKind`.
A `JsonElement` keeps a number as its text, so `1e999` and an integer of 30 digits are not lost before the
caller chooses a type: `TryGetInt64` tells whether the number fits, and `GetRawText` gives it back as
written. An object keeps the order of its members when it is enumerated, a repeated name included, while
`GetProperty` gives the last member of a name. Read `RawValue` when the value is needed exactly.

### Exceptions

A method throws for misuse and when memory runs out, and never for a credential, a presentation or a status
list that is refused:

| Exception | When |
|-----------|------|
| `ArgumentNullException` | A string or the options of a presentation are null. `ParamName` is the name of the argument. |
| `ArgumentException` | A text is longer than the [input limit](#input-limit), a `string` holds a surrogate without its pair, the options of a presentation name no audience or no nonce while the check is on, or a text of the options is set both as a string and as bytes. The ones about the texts of the options are thrown when the options are created, and the others by the call. |
| `ArgumentOutOfRangeException` | `MaxInputLength` is negative or beyond the largest limit, or `ClockSkew` is beyond `MaxClockSkew`. It is thrown when the options are created. |
| `OutOfMemoryException` | There is no memory for the buffers of the call, see [Memory](#memory). |
| `DllNotFoundException` | The native library could not be loaded, see [How the native library is found](#how-the-native-library-is-found). |

A time cannot be out of range, because a `long` is exactly what the library takes.

**Defects.** `TwdiwInternalException` is apart from the others. It means the C library did what it never
does: its one-time initialization failed, a call wrote no document, or the document is not one the library
writes. That is a defect of the library or of the binding, not a fault of what the caller handed in, and it
is worth reporting. It is an ordinary exception and not a crash of the process, so a service is not stopped
by it: the call verified nothing and is to be treated as a failure. `Code` gives the result code of the
library, and the exception carries nothing from the input. A failed initialization is kept, and every later
call throws an exception with the same code. The binding never ends the process because of something the C
library returned.

## Time and text

- **The time is given, not read.** `Now` is the current time in seconds since the Unix epoch, as a `long`. It
  reaches the library as the full 64 bit number it is: nothing is cut off at 32 bits. A negative time is
  handed to the library, which refuses it with `TWDIW_ERROR_INVALID_ARGUMENT`.
- **`Now` is a `long?`, so that zero is a time.** `Now = 0` is the first second of 1970 and reaches the
  library. Only when `Now` is null, which it is unless it is set, is the clock of the platform read, in whole
  seconds rounded down.
- **`VerificationOptions.At` takes a `DateTimeOffset`.** `At(moment)` gives the whole seconds of the moment,
  with the fraction of a second dropped, which rounds down before 1970 as well. A moment before 1970 gives a
  negative number, which the library refuses, and a moment after 2038 is not cut off.
- **Times in a result are `long`.** `NotBefore` and `ExpiresAt` are written in full by the library and read
  in full.
- **`ClockSkew`** is the number of seconds the clock may differ from the clock of the issuer and of the
  wallet, as a `uint` from 0 to `TwdiwVerifier.MaxClockSkew`, 86400, which is one day. A larger one is
  refused with an `ArgumentOutOfRangeException` when the options are created. It is 0 when not set, which is
  what the wallet verifier applies.
- **Texts are compared as bytes.** A `string` is encoded as UTF-8, and the lengths the library gets are
  numbers of bytes, not of characters. Nothing is normalized: an audience in another Unicode normalization
  form is another audience.
- **A `string` must be well-formed Unicode.** A `string` of .NET can hold a surrogate without its pair, which
  UTF-8 does not encode. Such a string is refused with an `ArgumentException` that names the argument and the
  index of the surrogate. It is never repaired: the default encoder of .NET would put U+FFFD in its place,
  and two different texts would then be the same text.
- **Bytes are handed over unchanged.** Bytes reach the library as they are. This is the way to verify a text
  exactly as it was received from the network: hand over the bytes that arrived and not a `string` decoded
  from them, because decoding replaces what is not UTF-8. Bytes that are not UTF-8 are for the library to
  refuse, with a result. An array that is null is a text of no bytes, which the library refuses with a
  result as well.
- **Bytes are copied.** The bytes of a call are copied before the library reads them, and the bytes of an
  option are copied when the options are created. An array that another thread changes during or after the
  call changes neither what is verified nor the options.

## Input limit

Each text handed to a call may have up to `MaxInputLength` bytes, which is 1 MiB when not set
(`TwdiwVerifier.DefaultMaxInputLength`, 1048576). A longer text is refused with an `ArgumentException`, which
names the text and the limit and says how to change it, before anything is allocated for it: the UTF-8
length of a `string` is counted without encoding it. The limit applies to each text on its own: the
credential, the presentation, the status list, the key, the key id, the audience, the nonce and the members
of a status entry.

```csharp
CredentialOptions options = new() { Now = 1781000000, MaxInputLength = 64 * 1024 };
```

`MaxInputLength` is a number from 0 to `TwdiwVerifier.LargestMaxInputLength`, which is 4 MiB (4194304). A
wallet credential or presentation is a few kilobytes and a status list a few tens of kilobytes, so a service
that takes texts from outside does well to lower the limit. The limit exists because of what a text costs,
see [Memory](#memory).

## Threads

The C library has one step that must come before any other in a program with threads: it builds the tables of
its inflater. The binding takes that step through a `Lazy<T>` that lets one thread run it and makes every
other thread that arrives meanwhile wait until it is done. Every call that verifies or checks goes through
it before it calls the library, so no thread reaches the library before the step is taken, whichever thread
makes the first call.

This holds by construction and not because a caller remembers it. The step and every call of the C library
are in one internal class, and each of its methods that verifies or checks takes the step first.

After that every method can be called from several threads at the same time, from threads of the thread pool
and from tasks as well. Each call has its own buffers, and the library keeps no other state. Nothing is
locked while the C library works, so the calls of several threads run in parallel. A call holds its thread
until it returns and cannot be cancelled: the methods take no `CancellationToken` and have no asynchronous
form, because there is nothing to wait for. A call is short: with the samples of the shared test data,
verifying a credential took 0.36 to 0.41 ms, verifying a presentation 0.74 ms and checking a status list
0.47 ms, as the mean of 2000 calls on x86-64 Linux with gcc 11 and .NET 8 on a Core i7-1265U.

Options and results cannot be changed and can be shared between threads.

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

The buffers of a call are not on the managed heap. They are allocated with `NativeMemory.Alloc`, with the
sizes the library asks for, and released before the call returns, on every path. They are a copy of each
text, the work buffer and the buffer of the document. The last two are sized for the worst case of a text of
the given length. On a 64 bit platform that is about 94 bytes for each byte of a credential, 143 for each
byte of a presentation, and for a status list 51 for each byte of the list and 48 for each byte of the key.
The document is then copied once into a `byte[]` of its own length, which the result keeps.

The buffers belong to the call. Nothing is shared between calls or kept for the next one, so calls that run
at the same time each hold their own buffers, and the memory a service needs outside the managed heap is the
size for one call times the number of calls it lets run at once. These are the sizes the library asks for on
x86-64 Linux, for texts that are as long as the limit allows:

| Call | At the default limit of 1 MiB | At the largest limit of 4 MiB |
|------|-------------------------------|-------------------------------|
| `VerifyCredential` | 98567223 bytes, 94.0 MiB | 394265655 bytes, 376.0 MiB |
| `VerifyPresentation` | 149961479 bytes, 143.0 MiB | 599800583 bytes, 572.0 MiB |
| `CheckStatusList`, with a list and a key of that length | 103874727 bytes, 99.1 MiB | 415301799 bytes, 396.1 MiB |

The buffers are not cleared, so the system backs only the pages the library writes to, which for a text that
is refused early is a small part of them. The garbage collector neither moves nor counts this memory, and
its limits do not bound it. A service bounds it by lowering `MaxInputLength` and by limiting how many calls
run at once.

**Why not pooled arrays.** The other way to hold the buffers is to rent managed arrays from
`ArrayPool<byte>.Shared` and pin them for the call. Both were measured with a program that calls the C
function directly, on the machine named under [Threads](#threads). For the sample credential of 2520 bytes,
whose buffers are 207079 and 30880 bytes, a call took 360 to 383 microseconds with unmanaged memory and 358
to 362 with rented arrays, which is no difference. For a text of 1 MiB that is no credential a call took
about 12 ms with unmanaged memory and about 5.5 ms with rented arrays, because the pool hands back memory
the system has already backed. That gain is paid for with memory the pool keeps: it rounds the 82 MiB work
buffer up to 128 MiB and holds on to it after the call. Unmanaged memory was chosen: it costs nothing for
texts of the usual size, and a service that was once sent a large text does not keep hundreds of megabytes
because of it. Arrays allocated anew for each call were measured too and are the slowest: they are cleared,
and each one that large is collected with the oldest generation.

When a buffer cannot be allocated the call throws an `OutOfMemoryException` and leaves nothing behind. A
size the library cannot represent is refused the same way before anything is allocated, as an
`InsufficientMemoryException`, which is an `OutOfMemoryException`. On the managed heap a call allocates the
UTF-8 bytes of each `string` it is given, and the result: the document as a `byte[]` and the typed result,
whose size is proportional to the document. `GetJsonText()` decodes the document each time it is called.

Each result has an entry in the table that keeps its document out of its fields. The entry goes when the
result is collected. Reading it took about 10 nanoseconds.

## Platforms

A package built from a checkout holds the native library of the one platform it was built on, and the build
does not cross compile. The package of a release holds the libraries of all five runtime identifiers, which
the release workflow builds on each platform and puts into the `runtimes` folder before it packs. The folder
inside the package is named for the runtime identifier, which the build script works out from `uname` and the
binding from the operating system and the architecture of the process. A package built on x86-64 Linux has the
folder `runtimes/linux-x64/native` and serves x86-64 Linux and no other platform. To serve several platforms,
build the native library on each and put the `runtimes` folders together before packing: the build packs every
native library it finds there, which is what the release workflow does.

For any other operating system or architecture the binding throws a `DllNotFoundException` that says what
the folders can be named for.

- **Linux on x86-64 and arm64 with glibc, and macOS on arm64 and x86-64** are built and tested by the
  workflow, with gcc on Linux and Apple clang on macOS. The libraries of a release need glibc 2.17 or newer
  and macOS 11 or newer, which the release workflow checks.
- **Linux with musl**, such as Alpine. .NET names it `linux-musl-x64`, the binding does not, and a library
  built against glibc does not load there. Not supported.
- **Windows on x86-64** is built and tested by the workflow. `build-native.sh` runs in the Git for Windows
  shell and compiles `twdiw_verify.dll` with the MinGW-w64 gcc, with a module definition file that exports the
  functions of `twdiw/simple/simple.h` and nothing else. The library links only `KERNEL32.dll` and the
  Universal C Runtime, part of Windows 10 and newer.
- **Publishing as a single file, trimming and native AOT** were each tried once, by hand, on x86-64 Linux
  with .NET 8: a single file with and without `IncludeNativeLibrariesForSelfExtract`, a trimmed
  self-contained single file, and native AOT. Each verified the samples of the shared test data. The
  workflow does not cover them.

## Tests

`dotnet test`, run in `bindings/dotnet` once the native library is built, runs these with xUnit:

- Every case of the [shared test data](../../testdata/README.md) through the binding, comparing the bytes of
  `GetJson()` with the expected document, once with the texts as bytes and once as strings. One of the cases has a status list whose compressed data
  ends early, which takes the inflater through its `longjmp`.
- The typed interface: the members of the results, times beyond 32 bits and negative times, the time 0 and
  no time, `At` before 1970 and beyond 2038, every clock skew up to one day, an audience and a nonce outside
  ASCII, bytes that are not UTF-8, strings with a surrogate without its pair in every place a string is
  taken, the value of a claim as text and as a `JsonElement` with `1e999`, an integer of 30 digits, a decimal
  fraction of 29 digits and repeated member names, the input limit and its override for every text of every
  method, null arguments, and the copies that keep options and results from being changed.
- That a result discloses nothing. Each of the three kinds of result is held in 22 ways: as a value, in a
  public property, a public field and a private field, in a property of the base type and one of type
  `object`, in arrays, lists, dictionaries, a key and value pair, a tuple of each kind, an anonymous type, a
  record of each kind, a `Lazy<T>` and nestings of those. Each is rendered in 26 ways: `ToString`,
  `Convert.ToString`, `string.Concat`, `string.Join`, `StringBuilder` with and without a format, string
  interpolation with twelve format strings, alignments and a culture among them, `string.Format` with three,
  System.Text.Json with four sets of options, `IncludeFields` and unescaped output among them, and a walk by
  reflection over every field and property, public or not, that invokes no delegate. That is 1716
  combinations, and each is searched for the document, the values of claims, a claim name, the identifiers
  of the issuer and of the holder, the key of the holder and the identifier of the credential, as text, as
  JSON escapes, as hexadecimal digits and as decimal numbers with several separators, and as Base64 at any
  position in a longer buffer. Nothing was found. Other tests check that the search finds every one of
  those texts when a credential itself, or a record made of its members, is rendered the same ways, that it
  finds them in every form bytes are printed in, and that the walk reaches what a delegate captured without
  invoking it.
- The reader of the documents, on its own, with texts the library never writes: documents that lack a
  member, have one too many, have members in another order or of another type, a value nested deeper than
  the library allows, and five expected documents cut at every byte and with every byte replaced by each of
  13 others, more than 50000 texts. Each is read or reported as a `TwdiwInternalException`, and nothing else
  is thrown.
- The parts around the calls: the names of the folder and of the file of the native library for a table of
  platforms, the folders that are searched, that the library the tests run with is the one in the folder of
  the platform, an initialization that 32 threads ask for at the same moment and that runs once, one that
  fails and is reported to every later caller, a call that wrote no document and a size no buffer has.
- Threads: 16 threads and 32 tasks run every case at the same moment, the threads 4 times and the tasks
  twice, with the texts as bytes and as strings in turn, 16128 calls of which 4736 are status list checks,
  and each document is compared.
- Memory: every case runs 250 more times after a warm-up, 32000 calls with some misuse among them, and the
  working set of the process may grow by 64 MiB.

What that does and does not show:

- The memory test is coarse. Without a leak the working set grew by 3 to 8 MiB. With the release of the work
  buffer, of the buffer of the document or of the copy of the text taken out, it grew by 3.2 GiB, 785 MiB
  and 113 MiB, and the test failed each time. With the release of the copy of the status list or of the
  nonce taken out it grew by 22 MiB and 8 MiB, and the test passed: it misses a leak of a few hundred bytes
  for each call, and it cannot tell memory the runtime holds from memory the calls hold.
- The sanitizers of gcc 11 follow every allocation, and were run once, by hand, with .NET 8 and .NET 11: the
  native library built with `CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"` and
  `LDFLAGS="-fsanitize=address,undefined"`, and the address sanitizer preloaded into the test process with
  `LD_PRELOAD` and `ASAN_OPTIONS=detect_leaks=0:handle_segv=0:allocator_may_return_null=1`. Every test but
  the memory test ran without a report, and a work buffer made too small on purpose was reported as a heap
  buffer overflow. The leak detector was off. The sanitizers are not part of the workflow, and valgrind was
  not used.
- Two changes made on purpose, in a copy, were each caught: with the time cut off at 32 bits 32 tests
  failed, and with the last byte of a credential left out 72 comparisons of the shared test data failed.
  Three more were caught by the tests of logging: the document kept in a private field of a result, the
  document kept behind a function in a field, and the credential exposed as a public property.
- The thread test shows correct results under concurrency on one machine. It is not a proof that no race
  exists.
- No test proves the one-time initialization of the C library itself. That two threads never build the
  tables of the inflater at the same time follows from `Lazy<T>`, see [Threads](#threads). The test of the
  initialization uses a stand-in for the step.
- The defects are tested through the reader of the documents and with stand-ins. No test makes the C library
  itself write no document, and no test makes an allocation fail.
- That a library of the same name on `LD_LIBRARY_PATH` is not loaded, and the message for a library that is
  missing, were checked by hand with a program that uses the package, once with the real library in place and
  once with it taken away. No test of the build covers it.
- The package was used by hand, and is used by the workflow, from a console program away from the checkout
  that restores it from a folder and from no other source, see [consumer-check.sh](consumer-check.sh).
- The examples of this file are not compiled by the build. They were compiled and run once, by hand.
- The workflow of the repository builds the native library, restores in locked mode, builds with warnings
  as errors, checks the formatting with `dotnet format`, runs the tests, packs and runs the consumer check,
  with the SDK of .NET 8, of .NET 10 and of .NET 11 on x86-64 Linux with gcc, and with the SDK of .NET 11 on
  arm64 Linux, arm64 and x86-64 macOS and x86-64 Windows. The release workflow runs the consumer check
  against the package of five platforms with the SDK of .NET 8 on each of them. With a newer SDK the tests,
  which target .NET 8, run on the runtime of that SDK. Outside the workflow these were run, each with an SDK
  unpacked into a folder of its own: SDK 8.0.428 with the runtime 8.0.34 and SDK 11.0.101 with the runtime
  11.0.1, with gcc 11 on x86-64 Linux. .NET 10 runs in the workflow only, and .NET 9 was not run. See
  [Platforms](#platforms) for what else was not run.
- The C sources of the library are compiled as C99 without extensions, as its CMake build compiles them, and
  gcc 11 gave no warning with `-Wall -Wextra`. The C# sources are built with nullable reference types, the
  recommended analyzers of the SDK at their latest level and every warning as an error, a missing
  documentation comment included. The tests turn off CA1861, which would move each array a test compares
  with from where it is used to a field.

## License

Apache License 2.0. See [LICENSE](LICENSE). The package includes third-party material in compiled form, see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
