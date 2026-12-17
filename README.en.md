<p align="center"><b>twdiw-verify</b></p>

<p align="center">
An independent, embeddable verifier for Taiwan Digital Identity Wallet (數位憑證皮夾) credentials and presentations.
</p>

<p align="center">
<a href="README.md">繁體中文</a> · <b>English</b>
</p>

<p align="center">
<a href="https://github.com/Biglup/twdiw-verify/actions/workflows/unit-test.yml"><img src="https://github.com/Biglup/twdiw-verify/actions/workflows/unit-test.yml/badge.svg" alt="Build and Unit Tests"></a>
<a href="https://github.com/Biglup/twdiw-verify/actions/workflows/static-code-analysis.yml"><img src="https://github.com/Biglup/twdiw-verify/actions/workflows/static-code-analysis.yml/badge.svg" alt="Static Code Analysis"></a>
<a href="https://github.com/Biglup/twdiw-verify/actions/workflows/formal-verification.yml"><img src="https://github.com/Biglup/twdiw-verify/actions/workflows/formal-verification.yml/badge.svg" alt="Formal Verification"></a>
<a href="https://github.com/Biglup/twdiw-verify/actions/workflows/valgrind.yml"><img src="https://github.com/Biglup/twdiw-verify/actions/workflows/valgrind.yml/badge.svg" alt="Memory Leak Detection"></a>
<a href="MISRA.md"><img src="https://img.shields.io/badge/MISRA-C%3A2012-blue" alt="MISRA C:2012"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-green" alt="Apache 2.0"></a>
</p>

---

> **Unofficial.** twdiw-verify is an independent implementation. It is not affiliated with or endorsed by the
> Ministry of Digital Affairs.

## What it is

twdiw-verify performs the cryptographic checks a verifier must make on what a Taiwan Digital Identity Wallet
sends: an issued credential, or a presentation of one or more credentials signed by the holder's device.

- **Portable C99**, no heap allocation, no I/O, no network, no clock of its own.
- **Six language bindings**: TypeScript, Python, Rust, Java, Go and C#.
- **One shared test suite**: 126 cases every binding reproduces byte for byte.
- **Verified against the ministry's sandbox** and the official iPhone wallet app.

## Why it exists

The wallet's published verifier is a set of Java services backed by PostgreSQL. That suits a server farm. It
does not suit a door reader, a kiosk, a backend written in Go or Node, or an auditor who wants to check one
credential offline.

twdiw-verify is the **checking step** of a verifier, extracted into a small library you can embed anywhere.
Your application keeps its own transport, storage and policy, and calls the library to decide whether what
the wallet sent is authentic.

```mermaid
flowchart LR
    I["Issuer"] -- "credential (SD-JWT)" --> W["Wallet app<br/>iOS / Android"]
    W -- "presentation (VP)" --> A["Your application"]
    A -- "text + time" --> L["twdiw-verify"]
    L -- "verdict + verified claims" --> A
    A -. "fetch" .-> R["Trust registry"]
    A -. "fetch" .-> S["Status lists"]
```

The library never touches the network. Your application fetches the trust registry entry and the status list,
and the library verifies what you give it. See [docs/architecture.md](docs/architecture.md).

## Engineering rigor

The library is held to the standards of safety-critical software.

| Practice | What it means here |
|----------|--------------------|
| [MISRA C:2012](https://misra.org.uk/) | Every source in `lib/src` is checked by the cppcheck MISRA addon in CI. Zero violations; each deviation is justified in [MISRA.md](MISRA.md). |
| [CBMC](https://www.cprover.org/cbmc/) bounded proofs | Nine model-checking proofs show the parsers are free of out-of-bounds access, overflow and undefined shifts for every input within stated bounds. |
| Verified cryptography | ES256 and SHA-256 come from [HACL\*](https://github.com/hacl-star/hacl-star), formally verified in F\*. No cryptography is written by hand. |
| [libFuzzer](https://llvm.org/docs/LibFuzzer.html) | Nine fuzzers, each reaching the success path from an empty corpus. |
| [AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html) and [UBSan](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html) | The full test suite runs under both on every change. |
| [Valgrind](https://valgrind.org/) | Memory errors and leaks checked in CI. |
| Static analysis | cppcheck and clang-tidy, warnings as errors. |
| Test vectors | [Wycheproof](https://github.com/C2SP/wycheproof) for ES256, RFC 7515 known answers, and the shared test data. |
| Privacy by construction | A verification result never prints, logs or serializes what the credential discloses, in any binding. |

Details, bounds and how to run each check: [docs/assurance.md](docs/assurance.md).

## When to use it

| Situation | Fit |
|-----------|-----|
| A backend in Node, Python, Go, Rust, Java or .NET that receives presentations | Good: use a binding |
| A door reader, kiosk, handheld or other embedded device | Good: C99, no heap, about 6 to 8 KB of stack |
| A second, independent check next to the ministry's verifier modules | Good |
| Auditing or analyzing credentials offline | Good: the command line tool |
| You want someone else to run the whole verifier for you | Use the ministry's hosted service instead |

Integration patterns and a checklist of what your application must still do:
[docs/integration.md](docs/integration.md).

## What it checks, and what it leaves to you

| Checked by the library | Left to your application |
|------------------------|--------------------------|
| Issuer signature (ES256), key taken from the issuer's `did:key` | Whether the issuer is trusted (registry lookup) |
| Validity period, with a clock skew you choose | Supplying the current time |
| Every disclosed claim matches a digest the issuer signed | Which claims your use case requires |
| Holder binding: the presentation is signed by the credential's holder key | Generating and storing the nonce |
| Audience and nonce of the presentation | Fetching status lists and the key they are signed with |
| Revocation and suspension, against a status list you supply | Trusting the status list key |
| | The credential schema |

## Quick start

### C

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cmake --install build --prefix /usr/local
```

```c
#include <twdiw/twdiw.h>

#define MAX_LENGTH 8192U

static char                      text[TWDIW_CREDENTIAL_MAX_TEXT_SIZE(MAX_LENGTH)];
static twdiw_json_token_t        tokens[TWDIW_CREDENTIAL_MAX_TOKENS(MAX_LENGTH)];
static twdiw_sd_jwt_disclosure_t disclosures[TWDIW_CREDENTIAL_MAX_DISCLOSURES(MAX_LENGTH)];

twdiw_error_t
check(const char* credential_text, size_t length, int64_t now)
{
  twdiw_verify_workspace_t workspace  = { 0 };
  twdiw_credential_t       credential = { 0 };

  workspace.text             = text;
  workspace.text_size        = sizeof(text);
  workspace.tokens           = tokens;
  workspace.tokens_size      = sizeof(tokens) / sizeof(tokens[0]);
  workspace.disclosures      = disclosures;
  workspace.disclosures_size = sizeof(disclosures) / sizeof(disclosures[0]);

  return twdiw_credential_verify(credential_text, length, now, NULL, &workspace, &credential);
}
```

No allocation happens inside the library: the workspace is yours, and the result points into it.

### Command line

```bash
cmake -S . -B build -DTOOLS_ENABLED=ON && cmake --build build
./build/tools/twdiw-verify-cli credential.txt
./build/tools/twdiw-verify-cli presentation.txt --audience "<client_id>" --nonce "<nonce>"
```

Full reference: [docs/command-line.md](docs/command-line.md).

## Language bindings

Every binding wraps the same C entry point, [`twdiw/simple/simple.h`](lib/include/twdiw/simple/simple.h), and
reproduces the [shared test data](testdata/) byte for byte.

| Language | Package | Technology | Minimum | Guide |
|----------|---------|------------|---------|-------|
| TypeScript / JavaScript | `@biglup/twdiw-verify` | WebAssembly | Node 20.11 | [bindings/typescript](bindings/typescript/README.md) |
| Python | `twdiw-verify` | cffi | Python 3.10 | [bindings/python](bindings/python/README.md) |
| Rust | `twdiw-verify` | Native, build script | Rust 1.85 | [bindings/rust](bindings/rust/README.md) |
| Java / Kotlin | `io.biglup:twdiw-verify` | JNI | Java 11 | [bindings/java](bindings/java/README.md) |
| Go | `github.com/Biglup/twdiw-verify/bindings/go` | cgo | Go 1.21 | [bindings/go](bindings/go/README.md) |
| C# / F# | `Biglup.TwdiwVerify` | P/Invoke | .NET 8 | [bindings/dotnet](bindings/dotnet/README.md) |

<details>
<summary><b>TypeScript</b></summary>

```ts
import { init, verifyCredential } from "@biglup/twdiw-verify";

await init();
const result = verifyCredential(credentialText, { now: Math.floor(Date.now() / 1000) });
const credential = result.credential();

if (credential !== null) {
  console.log(credential.issuer, credential.claims);
} else {
  console.log(result.errorName, result.message);
}
```
</details>

<details>
<summary><b>Python</b></summary>

```python
from twdiw_verify import verify_credential

result = verify_credential(credential_text, now=1781000000)
credential = result.credential()

if credential is not None:
    print(credential.issuer, credential.claims)
else:
    print(result.error_name, result.message)
```
</details>

<details>
<summary><b>Rust</b></summary>

```rust
use twdiw_verify::{verify_credential, CredentialOptions};

let result = verify_credential(credential_text, &CredentialOptions::new().now(1781000000))?;

match result.credential() {
    Some(credential) => println!("{} {:?}", credential.issuer(), credential.claims()),
    None => println!("{} {}", result.error_name(), result.message()),
}
```
</details>

<details>
<summary><b>Java</b></summary>

```java
CredentialOptions options = CredentialOptions.builder().now(1781000000L).build();
CredentialResult result = TwdiwVerify.verifyCredential(credentialText, options);

result.credential().ifPresentOrElse(
    credential -> System.out.println(credential.issuer() + " " + credential.claims().size()),
    () -> System.out.println(result.errorName() + " " + result.message()));
```
</details>

<details>
<summary><b>Go</b></summary>

```go
options := &twdiwverify.CredentialOptions{Now: twdiwverify.At(1781000000)}
result, err := twdiwverify.VerifyCredential(credentialBytes, options)
if err != nil {
	return err
}

if credential := result.Credential(); credential != nil {
	fmt.Println(credential.Issuer, credential.Claims)
} else {
	fmt.Println(result.ErrorName(), result.Message())
}
```
</details>

<details>
<summary><b>C#</b></summary>

```csharp
CredentialResult result = TwdiwVerifier.VerifyCredential(credentialText, new CredentialOptions { Now = 1781000000 });
Credential? credential = result.GetCredential();

Console.WriteLine(credential is null
    ? $"{result.ErrorName} {result.Message}"
    : $"{credential.Issuer} {credential.Claims.Count}");
```
</details>

Adding a language: [bindings/ADDING-A-BINDING.md](bindings/ADDING-A-BINDING.md).

## Example verifiers

[examples/](examples/README.md) holds a small verifier service in Python and in TypeScript: it shows a QR code,
receives a presentation from the wallet, verifies it with the binding and stores the result in SQLite. A mock
wallet drives both through 22 end-to-end scenarios in CI.

## Status

| | |
|---|---|
| Version | 0.1.0. Pre-1.0: the API may still change. |
| Tested platforms | Linux on x86-64 and arm64, macOS on arm64 and x86-64, and Windows on x86-64: CI builds and tests the C library and every native binding on all five on every change. Compilers: gcc and clang on Linux, Apple clang on macOS, MSVC and MinGW-w64 gcc on Windows. |
| Real-data validation | One sandbox credential, its status list, and a presentation from the iPhone wallet app, December 16, 2026. |
| Not yet validated on real data | A revoked credential, a suspension list, a presentation from the Android app. |
| Packages | CI publishes each release from its tag: `@biglup/twdiw-verify` on npm, `twdiw-verify` on PyPI and crates.io, `io.biglup:twdiw-verify` on Maven Central, `Biglup.TwdiwVerify` on NuGet, and the Go module `github.com/Biglup/twdiw-verify`. See [RELEASING.md](RELEASING.md). Each binding can also be built from source, as its README describes. |

## Documentation

| Document | Contents |
|----------|----------|
| [docs/architecture.md](docs/architecture.md) | How the library fits with the wallet, issuers and your application, with diagrams |
| [docs/integration.md](docs/integration.md) | Deployment patterns, responsibilities, and an integration checklist |
| [docs/assurance.md](docs/assurance.md) | MISRA, proofs, fuzzing, sanitizers: what each covers and how to run it |
| [docs/platform.md](docs/platform.md) | Link-time symbols, threads, stack use and tested platforms |
| [docs/command-line.md](docs/command-line.md) | The `twdiw-verify-cli` tool |
| [docs/credential-format.md](docs/credential-format.md) | The wire format of credentials, presentations and status lists |
| [docs/testing-with-the-sandbox.md](docs/testing-with-the-sandbox.md) | Running real sandbox credentials through the library |
| API reference | Build with `doxygen docs/Doxyfile`; output in `build/docs/html` |

## Contributing

Formatting uses clang-format 15: `CLANG_FORMAT=/usr/bin/clang-format-15 ./scripts/run-clang-format.sh`. Enable
the pre-commit hook with `git config core.hooksPath .githooks`. Every change runs the full CI described in
[docs/assurance.md](docs/assurance.md).

## License

Apache License 2.0. See [LICENSE](LICENSE). Third-party components and their licenses:
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
