# twdiw-verify for Rust

Rust binding of [twdiw-verify](../../README.en.md), the C library for verifying Taiwan Digital Identity Wallet
(數位憑證皮夾) credentials. It carries the C library compiled in, so a credential that is accepted from C is
accepted here, and one that is refused is refused with the same result code.

- One crate, `twdiw-verify`, with no dependency at run time. Its only build dependency is
  [cc](https://crates.io/crates/cc), which runs the C compiler.
- The C sources are compiled when the crate is built. That needs a C compiler and nothing else: no CMake and
  no library installed beforehand.
- Offline. The binding never opens a connection: status lists and keys are downloaded by the caller.
- A check that fails is a result, never an error.
- The functions can be called from several threads at once, and the results can be sent to and shared with
  other threads.
- All unsafe code is in one private module, the one that calls the C library.

## Requirements

Rust 1.85 and newer, with cargo, and a C compiler that cc finds, such as gcc or clang.

The versions the tests are meant for are Rust 1.85 and the current stable release, on x86-64 Linux, and
the current stable release also on arm64 Linux, arm64 and x86-64 macOS and x86-64 Windows with MSVC. See
[Tests](#tests) for what was run.

## Installing

The crate is on crates.io:

```bash
cargo add twdiw-verify
```

The published crate carries a copy of the C sources, so it builds with nothing but a C compiler, as a
checkout does. [RELEASING.md](../../RELEASING.md) describes how a release is made.

## Using it from a checkout

To try a change, the crate is used from a checkout of the repository, as a path dependency:

```toml
[dependencies]
twdiw-verify = { path = "../twdiw-verify/bindings/rust" }
```

cargo downloads cc and what it needs, compiles the C sources in [lib](../../lib) where they are and links them
into the crate. The tests run in the folder of the crate:

```bash
cd bindings/rust
cargo test
```

A packaged crate carries a copy of the C sources, of the shared test data and of the `VERSION` file in its
`vendor` folder, so it builds and is tested on a machine that does not have the repository.
`vendor-sources.sh` makes that folder from the files git tracks, so a file has to be added to git before it is
packaged, and the build prefers the folder whenever it is there. Remove it after packaging: while it is there
a build in the checkout compiles the copy and not the sources in `lib`, which cargo says in a warning.

The build after the script ran compiles the copy, and the build after the folder was removed compiles the
sources in `lib` again. cargo cannot watch for a folder that does not exist yet, so the script marks
`build.rs` as changed when it makes the folder. A `vendor` folder made another way is used from the next
build that runs the build script, which `touch build.rs` brings about.

```bash
./vendor-sources.sh
cargo package --allow-dirty
rm -rf vendor
```

`--allow-dirty` is needed because the `vendor` folder is not committed.

### Build profiles

cargo compiles the C sources with the optimization level of the profile, so a build with the `dev` profile,
which `cargo build` and `cargo test` use, compiles them without optimization. The checks are the same and the
time is not. Measured on x86-64 Linux with gcc 11 on a Core i7-1265U, as the mean of 200 calls with the
samples of the shared test data:

| Call | `dev` profile | `release` profile |
|------|---------------|-------------------|
| `verify_credential` | 2.80 ms | 0.35 ms |
| `verify_presentation` | 5.62 ms | 0.73 ms |

That is about 8 times slower. A program that verifies in volume while it is built with the `dev` profile,
such as a service under its own tests, optimizes this crate alone with an override in its own `Cargo.toml`,
or in the `Cargo.toml` of its workspace:

```toml
[profile.dev.package.twdiw-verify]
opt-level = 3
```

With it the same calls took 0.38 ms and 0.79 ms. The rest of the program keeps the `dev` profile.

## Usage

Every function is synchronous. The first call prepares the C library, see [Threads](#threads).

Every text a function takes, which is the credential, the presentation, the status list, the key, the
audience, the nonce and the members of a status entry, is anything that gives bytes: a `&str`, a `String`, a
`&[u8]` or a `Vec<u8>`, see [Time and text](#time-and-text). The time, the clock skew, the input limit and
what a presentation is checked against are set in the options of the call.

Each example below is complete and runs as written from the root of the repository. Its inputs are samples of
the [shared test data](../../testdata/README.md), and its `now` is a time those samples are valid at. A
service sets the current time instead, or leaves `now` out. `cargo test` compiles every example of this file,
see [Tests](#tests).

### A credential

```rust,no_run
use std::fs;

use twdiw_verify::{verify_credential, CredentialOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let credential_text = fs::read_to_string("testdata/inputs/credential.txt")?;
    let options = CredentialOptions::new().now(1781000000);
    let result = verify_credential(credential_text.trim_end(), &options)?;

    match result.credential() {
        Some(credential) => {
            println!(
                "{} {:?} {}",
                credential.issuer(),
                credential.types(),
                credential.expires_at()
            );

            for claim in credential.claims() {
                println!("{} {:?} {}", claim.name(), claim.value(), claim.raw_value());
            }
        }
        None => println!("{} {}", result.error_name(), result.message()),
    }

    Ok(())
}
```

### A presentation

The audience is the `client_id` of the request the verifier sent to the wallet, and the nonce is the `nonce`
of that request, new for every request. Both are set in the options, which borrow them.

```rust,no_run
use std::fs;

use twdiw_verify::{verify_presentation, PresentationOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let presentation_text = fs::read_to_string("testdata/inputs/presentation.txt")?;
    let request_nonce = String::from("n-0S6_WzA2Mj");
    let options = PresentationOptions::new()
        .audience("https://verifier.example/api/oidvp/response")
        .nonce(&request_nonce)
        .now(1781000000);
    let result = verify_presentation(presentation_text.trim_end(), &options)?;

    match result.presentation() {
        Some(presentation) => {
            for credential in presentation.credentials() {
                println!("{} {:?}", credential.issuer(), credential.claims());
            }
        }
        None => println!("{} {}", result.error_name(), result.message()),
    }

    Ok(())
}
```

`skip_audience_check(true)` and `skip_nonce_check(true)` accept a presentation made for any audience or with
any nonce, and the audience or the nonce may then be left out. Without the audience check a presentation made
for one verifier is accepted by another, and without the nonce check a presentation that was seen once is
accepted again until it expires. Skipping a check has to be a deliberate choice. Options that set no audience
or no nonce while its check is not skipped are misuse, and the call gives `Error::MissingAudience` or
`Error::MissingNonce`. An empty text in its place reaches the library, which refuses the presentation with
`TWDIW_ERROR_INVALID_ARGUMENT`.

### A status list

This is the offline half of the revocation and suspension check. The caller downloads the list from the
address a status entry of a verified credential names, obtains the key the list is signed with, and asks for
one entry at a time.

```rust,no_run
use std::fs;

use twdiw_verify::{check_status_list, verify_credential, CredentialOptions, StatusListOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let credential_text = fs::read_to_string("testdata/inputs/credential.txt")?;
    let trusted_key_set = fs::read_to_string("testdata/inputs/status-keys.json")?;
    let downloaded_status_lists = [
        (
            "https://issuer.example/api/status-list/ExampleMemberCredential/r0",
            fs::read_to_string("testdata/inputs/status-list-revocation.json")?,
        ),
        (
            "https://issuer.example/api/status-list/ExampleMemberCredential/s0",
            fs::read_to_string("testdata/inputs/status-list-suspension.txt")?,
        ),
    ];
    let result = verify_credential(
        credential_text.trim_end(),
        &CredentialOptions::new().now(1781000000),
    )?;

    if let Some(credential) = result.credential() {
        for entry in credential.status() {
            let Some((_, status_list)) = downloaded_status_lists
                .iter()
                .find(|(address, _)| *address == entry.list())
            else {
                println!(
                    "Not accepted: the list of {} was not downloaded.",
                    entry.purpose()
                );
                continue;
            };
            let status = check_status_list(
                status_list.trim_end(),
                trusted_key_set.trim_end(),
                entry.list(),
                entry.index(),
                entry.purpose(),
                &StatusListOptions::new().now(1781000000),
            )?;

            if status.set() {
                println!(
                    "Not accepted: {} is set or could not be checked ({}).",
                    entry.purpose(),
                    status.error_name()
                );
            } else {
                println!("The {} bit is not set.", entry.purpose());
            }
        }
    }

    Ok(())
}
```

`set()` is false only when the check succeeded and the bit of the entry is 0. On every failure it is true, so
a caller that reads `set()` alone fails closed. The key is the JSON text of one JSON Web Key or of a JSON Web
Key Set. With a set, `key_id` of the options chooses the key, and when it is left out the key id the status
list names is used.

`version()` gives the version of the C library the crate was built from, which is also the version of the
crate.

## Results

A result is read through its methods and cannot be changed. Every result has `valid()`, `error_name()`,
`error_code()`, `message()` and `json()`:

| Method | Meaning |
|--------|---------|
| `valid()` | True only when the result code is `TWDIW_SUCCESS`. |
| `error_name()` | The name of the result code, such as `TWDIW_ERROR_INVALID_SIGNATURE`. It does not change between versions, so it can be compared. |
| `error_code()` | The result code as an `i32`. |
| `message()` | A sentence for people. It may be reworded. |
| `json()` | The JSON document exactly as the C library wrote it, as `&[u8]`. Every binding gives the same document for the same input, byte for byte. `json_text()` is the same document as a `&str`. |

Next to those, a `CredentialResult` has `credential()`, a `PresentationResult` has `presentation()` and a
`StatusListResult` has `set()`. `credential()` and `presentation()` give `None` when `valid()` is false:
nothing from a text the library refused is handed out. When `valid()` is true they hold what the text says:

- A `Credential` has `issuer()`, `subject()`, `id()`, `not_before()`, `expires_at()`, `types()`, `schema()`,
  `status()`, `holder_public_key()` and `claims()`.
- A `Presentation` has `holder()`, `audience()`, `nonce()`, `id()`, `not_before()`, `expires_at()`,
  `holder_public_key()` and `credentials()`, a slice of credentials with the methods above.

**Holder.** `holder()` is the `sub` the issuer signed into the credentials. Every credential of a presentation
must have the same one, byte for byte: a presentation whose credentials name the holder by two different
identifiers is refused with `TWDIW_ERROR_HOLDER_MISMATCH`. One key can be written as more than one `did:key`,
so to recognize the same holder across presentations, for a limit per person or to find a repeat, compare
`holder_public_key()`, which is the stable identity of the holder key. A presentation in which two credentials
have the same issuer-signed header and payload is refused with `TWDIW_ERROR_DECODING`, whatever their
disclosures or the encoding of their signature.

`credential()` and `presentation()` lend what was verified. `into_credential()` and `into_presentation()`
take it out of the result instead, as an `Option<Credential>` and an `Option<Presentation>`, so a caller that
keeps the verified data does not clone it. The rest of the result, the document included, is dropped with
that, so read `json()` first when it is needed.

Every type is `Clone`, `Debug`, `PartialEq`, `Send` and `Sync`.

**Logging.** A result is safe to print. What it gives through `json()`, `json_text()`, `credential()`,
`presentation()`, `into_credential()` and `into_presentation()` is not.

In Rust, data leaves a value through its `Debug`, which `{:?}`, `{:#?}`, `dbg!`, `assert_eq!`, `unwrap` on an
`Err` and the logging macros use, through its `Display` and through its public fields. The crate has no
serialization, and the language has no reflection. What is guaranteed for a result, and tested for each of
the three kinds:

- **`Debug`.** The three result types implement it by hand. It writes the type, the validity, the name of the
  result code and the result code, and two dots for what is left out, such as
  `CredentialResult { valid: false, error_name: "TWDIW_ERROR_INVALID_SIGNATURE", error_code: 6, .. }`, with every
  flag: `{:?}`, `{:#?}`, `{:x?}` and a width or a precision.
- **`Display`.** `{}` and `to_string()` give the same without the quotation marks and the dots:
  `CredentialResult { valid: false, error_name: TWDIW_ERROR_INVALID_SIGNATURE, error_code: 6 }`.
- **No public field.** A result has none, and the type that holds the document inside the crate has no
  `Debug` at all, so a derived one cannot print it by accident.
- **In every nesting.** A value that holds a result prints it through the `Debug` of the result: a reference,
  a `Box`, an `Rc`, an `Arc`, a `Mutex`, an `Option`, a `Result`, a `Vec`, an array, a tuple, a `HashMap`, a
  `BTreeMap`, and a struct or an enum of the caller with a derived `Debug`. A clone of a result prints as the
  result does.
- **A failed `assert_eq!` shows less.** Two results that differ only in what they disclose are not equal, and
  an `assert_eq!` on them fails with the same text printed for both sides, because `Debug` is redacting.
  Compare what `json()` gives to see the difference.

What is not guaranteed:

- `Credential`, `Presentation`, `Claim`, `StatusEntry` and `Value` derive `Debug`, and they are what the
  caller asked for. Printing one of them, or the bytes and the text `json()` and `json_text()` give, writes
  everything in it: the claims, the identifiers of the issuer and of the holder, and the key of the holder.
  Only results are safe to log.
- Code that reads the memory of a value with `unsafe`, a debugger and a memory dump find what a result holds.

**Claims.** `claims()` keeps the order of the disclosures in the credential. Each `Claim` has `name()`,
`value()` and `raw_value()`. `raw_value()` is the JSON text of the value as the issuer wrote it, but for the
white space outside its strings. `value()` is that text read into a `Value`, an enum of the crate with the
variants `Null`, `Bool`, `Integer`, `Float`, `String`, `Array` and `Object`. An object keeps its members in
order as pairs of name and value, so a member name that is repeated stays repeated. A number is not always
kept exactly: a whole number that fits in an `i64` is an `Integer`, and every other number is a `Float`,
which loses digits or becomes infinite outside the range of a double. Read `raw_value()` when the value is
needed exactly.

**Errors.** A function gives an `Error` for misuse and when memory runs out: `Error::InputTooLong` for a text
longer than the [input limit](#input-limit), `Error::MaxInputLengthOutOfRange` for a limit beyond the largest
one, `Error::ClockSkewOutOfRange` for a clock skew beyond `MAX_CLOCK_SKEW`, `Error::MissingAudience` and
`Error::MissingNonce` for a presentation whose options name none while the check is on, and
`Error::OutOfMemory` when there is no memory for the buffers of a call. `Error` implements
`std::error::Error`, and it may get more variants, so a `match` on it needs a wildcard arm. A time cannot be
out of range, because an `i64` is exactly what the library takes.

```rust
use twdiw_verify::{
    verify_credential, verify_presentation, CredentialOptions, Error, PresentationOptions,
};

fn main() -> Result<(), Error> {
    let options = CredentialOptions::new().now(1781000000);
    let refused = verify_credential("not a credential", &options)?;

    assert!(!refused.valid());
    assert_eq!(refused.error_name(), "TWDIW_ERROR_DECODING");
    assert!(refused.into_credential().is_none());

    let misused = verify_presentation("not a presentation", &PresentationOptions::new());

    assert_eq!(misused, Err(Error::MissingAudience));

    Ok(())
}
```

**Defects.** `Error::Internal` is apart from the others. It means the C library did what it never does: its
one-time initialization failed, a call wrote no document, or the document is not one the library writes. That
is a defect of the library or of the binding, not a fault of what the caller handed in, and it is worth
reporting. It is an error and not a panic, so a service is not stopped by it: the call verified nothing and
is to be treated as a failure. The error carries the result code of the library and nothing from the input.
A failed initialization is kept, and every later call gives the same error.

One panic is left in the crate, and no input reaches it: `version()` panics when the version compiled into
the C library is not UTF-8.

## Time and text

- **The time is given, not read.** `now` is the current time in seconds since the Unix epoch, as an `i64`. It
  reaches the library as the full 64 bit number it is: nothing is cut off at 32 bits. Only when the options
  set no `now` is the clock of the platform read, in whole seconds rounded down. A negative time is handed to
  the library, which refuses it with `TWDIW_ERROR_INVALID_ARGUMENT`.
- **Times in a result are `i64`.** `not_before()` and `expires_at()` are written in full by the library and
  read in full.
- **`clock_skew`** is the number of seconds the clock may differ from the clock of the issuer and of the
  wallet, as a `u32` from 0 to `MAX_CLOCK_SKEW`, 86400, which is one day. A larger one is refused with
  `Error::ClockSkewOutOfRange`. It is 0 when not set, which is what the wallet verifier applies.
- **Texts are compared as bytes.** The lengths the library gets are numbers of bytes, not of characters.
  Nothing is normalized: an audience in another Unicode normalization form is another audience.
- **A `str` is always well-formed.** Rust does not let a `str` hold a surrogate or anything else UTF-8 does
  not encode, so there is no string for the binding to refuse or to repair. The bytes of the `str` are what
  the library gets.
- **Bytes are handed over unchanged.** A `&[u8]` reaches the library as it is, with no copy. This is the way
  to verify a text exactly as it was received from the network: hand over the bytes that arrived and not a
  `String` decoded from them with `String::from_utf8_lossy`, which replaces what is not UTF-8. Bytes that are
  not UTF-8 are for the library to refuse, with a result.

```rust,no_run
use std::fs;

use twdiw_verify::{verify_credential, CredentialOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let received_bytes = fs::read("testdata/inputs/credential.txt")?;
    let result = verify_credential(
        received_bytes.trim_ascii_end(),
        &CredentialOptions::new().now(1781000000),
    )?;

    println!("{} {}", result.valid(), result.error_name());

    Ok(())
}
```

## Input limit

Each text handed to a call may have up to `max_input_length` bytes, which is 1 MiB when not set
(`DEFAULT_MAX_INPUT_LENGTH`, 1048576). A longer text is refused with `Error::InputTooLong`, which names the
text and the limit, before anything is allocated for it. The limit applies to each text on its own: the
credential, the presentation, the status list, the key, the key id, the audience, the nonce and the members
of a status entry.

```rust,no_run
use std::fs;

use twdiw_verify::{verify_credential, CredentialOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let credential_text = fs::read_to_string("testdata/inputs/credential.txt")?;
    let options = CredentialOptions::new()
        .now(1781000000)
        .max_input_length(64 * 1024);
    let result = verify_credential(credential_text.trim_end(), &options)?;

    println!("{} {}", result.valid(), result.error_name());

    Ok(())
}
```

`max_input_length` is a number from 0 to `LARGEST_MAX_INPUT_LENGTH`, which is 4 MiB (4194304). A wallet
credential or presentation is a few kilobytes and a status list a few tens of kilobytes, so a service that
takes texts from outside does well to lower the limit. The limit exists because of what a text costs, see
[Memory](#memory).

## Threads

The C library has one step that must come before any other in a program with threads: it builds the tables of
its inflater. The crate takes that step through a `std::sync::OnceLock` before the first call that verifies or
checks, whichever thread makes it. A thread that arrives while another one builds the tables waits until they
are built, so no thread reaches the library before that.

This holds by construction and not because a caller or another part of the crate remembers it. The step and
every call of the C library are in one private module, the C function that takes the step is declared unsafe
there, and each safe function of that module goes through the `OnceLock` before it calls the library. No test
covers it, see [Tests](#tests).

After that every function can be called from several threads at the same time. Each call has its own
buffers, and the library keeps no other state. Nothing is locked while the C library works, so the calls of
several threads run in parallel.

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
  is not looked up unless the caller calls `check_status_list` for it.
- **The schema.** The schema identifier is returned and not checked.

## Memory

Each call allocates two buffers with the allocator of the program, of the sizes the library asks for, and
releases them before it returns, also when it gives an error or panics. The buffers are sized for the worst
case of a text of the given length. On a 64 bit platform that is about 94 bytes for each byte of a
credential, 143 for each byte of a presentation, and for a status list 51 for each byte of the list and 48 for
each byte of the key. The document is then copied once, out of its buffer into memory of its own length,
which becomes the `String` the result keeps.

The buffers belong to the call. Nothing is shared between calls or kept for the next one, so calls that run
at the same time each hold their own buffers, and the memory a service needs is the size for one call times
the number of calls it lets run at once. These are the sizes the library asked for on x86-64 Linux, for texts
that are as long as the limit allows:

| Call | At the default limit of 1 MiB | At the largest limit of 4 MiB |
|------|-------------------------------|-------------------------------|
| `verify_credential` | 98567223 bytes, 94.0 MiB | 394265655 bytes, 376.0 MiB |
| `verify_presentation` | 149961479 bytes, 143.0 MiB | 599800583 bytes, 572.0 MiB |
| `check_status_list`, with a list and a key of that length | 103874727 bytes, 99.1 MiB | 415301799 bytes, 396.1 MiB |

Sixteen threads that each verify a presentation of 1 MiB therefore ask for about 2.2 GiB together. The buffers
are not cleared, so the system backs only the pages the library writes to, which for a text that is refused
early is a small part of them. A service bounds the total by lowering `max_input_length` and by limiting how
many calls run at once.

When a buffer cannot be allocated the call gives `Error::OutOfMemory` and leaves nothing behind. That covers
the two buffers of the call, which are the large allocations, and the copy of the document. The typed result
is not small next to the document: its size is proportional to it. Every text of the document is held once
more as a `String` of the result, and the value of a claim twice, as its text and as a `Value`. Those
allocations follow the rule of every Rust program: when one of them fails, the program stops.

## Tests

`cargo test`, run in `bindings/rust`, builds the crate and runs:

- Every case of the [shared test data](../../testdata/README.md) through the binding, comparing the bytes of
  `json()` with the expected document. One of the cases has a status list whose compressed data ends early,
  which takes the inflater through its `longjmp`.
- The typed interface: the shape of the results, times beyond 32 bits and negative times, an audience and a
  nonce outside ASCII, bytes that are not UTF-8, the value of a claim as text and as a `Value`, the input
  limit and misuse.
- The reader of the documents, on its own, with texts the library never writes: documents that lack a
  member, a value nested deeper than the library allows, and a valid document cut at every character and with
  every character replaced. Each is read or refused, and none makes the reader panic.
- The defects: a call that writes no document, a length beyond the buffer, a document the library never
  writes and an initialization that fails each give `Error::Internal`. The C library does none of these, so
  the tests put a stand-in in its place inside the crate.
- Logging: a valid result of each of the three kinds is held in 16 ways and printed with 9 renderings of
  `Debug`, 432 combinations, and in 5 ways with 4 renderings of `Display`, 60 more. In none of them is a claim
  value, a claim name, an identifier of the issuer or of the holder, the key of the holder, the identifier of
  the credential or the document found, as text, as escaped text, as decimal numbers or as hexadecimal
  digits. Base64 is not searched for, because nothing in the standard library writes it. A control shows that
  the search finds each of them in every rendering of a credential, of a text and of its bytes.
- Threads: 16 threads run every case 6 times at the same moment, 12096 calls of which 3552 are status list
  checks, and each document is compared. Another test, alone in its program, starts 16 threads whose first
  act is to check a status list, and compares each document.
- Memory: every case runs 40 more times after a warm-up, 5120 calls with the misuse among them, and the
  resident set size the system reports may grow by 2 MiB. Another test starts itself again with its address
  space limited to 512 MiB and must get `Error::OutOfMemory` for the largest presentation, and a working
  library afterwards. Both measure on Linux only.
- The examples in the documentation of the crate, and the examples of this file. The ones that read the
  shared test data by a path from the root of the repository are compiled and not run, and the others are
  run.

What that does and does not show:

- The memory test is coarse. It catches a call that keeps its buffers or its result, and misses a leak of a
  few bytes for each call. valgrind follows every allocation, and four of the test programs were run under
  valgrind 3.18.1 once, by hand: the unit tests, the shared test data, the typed interface and the threads
  whose first act is a status list check. It reported no invalid read or write, no use of uninitialized
  memory and no lost block. The 592 bytes in 2 blocks that were left at exit belong to the runtime of the
  test program. The other thread test and the memory test were not run under it, and valgrind is not part of
  the workflow.
- The thread tests show correct results under concurrency on one machine. They are not a proof that no race
  exists.
- No test covers the one-time initialization. That two threads never build the tables of the inflater at the
  same time is guaranteed by construction, see [Threads](#threads), and not by a test. The test whose threads
  start with a status list check shows that threads which arrive during the first call all wait, go on and
  get the right document. It would pass without the initialization as well: the tables are the ones for the
  fixed codes of the inflater, and every status list of the shared test data is compressed with dynamic
  codes, which do not read them. A test that fails on that race every time cannot be written, and
  ThreadSanitizer, which could observe it, needs a nightly toolchain and was not used.
- The declarations of the C functions are written by hand in `src/ffi.rs` and no tool compares them with the
  C header. The tests call every one of them.
- Miri does not run code that calls C, so it was not used.
- The workflow of the repository builds and tests the crate with Rust 1.85 and the current stable release on
  x86-64 Linux with gcc, and with the stable release on arm64 Linux with gcc, arm64 and x86-64 macOS with
  Apple clang and x86-64 Windows with MSVC, from a checkout and from a packaged crate unpacked away from it,
  and runs clippy and rustfmt on stable. The test of running out of memory runs on Linux only. Outside the
  workflow these were run: Rust 1.93.0 and 1.85.1 with gcc 11 on x86-64 Linux. Windows with the GNU toolchain,
  32 bit platforms, cross compilation and targets without `std` were not run, and nothing here proves that the
  crate builds or works there. The crate needs `std` and an allocator.
- The C sources of the library are compiled as C99 without extensions, as its CMake build compiles them, and
  gcc 11 gave no warning.

## License

Apache License 2.0. See [LICENSE](LICENSE). The crate includes third-party material, see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
