# Adding a language binding

This guide is for an engineer who knows the target language well and has not worked in this repository. It
says what a binding has to do, in which order to build it, which existing binding to copy each part from, and
how to tell that a part is done.

Read these first. They are the contract, and this guide only explains how to meet it:

- [README.md](README.md): the ten rules every binding follows and the six conventions of the typed interface.
- [lib/include/twdiw/simple/simple.h](../lib/include/twdiw/simple/simple.h): the only header a binding wraps.
- [testdata/README.md](../testdata/README.md): the shared test data a binding must reproduce byte for byte.

## 1. What a binding is

A binding makes the twelve functions of `twdiw/simple/simple.h` usable from one language. It hands texts and
numbers to the C library, gets one JSON document back, and gives the caller that document unchanged next to
a typed result built from it. The C library does all the verifying.

A binding is not a second implementation, and it adds nothing to the verdict:

| A binding does | A binding does not |
|----------------|--------------------|
| Call the functions of `simple.h` and nothing else of the library. | Parse a credential, check a signature or compare a nonce itself. |
| Encode strings as UTF-8, size and own the two buffers of a call. | Open a connection. Status lists and keys are downloaded by the caller. |
| Pass the time it is given, as 64 bits. | Keep a clock of its own. It reads the platform clock only when the caller leaves the time out. |
| Report what the library answered. | Decide whether an issuer or a key is trusted. A valid result is not a decision to accept. |

## 2. Before you start

Four choices shape everything else. This is how the six bindings made them:

| Binding | How the C code reaches the language | C sources in a checkout | C sources in a distributable package | Minimum version | Dependencies |
|---------|-------------------------------------|-------------------------|--------------------------------------|-----------------|--------------|
| [typescript](typescript) | WebAssembly. `build-wasm.sh` compiles `lib` with Emscripten 4.0.10 and embeds the module as base64 in `src/wasm.ts`, which is not committed. | Read in place from `lib`. | None. The package carries the compiled module in `dist`. | Node 20.11.1 | None at run time. |
| [python](python) | The package's own build. `setup.py` compiles the sources `build_extension.py` lists into a cffi extension module. | Read in place: `find_root` gives the repository root. | A source distribution carries a copy of the tracked files, laid out as in the repository. | CPython 3.10 | cffi at run time. |
| [rust](rust) | The package's own build. `build.rs` compiles the sources with the `cc` crate. | Read in place from `../../lib`. | `vendor-sources.sh` copies the tracked files into `vendor`, which `build.rs` prefers when it is there. | Rust 1.85 | None at run time. `cc` at build time. |
| [java](java) | A script. Maven runs `build-native.sh`, which compiles the sources and the JNI shim into one shared library the jar carries. | Read in place through the `twdiw.root` property of `pom.xml`. | `bundle-sources.sh` makes a source bundle with a `vendor` folder, and a profile of `pom.xml` switches to it. | Java 11 | None at run time. |
| [go](go) | The package's own build. cgo compiles one small C file for each library source in `internal/native`, and each includes its source by a relative path. | The module is the repository: `go.mod` is at the root. | The same. The module cache holds the whole repository. Vendoring is not supported. | Go 1.21 | None outside the standard library. |
| [dotnet](dotnet) | A script. `build-native.sh` builds a shared library into `runtimes/<runtime identifier>/native` before the managed build, and P/Invoke loads it. | Read in place from `lib`. | None. The package carries the compiled library. | .NET 8 | None at run time. |

What to take from the table:

- **Never commit a copy of the C sources in a binding folder.** In a checkout the build reads `lib` where it
  is. A package that must build elsewhere gets a copy made by a script at packaging time, into a folder
  `.gitignore` lists. The Go files in `internal/native` are not copies: each is one `#include` line.
- **Prefer the package's own build** when the build tool of the language can compile C. Use a script that
  calls the compiler when it cannot. Use the sources and options [lib/CMakeLists.txt](../lib/CMakeLists.txt)
  gives: C99 without extensions, `_DEFAULT_SOURCE`, and the vendored sources compiled without warnings.
- **Pick the oldest language version you are ready to test in CI**, and state it in the package manifest.
- **No dependency at run time** wherever the language allows it. Python needs cffi and is the one exception.
  Pin build and test dependencies to exact versions and commit the lock file.

## 3. Step by step

Build the binding in this order. Each step names what to do, where to copy from and how to know it is done.

### 3.1 Declare the functions of `simple.h` exactly

- **Do.** Declare each function with the exact widths of the header: `size_t` is the pointer-sized unsigned
  type, `now` is `int64_t`, `clock_skew` and `flags` are `uint32_t`, the result code is `int32_t`, and
  `byte_t` is `uint8_t`. Pass no struct and no callback: the header has none. Where the toolchain can check
  the declarations against the header, let it. A binding reads the name of a result code from the document,
  so it has no need to call `twdiw_simple_get_error_name`.
- **Copy from.** Python: `DECLARATIONS` in `python/build_extension.py`, which the C compiler checks against
  the header. Go: cgo includes the header itself in `go/internal/native/native.go`. Java: the Java compiler
  writes the header of the native methods and `java/src/main/c/twdiw_verify_jni.c` includes it. Rust
  (`rust/src/ffi.rs`) and .NET (`dotnet/src/Biglup.TwdiwVerify/NativeMethods.cs`) write them by hand.
- **Done when.** Every declared function is called by at least one test, and a wrong signature fails the
  build or a test.

### 3.2 Call the one-time initialization safely

- **Do.** Call `twdiw_simple_initialize` once, from one thread, before any other thread can reach the
  library. Keep its result code: a failure is reported by every later call as an internal error. Put the
  initialization and every call of the library in one private module, so that no path can skip it.
- **Copy from.** TypeScript: `init()`, which the caller awaits once. Python: at import, in
  `python/src/twdiw_verify/_library.py`, under the import lock. Rust: `OnceLock` in `prepare`,
  `rust/src/ffi.rs`. Java: the static initializer of `NativeLibrary`, the one class that declares native
  methods. Go: `sync.Once` in `prepare`, `go/internal/native/native.go`. .NET: `Lazy<int>` with
  `ExecutionAndPublication` in `OneTimeInitialization.cs`.
- **Done when.** A test with a stand-in that fails gets the internal error on that call and on every later
  one, and a test whose threads all start with a status list check passes. See 4.3 for what the second one
  does not prove.

### 3.3 Size, allocate and free the buffers

- **Do.** Ask the matching `get_work_size` and `get_json_size` function for the byte length of the input. A
  status list takes the lengths of the list and of the key, and its JSON size takes no argument. A size of
  `SIZE_MAX` means the size cannot be represented: refuse it as out of memory before asking the allocator.
  Use an allocator that reports failure instead of stopping the process, do not clear the buffers, and free
  both on every path, also when the call fails or throws.
- **Copy from.** Go: `allocate` and `readDocument` in `go/internal/native/native.go`, with `defer`. Rust:
  `allocate` with `try_reserve_exact`. .NET: `CheckSize` and `try`/`finally` in `NativeVerifier.cs`. Java:
  `allocate_buffers` and `release_buffers` in the shim. Python: `_read_document` in `_api.py`. TypeScript:
  `withBuffers` in `typescript/src/module.ts`.
- **Done when.** A saturated size gives the out of memory error of the language, a process with a limited
  address space gets that error for the largest presentation and works afterwards, and the memory test of
  4.4 passes.

```go
work, err := allocate(workSize)

if err != nil {
	return Document{}, err
}

defer C.free(work)
```

### 3.4 Pass inputs as bytes with explicit lengths

- **Do.** Accept every text as bytes and, where the language has a separate string type, as a string too.
  Give the library a pointer and a length in bytes, never in characters or UTF-16 units. Then:
  - **Never repair.** Encode a string strictly. A string that is not well-formed Unicode, such as one with a
    surrogate without its pair, is misuse. Bytes go through unchanged, and bytes that are not UTF-8 are for
    the library to refuse with a result.
  - **Copy mutable inputs.** The library reads a text more than once. Copy a mutable buffer after the limit
    check and let the library read the copy. Immutable inputs need no copy.
  - **Tell empty from missing.** A null pointer means the text is not given, which is allowed only for the
    audience and the nonce when their check is skipped and for the key id. An empty text is a non-null
    pointer with length 0.
- **Copy from.** Strict encoding: `isWellFormed` in `typescript/src/index.ts`, `_require_text` in
  `python/src/twdiw_verify/_api.py`, `countUtf8` in the Java `Arguments.java`, `Utf8Text.cs` in .NET. Copies:
  `stable` in Go, `read_text` in the Java shim, `CopyOf` in .NET. Python passes `bytes` with no copy and
  refuses `bytearray` and `memoryview`. Empty and missing: `twdiw_go_get_empty_text` and `OptionalBytes` in
  Go, `pointer` and `length` in `rust/src/ffi.rs`.
- **Done when.** Tests show that an empty key id reaches the library as an empty text and not as a missing
  one, that a string with a lone surrogate is refused as misuse in every place a string is taken, that bytes
  that are not UTF-8 give a result, and that the input is unchanged after the call.

### 3.5 Pass time as a full 64 bit value

- **Do.** Carry `now` as a signed 64 bit integer from the public interface to the C call, with no 32 bit
  integer and no floating point number in between. Hand a negative time to the library, which refuses it.
  Zero is a time: keep "no time given" apart from it, and read the clock in whole seconds only then.
  `clock_skew` takes 0 to 86400 (`TWDIW_MAX_CLOCK_SKEW`, one day), and any other value is misuse.
- **Copy from.** TypeScript takes a `number` or a `bigint` and passes a `bigint` (`toTime`). Go keeps the time
  as a `*int64` that `At` makes, so that the zero value of the options means no time.
- **Done when.** The manifest cases with a time of 2^32 or more, with the time -1 and with the clock skew
  86400 pass, and a clock skew of 86401 is refused as misuse.

### 3.6 Apply the input limits

- **Do.** Refuse a text longer than the limit before encoding it and before allocating anything. The default
  is 1048576 bytes (1 MiB) for each text, the caller may set another one for a call, and the largest one is
  4194304 bytes (4 MiB). The limit applies to every text on its own, the audience, the nonce, the key id and
  the members of a status entry included. The error names the text and the limit and says how to change it,
  and holds nothing of the text.
- **Copy from.** `DEFAULT_MAX_INPUT_LENGTH` and `LARGEST_MAX_INPUT_LENGTH` in TypeScript, Python, Rust and
  Java, `DefaultMaxInputLength` and `LargestMaxInputLength` in Go and .NET. In Go a limit of 0 means the
  default, because the zero value of the options has to work.
- **Done when.** Tests cover the default, a lower and a higher limit, a limit out of range, every text of
  every function, and a text counted in bytes and not in characters.

### 3.7 Read the result code and the document

- **Do.** Take the result code the function returns and the `json_length` it wrote. Copy exactly that many
  bytes out of the JSON buffer. A length of 0, or one that does not fit the buffer, is an internal error
  that carries the result code: with buffers of the sizes of 3.3 the library always writes a document.
- **Copy from.** `read_document` in `rust/src/ffi.rs` and `readDocument` in `go/internal/native/native.go`.
- **Done when.** A stand-in call that writes no document, and one that reports a length beyond the buffer,
  each give the internal error.

### 3.8 Build the typed result and keep the document exact

- **Do.** Build the typed result from the document, following conventions 1 to 3 and 6 of
  [README.md](README.md): the common fields, with the name of the result code as `errorName`, one member named
  `credential` or `presentation` that is absent when the result is not valid, `set` for a status list (true on
  every failure), and the raw document always available as `json` and `jsonText`. Never write
  the document again from the typed result. Read times as 64 bit integers. Give each claim value twice: as
  the exact text of the document, and parsed for convenience. The reader of the language may lose digits of
  a number or drop a repeated member name, so the raw text must not pass through it.
- **Copy from.** TypeScript (`src/document.ts`), Python (`_document.py`), Rust (`src/document.rs`) and Java
  (`Json.java`, `DocumentReader.java`) split the document into the texts of its parts themselves. Go uses
  `json.RawMessage` and `UseNumber`. .NET uses `JsonElement.GetRawText`.
- **Done when.** The raw document of every manifest case equals the expected file, the raw values of the case
  `credential_claim_white_space` equal the text in its expected document, and the reader, fed valid documents
  cut at every byte and with every byte replaced, either reads them or reports an internal error.

### 3.9 Make results opaque

Convention 5: printing, logging or serializing a result, on its own or inside another value, shows at most
its kind, validity, error name, error code and message, and `set` for a status list. The document and the
verified data are reached through methods only. What worked and what did not:

| Language | Design that holds | Tried, and leaks |
|----------|-------------------|------------------|
| TypeScript | A class with `#` private fields, `toJSON`, `toString`, the inspection method of Node, frozen. | Plain objects: every property, a getter included, is what printers and serializers read. |
| Python | The data lives in a module table with weak keys (`_VAULT`, a `WeakKeyDictionary`). `__repr__` is written by hand and pickling raises. | A dataclass (generated `repr`, `asdict`), a slot under a private name, a closure (`__closure__`). |
| Rust | `Debug` and `Display` written by hand for the result types. | `#[derive(Debug)]`, which prints every field. |
| Java | A static `WeakHashMap` keyed by the result, a final `toString`, accessors not named `get...` or `is...`, not `Serializable`. | A private field alone: reflection and field-based serializers read it. |
| Go | The data is captured by a function (`sealed` in `go/types.go`), with `String`, `GoString`, `Format`, `LogValue`, `MarshalJSON` and `MarshalText`. | An unexported field alone: `fmt` prints through it when the result sits in an unexported field of another struct. |
| C# | A `ConditionalWeakTable` keyed by the result, methods and not properties, a JSON converter the types name themselves. | A private field alone. A closure in a field: a delegate holds what it captured in a field of its own. |

A design that hides data in one language may not in another: a closure holds in Go and leaks in C# and
Python. Test the design with the tools of the language (4.5) before building on it.

- **Done when.** The leak test of 4.5 passes, and its control fails when the data is made visible.

### 3.10 Apply the error policy

| Condition | What the caller gets |
|-----------|----------------------|
| The credential, presentation or status list is refused. | A result that says why. Never an error or an exception. |
| Misuse: wrong type, ill-formed string, text beyond the limit, limit or clock skew out of range, missing audience or nonce while its check is on. | The ordinary error mechanism of the language. |
| No memory for the buffers. | The out of memory error of the language, with nothing left behind. |
| Anything unexpected from the C layer: initialization fails, no document, a document the library never writes. | A catchable internal error with the result code and nothing from the input. |

Nothing aborts the process: no panic, no failed assertion, no uncatchable error because of what the C layer
returned. The internal errors are `Error::Internal` in Rust, `ErrInternal` in Go, `TwdiwInternalException` in
Java and .NET, `RuntimeError` in Python, where a failed initialization is an `ImportError`, and `Error` in
TypeScript. Make sure a result type does not satisfy the error interface of the language by accident: the
accessor is named `ErrorName` in Go, as convention 6 names it in every binding, so that a result has no `Error`
method.

- **Done when.** Each row has a test, the stand-in tests of 3.2 and 3.7 give the internal error, and a search
  of the sources finds no abort that input or library output can reach.

### 3.11 Thread safety

- **Do.** Give each call its own buffers and keep no state but the result of the initialization. Do not hold
  a lock while the C library works. Make options and results immutable so they can be shared.
- **Copy from.** Any binding. Python relies on cffi releasing the interpreter lock during the call.
- **Done when.** The concurrency test of 4.3 passes, under the race detector where the language has one.

## 4. Testing

All of these are required. The tests of each binding are named in its README under "Tests".

### 4.1 The manifest test

Run every case of [testdata/manifest.json](../testdata/manifest.json) and compare the bytes of the raw
document with the expected file, without its final line feed. Do not parse either side. Where the language
has bytes and strings, run every case once with each. A null `audience`, `nonce` or `key_id` in a case is a
null pointer, not an empty text. Copy from `go/manifest_test.go`, `python/tests/test_manifest.py` or
`rust/tests/manifest.rs`. Also assert that the manifest itself has what the test relies on, as
`TestManifestCoversWhatBindingsGetWrong` does: accepted and refused cases, a time beyond 32 bits, a negative
time and the largest clock skew.

### 4.2 The API tests every binding has

- The version equals the [VERSION](../VERSION) file and the version of the package.
- What a valid credential and a valid presentation say, every credential of a presentation, and nothing from
  a text that is refused.
- A claim value as exact text and as a parsed value.
- A time beyond 32 bits handed over unchanged, a negative time refused by the library, a time beyond 2^53
  read in full, the time 0 against no time, and every clock skew up to one day and none beyond it.
- An audience and a nonce outside ASCII compared byte for byte, the two skip switches, and a missing audience
  or nonce.
- A status entry that is set and one that is not, the key id given or taken from the list, and fail closed:
  `set` is true on every failure.
- The input limit: default, override, every text of every function, bytes and not characters.
- Bytes that are not UTF-8, strings that are not well-formed Unicode, and each kind of misuse.

### 4.3 The concurrency test

Where the language has threads, sixteen of them run every case several times at the same moment and compare
each document. A second test
starts a fresh process whose threads all check a status list as their first act (`rust/tests/first_use.rs`,
`TestPreparesTheLibraryOnceWhenManyGoroutinesUseItFirst`). State what this shows: correct results under
concurrency on one machine. It does not prove the one-time initialization, which holds by construction (3.2).

### 4.4 The repeated-call memory test

Run every case many times after a warm-up, with misuse among the calls, and bound the growth of the memory
the process holds. Then measure what the test detects and write that down: remove one free, or add a leak of
a known size, and note whether the test fails.

| Binding | What is watched | What it was measured to detect |
|---------|-----------------|--------------------------------|
| typescript | Every allocation and release of the module's allocator. | A block that is not released. |
| python | `tracemalloc` and the peak resident set size. | A leak of about 100 bytes for each call. Smaller ones pass. |
| rust, go, java | The resident set size. | A buffer that is kept. A few bytes for each call pass. |
| dotnet | The working set. | A kept buffer or copy of a main text. A few hundred bytes for each call pass. |

A test of this kind is coarse. Say so in the README, and do not describe it as a leak detector.

### 4.5 The leak-into-logs test

Build a table of three dimensions and search every cell:

| Dimension | Values |
|-----------|--------|
| Kinds of result | Credential, presentation and status list, each valid. |
| Ways of holding | A value, a reference, public and private fields of another object, typed as the base type, in arrays, lists, maps, tuples, optionals, closures and nestings of those. |
| Ways of rendering | Every string form and format specifier, every logger and serializer of the standard library and the common third-party ones, structured logging, reflection over every field, copies and pickles. |

Search each output for the document, every claim value, a claim name, the identifiers of the issuer and the
holder, the holder key and the credential identifier, as text and in each form bytes get written in: escaped,
hexadecimal, decimal, Base64. Add a **control**: the same search over the verified data rendered the same
ways must find every needle in every rendering. Without the control an empty search proves nothing. The six
bindings run between 492 and 1950 combinations; see `go/redaction_test.go`, `python/tests/test_redaction.py`
and `RedactionTests.cs`.

### 4.6 Mutation checks to run by hand

Make each change in a scratch copy and confirm that tests fail. Do not commit it.

| Change | What must break |
|--------|-----------------|
| Truncate `now` to 32 bits on its way to the library. | The manifest cases and the API tests with a time of 2^32 or more. In .NET 32 tests failed. |
| Drop the last byte of an input. | Manifest comparisons. In .NET 72 of 252 failed with the last byte of a credential left out. |
| Remove one free: the work buffer, the JSON buffer, a text copy. | The memory test. Record which ones it misses. |
| Keep the document in an ordinary private field. | The leak test. |

### 4.7 Sanitizers

Where the toolchain allows it, run the tests once with the C sources built with
`-fsanitize=address,undefined -fno-sanitize-recover=all`, and record in the README what ran and what did not.
Go, Java and .NET did this by hand through `CGO_CFLAGS` or `CFLAGS`, and Rust ran four test programs under
valgrind. Use the checks the runtime offers in the workflow: Go runs with `-race` and both `cgocheck` modes,
and Java with `-Xcheck:jni`.

## 5. Packaging and CI

**Packaging**

- **Version.** Take it from [VERSION](../VERSION). Python and .NET read the file at build time. Where the
  manifest must hold a literal, as in `Cargo.toml`, `pom.xml` and `package.json`, a test compares the three:
  the file, the manifest and `twdiw_simple_get_version`, and
  [scripts/release-version.py](../scripts/release-version.py) must check and set that literal too.
- **License and notices.** The package carries `LICENSE` and `THIRD-PARTY-NOTICES.md`, which covers HACL\*
  and puff. Five bindings keep a copy of both in their folder. The Go binding is the repository module and
  uses the files at the root.
- **Published from CI only.** A binding is published by
  [release.yml](../.github/workflows/release.yml) when a version tag is pushed, and from nowhere else. The
  manifest carries what the registry requires, and no credential is ever in the repository: the jobs that
  publish use trusted publishing where the registry offers it, or secrets of the environment `release`. A
  new binding adds a job that builds its package, one that installs that package from the file and checks it
  on every platform the package serves, and one that publishes it, and describes the setup of its registry
  in [RELEASING.md](../RELEASING.md). Build steps that only a release needs, such as signing, stay out of the
  normal build, as the profiles of `pom.xml` do.
- **A self-contained source package from tracked files only.** The script that gathers the C sources asks
  `git ls-files` (`rust/vendor-sources.sh`, `java/bundle-sources.sh`, `python/setup.py`) and takes
  `lib/include`, `lib/src`, `lib/external`, `testdata` and `VERSION`. Test the package away from the
  repository: unpack it in a temporary folder and run the whole test suite there. Where the package is a
  binary, as in .NET, a small program away from the checkout uses it (`dotnet/consumer-check.sh`).

**The workflow**, `.github/workflows/binding-<name>.yml`. Copy
[binding-rust.yml](../.github/workflows/binding-rust.yml) or
[binding-python.yml](../.github/workflows/binding-python.yml):

- **Triggers.** `pull_request` (opened, synchronize, reopened) and `push` to `main`, ignoring tags.
- **Path filters**, the same list for both: `bindings/<name>/**`, `lib/**`, `testdata/**`, `VERSION` and the
  workflow file itself.
- **Matrix.** The minimum version and a current one on x86-64 Linux, with `fail-fast: false`: Node 20.11.1,
  22 and 24, Python 3.10 and 3.14, Rust 1.85 and stable, Java 11 and 25, Go 1.21 and 1.27, .NET 8, 10 and
  11. A binding that compiles C also runs the current version on `ubuntu-22.04-arm`, `macos-15`,
  `macos-15-intel` and `windows-2022`, with bash as the shell of every step and the line endings git stores
  checked out on Windows.
- **Steps.** Print the tool versions, build, test, run the linter and the formatter of the language, package,
  and test the package away from the checkout. Use the lock file: `npm ci`, `cargo build --locked`,
  `dotnet restore --locked-mode`, `GOFLAGS` set to `-mod=readonly`.
- **Actions.** Pin a third-party action to a full commit hash with the version in a comment, as
  `binding-typescript.yml` does for the Emscripten setup action.

**Local runs.** Isolate the package manager from developer or corporate configuration: run it with a clean
environment and an explicit public source, so that a personal or corporate configuration file cannot
redirect it. The .NET and Java bindings have this in the tree. [dotnet/NuGet.Config](dotnet/NuGet.Config)
clears every inherited source and names one, and `Directory.Build.props` tells the build to read that file and
no other. In [java/.mvn](java/.mvn), `maven.config` makes Maven use `settings.xml` there as both the user and
the global settings file, and that file sends every repository to Maven Central. Java takes `user.home` from
the operating system account, not from `HOME`, so setting `HOME` to another folder does not hide a personal
Maven configuration. The other bindings have no such file, so pass the equivalent on the command line when you
run them locally.

**Optional.** [examples/SPEC.md](../examples/SPEC.md) describes the example verifier service. An example for
the new binding must follow it, and gets a job in
[examples.yml](../.github/workflows/examples.yml) that runs [e2e/run.py](../e2e/run.py) against it.

## 6. Lessons from the six bindings

Each line is something that went wrong and the rule that prevents it.

- With no input size limit, one large input made the WebAssembly memory grow for good. **Refuse a text
  beyond the limit before allocating (3.6).**
- A text encoder replaced unpaired surrogates, so two different expected nonces matched one presentation.
  **Encode strictly and refuse ill-formed strings (3.4).**
- No shared case reached the error path of the inflater until `status_list_deflate_stream_cut_short` was
  added. **When a path has no case, add one to the shared data, not to one binding.**
- A leak test claimed a sensitivity it did not have. **Measure a detector by injecting what it should detect,
  and state the number (4.4).**
- A fuzz target or test that never reached the success path looked green. **Assert that both accepted and
  refused inputs occur (4.1).**
- A binding aborted on unexpected output from the C layer. **Unexpected output is a catchable internal error
  (3.10).**
- A source bundling script included untracked files. **Gather sources with `git ls-files` (5).**
- A platform folder was named from the raw operating system name. **Map the name to a fixed set and refuse the
  rest, as `platform` in `NativeLibrary.java` does, and test the mapping as a table.**
- A result type satisfied the error interface of the language because of an accessor's name. **Check the
  names of accessors against the interfaces the language gives meaning to (3.10).**
- Results that redacted their string form still leaked through structured logging and reflection. **Test
  every way of rendering, not only the string form (4.5).**
- A design that hid data in one language did not hide it in another. **Test the design in the target
  language. Do not assume it carries over (3.9).**
- A workflow file was invalid, so its job never ran and the list of checks looked green without it.
  **Confirm that the jobs of the new workflow appear among the checks of the pull request.**
- A build tool picked up a personal configuration and contacted a private package repository. **Run package
  managers with a clean environment and an explicit public source (5).**

## 7. Checklist before opening a pull request

Rules and conventions

- [ ] The binding calls only functions of `twdiw/simple/simple.h`.
- [ ] No network access, no trust decision, no clock read unless the time is left out.
- [ ] Every text is taken as bytes and as a string, lengths are UTF-8 bytes, nothing is repaired or normalized.
- [ ] The default limit is 1 MiB, the largest 4 MiB, and the limit is checked before any allocation.
- [ ] Buffers have the sizes the library asks for, saturated sizes are refused, both are freed on every path.
- [ ] Initialization runs once before any other call, and its failure is kept.
- [ ] Results follow conventions 1 to 6 of [README.md](README.md), with the option names of convention 2.
- [ ] A refusal is a result, misuse is an ordinary error, a defect is a catchable error, nothing aborts.

Tests

- [ ] The manifest test passes for all cases, with bytes and with strings.
- [ ] The API tests of 4.2 are present.
- [ ] The concurrency test and the first-use test pass.
- [ ] The memory test passes, and its sensitivity was measured and written down.
- [ ] The leak test covers kinds by ways of holding by ways of rendering, with a control.
- [ ] The mutation checks of 4.6 were run by hand and each broke what it should.
- [ ] Sanitizers were run where the toolchain allows, or the README says they were not.

Packaging

- [ ] The version comes from `VERSION`, and a test compares it with the library.
- [ ] `LICENSE` and `THIRD-PARTY-NOTICES.md` are in the package.
- [ ] Nothing is published but by `release.yml`, and no credential is in the repository.
- [ ] `release.yml` builds the package, checks the built file on every platform it serves, and publishes it,
      and `RELEASING.md` describes the setup of its registry.
- [ ] No copy of the C sources is committed, and build output is in `.gitignore`.
- [ ] The source package is built from tracked files only and passes its tests away from the repository.

CI

- [ ] `.github/workflows/binding-<name>.yml` has the triggers, path filters and matrix of section 5.
- [ ] Third-party actions are pinned to a commit.
- [ ] The new workflow's jobs appear in the pull request's checks and pass.
- [ ] After the build and the tests, `git status` shows no change in the checkout.

Documentation

- [ ] `bindings/<name>/README.md` has the sections of the other bindings: requirements, building, usage,
      results, logging, time and text, input limit, threads, memory, platforms, tests, license.
- [ ] The README states what was run and what was not: versions, platforms, tools.
- [ ] The table of [README.md](README.md) and the tables of the root `README.md` (Traditional Chinese) and `README.en.md` list
      the binding.

## 8. Updating the bindings when `simple.h` or the JSON shape changes

The shared test data is the contract. A change to the header or to the document is done when every binding
reproduces the new expected files, and not before.

What changes together, in one pull request:

1. **The header and the library**: `lib/include/twdiw/simple/simple.h`, `lib/src/simple/simple.c` and the
   unit tests in `lib/tests/simple`.
2. **The shared test data**, through the scripts and never by hand. New or changed cases come from
   `scripts/generate-test-credentials.py`, which writes the inputs and the manifest. The expected documents
   come from `scripts/update-testdata-expected.sh`, which runs the command line tool on every case and stops
   when a document does not hold the result its case names. Read the differences before keeping them.
3. **Every binding.**

   | Change | What to touch in each binding |
   |--------|-------------------------------|
   | A function or a parameter is added or changed. | The declarations (3.1), the call, the options and their documentation. |
   | A member of the document is added, renamed or reordered. | The document reader, the typed result, the reader tests with malformed documents, and the README. |
   | A manifest member is added. | The test data loader of each binding, such as `python/tests/testdata.py`. |
   | A C source file is added to the library. | Each source list: `build_extension.py`, `build.rs`, the two `build-native.sh` scripts and a new include file in `go/internal/native`. `build-wasm.sh` finds the sources itself. |
   | A size function changes. | Nothing, if the binding sizes its buffers from the helpers. Update the memory figures in each README. |

4. **The documentation**: [README.md](README.md) if a rule or a convention changes, and the root `README.md`
   and `README.en.md` where they describe the layer.

A binding that cannot be updated at the same time fails its manifest test, and its workflow runs because its
path filters include `lib/**` and `testdata/**`. Do not relax a manifest comparison to get a green run: fix
the binding, or hold the change.
