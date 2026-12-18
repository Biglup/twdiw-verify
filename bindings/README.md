# Language bindings

Each folder here makes the library usable from one language. A binding adds no checks of its own and takes
none away: it hands the input to the C library and gives back what the library answered.

| Language | Folder | State |
|----------|--------|-------|
| TypeScript and JavaScript | [typescript](typescript) | Available. Runs the library as WebAssembly in Node, browsers, Deno and Bun. |
| Python | [python](python) | Available. Compiles the library into an extension module when the package is installed. |
| Rust | [rust](rust) | Available. Compiles the library into the crate when it is built, with no dependency at run time. |
| Java and Kotlin | [java](java) | Available. Compiles the library into a native library the jar carries, reached through JNI, with no dependency at run time. |
| Go | [go](go) | Available. Compiles the library into the package through cgo when it is built, with no dependency outside the standard library. |
| C# and .NET | [dotnet](dotnet) | Available. Compiles the library into a native library the package carries, reached through P/Invoke, with no dependency at run time. |

Bindings for other languages are planned.
[ADDING-A-BINDING.md](ADDING-A-BINDING.md) is the guide for writing one.

## Rules every binding follows

1. **Wrap only `twdiw/simple/simple.h`.** [That header](../lib/include/twdiw/simple/simple.h) is the interface
   for bindings: its functions take numbers and texts with a length and answer with one JSON document. A
   binding calls nothing else of the library.
2. **Reproduce the shared test data byte for byte.** The tests of a binding run every case of
   [testdata/manifest.json](../testdata/manifest.json) and compare the document of each with the expected
   output, see [testdata/README.md](../testdata/README.md). A binding hands out that document unchanged, next
   to whatever typed result it builds from it.
3. **No network.** A binding never opens a connection. Status lists and keys are downloaded by the caller,
   and trust in an issuer or in a key stays with the caller.
4. **Explicit time.** The current time is an argument, a signed 64 bit number of seconds that reaches the
   library unchanged. A binding may read the clock only when the caller leaves the time out.
5. **Failures are results, not exceptions.** A credential, a presentation or a status list that is refused is
   a result that says why. Exceptions, or what the language has in their place, are for misuse, for a text
   beyond the input size limit and for running out of memory.
6. **UTF-8 and byte lengths.** A string of the language is encoded as UTF-8 and its length is given in bytes.
   Nothing is normalized.
7. **Well-formed Unicode or bytes, never repaired.** Every text is accepted as a string of the language and as
   bytes. Bytes reach the library unchanged, which is how a caller verifies a text exactly as it was received.
   A string that is not well-formed Unicode, such as one with a surrogate without its pair, is refused as
   misuse: a binding never replaces, drops or otherwise repairs what it is given, because two different texts
   would then compare as equal.
8. **A default input size limit with an explicit override.** A binding refuses a text that is longer than a
   default limit before it allocates anything for it, and says in the error what the limit is and how to change
   it. The default is 1 MiB of UTF-8 for each text, and the caller can lower or raise it for a call. The work
   buffer is many times the size of the text, so without a limit one large input takes the memory of a
   service.
9. **Buffers of the size the library asks for.** The work buffer and the buffer of the document have the sizes
   the `get_work_size` and `get_json_size` functions give, and both are released on every path.
10. **Initialize before threads.** Where the language has threads, the binding calls
    `twdiw_simple_initialize` once, from one thread, before any other thread can reach the library.

## Conventions of the typed interface

The rules above say what a binding does. These say how its interface is spelled, so that a caller who knows
one binding knows the next. A new binding follows them.

1. **One member holds what was verified.** Every result carries the validity, the error name, the error
   code, the message and the document. On success the verified data is reached through one member named for
   what was verified: `credential` for a credential and `presentation` for a presentation. That member is
   absent or null whenever the result is not valid. The result of a status list check has no such member,
   because one boolean is all it tells: it carries `set` next to the common fields, and `set` is true on every
   failure. The verified data is reached through that one accessor in every binding. Its fields are never put
   directly on the result, also where the idiom of the language is a discriminated union, because that
   conflicts with the fifth convention.
2. **Options keep the polarity and the meaning of the C layer.** They are skip audience check, skip nonce
   check, clock skew, now and maximum input length, spelled in the casing of the language, such as
   `skip_audience_check` and `skipAudienceCheck`. The two switches are off unless the caller sets them, and
   setting one skips its check. A binding does not turn a switch around, as a `check_audience` option would,
   and does not give an option another name.
3. **The raw JSON is always available.** Every result hands out the document exactly as the library wrote it,
   as its bytes through `json` and as a string through `jsonText`: `json()` and `json_text()` in Python and
   Rust, `json()` and `jsonText()` in TypeScript and Java, `JSON()` and `JSONText()` in Go, `GetJson()` and
   `GetJsonText()` in C#. It is never built again from the typed result.
4. **A defect is an error, never an abort.** A binding never aborts the process or raises a failure that
   cannot be caught because of something the C layer returned, such as an initialization that fails, a call
   that writes no document or a document the library never writes. Such a condition is reported through the
   ordinary error mechanism of the language, apart from misuse, and carries nothing from the input.
5. **A result is safe to print and to serialize.** However a result is held, on its own or inside another
   value, printing, logging or serializing it shows at most its kind, whether it is valid, the error name, the
   error code and the message, and for a status list result whether the bit is set. What a credential
   discloses, which is the document and the verified data, is read through
   methods and is never a public field, property or attribute of a result. The verified data types do
   disclose what they hold when they are printed, and they say so in their documentation.
6. **The name of the result code is `errorName`.** It is spelled in the casing of the language: `errorName` in
   TypeScript, `error_name` in Python, `error_name()` in Rust, `errorName()` in Java, `ErrorName()` in Go and
   `ErrorName` in C#. It goes with the error code, and a refused credential is a result, not an error. The
   name also keeps clear of the `error` interface of Go, the `Error` type of Rust and the exceptions of Java
   and C#. The redacted JSON that the TypeScript, Go and C# bindings write for a result keeps the key `error`
   the document uses.
