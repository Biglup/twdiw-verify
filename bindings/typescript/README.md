# @biglup/twdiw-verify

TypeScript and JavaScript binding of [twdiw-verify](../../README.en.md), the C library for verifying Taiwan Digital
Identity Wallet (數位憑證皮夾) credentials. It runs the C library as WebAssembly, so a credential that is accepted
from C is accepted here, and one that is refused is refused with the same result code.

- One ES module with type declarations and no runtime dependencies.
- The WebAssembly module is embedded in the JavaScript, so nothing is fetched and no file is read at run
  time. There is nothing to compile on the side of the user of the package.
- Offline. The binding never opens a connection: status lists and keys are downloaded by the caller.
- A check that fails is a result, never an exception.

## Requirements

Node 20.11.1 and newer. The tests run on Node 20.11.1 and on the current versions of Node 22 and Node 24.

The engine needs WebAssembly, BigInt and the legacy WebAssembly exception handling proposal, which the module
uses for the `setjmp` and `longjmp` of the inflater. Engines with that proposal are Node 17 and newer, Chrome
95 and newer, Firefox 100 and newer and Safari 15.2 and newer. Only Node was tested: browsers, Deno and Bun
are expected to run the same module, and nothing here proves that they do. The module does not run in
wasmtime or wazero, which do not implement the legacy proposal.

A page with a content security policy has to allow WebAssembly, which is what `'wasm-unsafe-eval'` does.

## Installing

The package is on npm. A release published by the release workflow carries provenance. Version 0.1.0 does
not: it was published by hand.

```bash
npm install @biglup/twdiw-verify
```

The package carries the compiled module, so installing it compiles nothing. To try a change, build it from a
checkout. [RELEASING.md](../../RELEASING.md) describes how a release is made.

## Building from a checkout

The WebAssembly module is not committed: it is built from the C sources in [lib](../../lib). Building needs
[Emscripten](https://emscripten.org) 4.0.10 on the `PATH`, or named by the `EMCC` variable, and Node with npm.

```bash
cd bindings/typescript
npm ci
npm run build
```

`npm run build` runs [build-wasm.sh](build-wasm.sh), which compiles the module and embeds it as base64 in
`src/wasm.ts`, and then the TypeScript compiler, which writes the package to `dist`. The tests and the type
check need that build:

```bash
npm run typecheck
npm test
```

To use the build from another package, install the folder, or pack it and install the archive:

```bash
npm install /path/to/twdiw-verify/bindings/typescript
```

## Usage

Call `init` once and wait for it. Every other function is synchronous.

Every text a function takes, which is the credential, the presentation, the status list, the key, the
audience, the nonce and the members of a status entry, is a `string` or a `Uint8Array` of its UTF-8 bytes, see
[Time and text](#time-and-text).

### A credential

```ts
import { init, verifyCredential } from "@biglup/twdiw-verify";

await init();

const result = verifyCredential(credentialText, { now: Math.floor(Date.now() / 1000) });
const credential = result.credential();

if (credential !== null) {
  console.log(credential.issuer, credential.types, credential.expiresAt);

  for (const claim of credential.claims) {
    console.log(claim.name, claim.value, claim.rawValue);
  }
} else {
  console.log(result.errorName, result.message);
}
```

`console.log(result)` is safe and `console.log(credential)` is not, see [Logging](#logging).

### A presentation

The audience is the `client_id` of the request the verifier sent to the wallet, and the nonce is the `nonce`
of that request, new for every request.

```ts
import { init, verifyPresentation } from "@biglup/twdiw-verify";

await init();

const result = verifyPresentation(presentationText, {
  audience: "https://verifier.example/api/oidvp/response",
  nonce: requestNonce,
  now: Math.floor(Date.now() / 1000)
});

for (const credential of result.presentation()?.credentials ?? []) {
  console.log(credential.issuer, credential.claims);
}
```

`skipAudienceCheck` and `skipNonceCheck` accept a presentation made for any audience or with any nonce.
Without the audience check a presentation made for one verifier is accepted by another, and without the nonce
check a presentation that was seen once is accepted again until it expires. Skipping a check has to be a
deliberate choice. A presentation checked with no audience or no nonce, while the check is not skipped, is
refused with `TWDIW_ERROR_INVALID_ARGUMENT`.

### A status list

This is the offline half of the revocation and suspension check. The caller downloads the list from the
address a status entry of a verified credential names, obtains the key the list is signed with, and asks for
one entry at a time.

```ts
import { checkStatusList, init } from "@biglup/twdiw-verify";

await init();

for (const entry of credential.status) {
  const result = checkStatusList({
    list: downloadedStatusList,
    key: trustedKeySet,
    statusList: entry.list,
    statusIndex: entry.index,
    statusPurpose: entry.purpose,
    now: Math.floor(Date.now() / 1000)
  });

  if (result.set) {
    console.log(`Not accepted: ${entry.purpose} is set or could not be checked (${result.errorName}).`);
  }
}
```

`set` is `false` only when the check succeeded and the bit of the entry is 0. On every failure it is `true`,
so a caller that reads `set` alone fails closed. `key` is the JSON text of one JSON Web Key or of a JSON Web Key
Set. With a set, `keyId` chooses the key, and when it is left out the key id the status list names is used.

## Results

Every result has these properties:

| Property | Meaning |
|----------|---------|
| `type` | The kind of result: `CredentialResult`, `PresentationResult` or `StatusListResult`. It tells the results apart where a value can be any of them. |
| `valid` | `true` only when the result code is `TWDIW_SUCCESS`. |
| `errorName` | The name of the result code, such as `TWDIW_ERROR_INVALID_SIGNATURE`. It does not change between versions, so it can be compared. |
| `errorCode` | The result code as a number. |
| `message` | A sentence for people. It may be reworded. |

A status list result also has `set`. Everything else is read through methods:

| Method | Gives |
|--------|-------|
| `json()` | The JSON document exactly as the C library wrote it, as a `Uint8Array` of its UTF-8 bytes. Every binding gives the same document for the same input, byte for byte. Each call gives a new copy, which the caller may change. |
| `jsonText()` | The same document as a string. |
| `credential()` | Of a credential result: what the credential says, or `null` when `valid` is `false`. |
| `presentation()` | Of a presentation result: what the presentation says, or `null` when `valid` is `false`. |

Nothing from a text the library refused is handed out. What was verified is plain data:

- A `Credential` has `issuer`, `subject`, `id`, `notBefore`, `expiresAt`, `types`, `schema`, `status`,
  `holderPublicKey` and `claims`.
- A `Presentation` has `holder`, `audience`, `nonce`, `id`, `notBefore`, `expiresAt`, `holderPublicKey` and
  `credentials`, an array of credentials with the members above.

**Holder.** `holder` is the `sub` the issuer signed into the credentials. Every credential of a presentation
must have the same one, byte for byte: a presentation whose credentials name the holder by two different
identifiers is refused with `TWDIW_ERROR_HOLDER_MISMATCH`. One key can be written as more than one `did:key`,
so to recognize the same holder across presentations, for a limit per person or to find a repeat, compare
`holderPublicKey`, which is the stable identity of the holder key. A presentation in which two credentials
have the same issuer-signed header and payload is refused with `TWDIW_ERROR_DECODING`, whatever their
disclosures or the encoding of their signature.

The types are exported: `CredentialResult`, `PresentationResult`, `StatusListResult` and the ones they are
made of. The result classes are exported as types only: a result is made by the binding, and it is
frozen. So is what `credential()` and `presentation()` give, down to each credential, claim and parsed `value`:
every call gives the same object, and changing any part of it throws a `TypeError` in strict mode code and has
no effect otherwise.

**Claims.** `claims` keeps the order of the disclosures in the credential. Each claim has `name`, `value` and
`rawValue`. `rawValue` is the JSON text of the value as the issuer wrote it, but for the white space outside
its strings. `value` is what `JSON.parse` makes of that text, which is not always the same thing: a number
outside the range of a double loses digits or becomes infinite, and of a member name an object holds twice
only the last value is kept. Read `rawValue` when the value is needed exactly.

**Exceptions.** A function throws only when it is misused or when memory runs out: an `Error` when `init` was
not called, a `TypeError` for an argument of the wrong type and for a string that is not well-formed Unicode,
and a `RangeError` for a time, a clock skew or an input limit out of range, for a text longer than the
[input limit](#input-limit) and for memory that ran out.

### Logging

A result is safe to print and to serialize. What it gives through `json()`, `jsonText()`,
`credential()` and `presentation()` is not.

What is guaranteed for a result, and tested for each of the three kinds on Node 20.11.1 and Node 24:

- **As text.** `String(result)`, a template literal and `toString()` give the kind, the validity, the name of
  the result code and the result code, such as
  `CredentialResult { valid: false, errorName: TWDIW_ERROR_INVALID_SIGNATURE, errorCode: 6 }`.
- **`console.log` and `util.inspect`.** They print that same text. A result has the method Node asks an object
  for its own text with, and Deno and Bun ask with the same name. With `customInspect: false` and
  `showHidden: true` Node prints the properties of the table above and nothing else.
- **`JSON.stringify`.** A result is written as
  `{"type":"CredentialResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}`, with the names the
  document of the library uses. It is not that document. A logger that serializes its arguments with
  `JSON.stringify` writes this. The .NET binding with System.Text.Json and the Go binding with
  `encoding/json` write the same summary. The Java binding does not: Gson writes the fields of a result,
  named `errorName` and `errorCode`, with `message` as well.
- **Enumeration and copies.** The document and the verified data are private fields of the class, written
  with `#`. They are not properties, so `Object.keys`, `Object.entries`, `for..in`, `Reflect.ownKeys`, the
  spread operator, `Object.assign`, `structuredClone` and the structured clone format of `node:v8` find the
  properties of the table above and nothing else. A copy made that way has those properties and no methods.
- **In every nesting.** All of this holds however a result is reached: in a property of an object or of an
  `Error`, as its `cause`, in an array, a `Map`, a `Set`, a class, behind a getter, a `Proxy` or a `Promise`.

What is not guaranteed:

- `Credential`, `Presentation`, `Claim` and `StatusEntry` are plain objects, and they are what the caller
  asked for. Printing, logging or serializing one of them, or what `json()` and `jsonText()` give, writes
  everything in it: the claims, the identifiers of the issuer and of the holder, and the key of the holder. Only results
  are safe to log.
- A debugger shows private fields, and so does the console of the developer tools of a browser. Code that
  calls the methods of the objects it is given gets what the methods give.
- The inspection of Deno, of Bun and of browsers was not tested.

The methods that hand out the document and the verified data read private fields, so they work on the result
itself only. Called through a `Proxy` of a result they throw a `TypeError`, which is how the language guards
private fields. Read what is needed from the result before it is wrapped by a library that makes proxies,
such as a reactive store.

**Why methods.** The properties of an object are what printers, loggers and serializers read, and a getter is
a property: `util.inspect` shows its value when asked to, and code that walks the properties of an object and
of its prototypes reads it. So what a credential discloses is behind methods, and a result is not a
discriminated union with the fields of the credential on it.

**Why `errorName`.** It is the name of a result code, paired with `errorCode`, and a refused credential is a
result, not an error. Every binding gives it under that name, in the case of its language. `JSON.stringify`
writes it as `error`, the name the document of the library uses.

## Time and text

- **The time is given, not read.** `now` is the current time in seconds since the Unix epoch, as a `number`
  or a `bigint`. It reaches the library as a full 64 bit number: nothing is cut off at 32 bits. A `number`
  must be a safe integer, and a time beyond 2^53 is given as a `bigint`. Only when `now` is left out is the
  clock of the platform read. A negative time is handed to the library, which refuses it with
  `TWDIW_ERROR_INVALID_ARGUMENT`.
- **Times in a result are `bigint`.** `notBefore` and `expiresAt` are written in full by the library, and an
  issuer may set one beyond 2^53.
- **`clockSkew`** is the number of seconds the clock may differ from the clock of the issuer and of the
  wallet, from 0 to 86400, which is one day. It is 0 when left out, which is what the wallet verifier applies.
- **Texts are compared as UTF-8, byte for byte.** A string is encoded as UTF-8 before it is handed to the
  library, and the lengths the library gets are numbers of bytes, not of UTF-16 units. Nothing is
  normalized: an audience in another Unicode normalization form is another audience.
- **A string must be well-formed Unicode.** A string with a surrogate without its pair has no UTF-8 encoding,
  and an encoder would put U+FFFD in its place, so that two different nonces would compare as equal. Such a
  string is refused with a `TypeError`. Nothing is repaired.
- **Bytes are handed over unchanged.** A `Uint8Array`, which a Node `Buffer` is, reaches the library as it
  is. This is the way to verify a text exactly as it was received from the network: hand over the bytes that
  arrived and not a string decoded from them, because decoding replaces what is not UTF-8. Bytes that are
  not UTF-8 are for the library to refuse, with a result.

```ts
const result = verifyCredential(receivedBytes, { now: Math.floor(Date.now() / 1000) });
```

## Input limit

Each text handed to a call may have up to `maxInputLength` bytes of UTF-8, which is 1 MiB when left out
(`DEFAULT_MAX_INPUT_LENGTH`, 1048576). A longer text is refused with a `RangeError` that names the limit,
before it is encoded and before anything is allocated for it. The limit applies to each text on its own: the
credential, the presentation, the status list, the key, the key id, the audience, the nonce and the members
of a status entry.

```ts
const result = verifyCredential(credentialText, { maxInputLength: 64 * 1024 });
```

`maxInputLength` is a whole number from 0 to `LARGEST_MAX_INPUT_LENGTH`, which is 4 MiB (4194304). A wallet
credential or presentation is a few kilobytes and a status list a few tens of kilobytes, so a service that
takes texts from outside does well to lower the limit. The limit exists because of what a text costs, see
[Memory](#memory).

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
  is not looked up unless the caller calls `checkStatusList` for it.
- **The schema.** The schema identifier is returned and not checked.

## Memory

Each call allocates its buffers in the memory of the WebAssembly module and releases them before it returns,
also when it throws. The buffers are sized for the worst case of a text of the given length: about 58 bytes
for each byte of a credential and 87 for each byte of a presentation, and less for a status list.

The memory of the module starts at 4 MiB and grows when a call needs more. A WebAssembly memory is never given
back, so the module keeps the size of its largest call until the page or the process ends. With the default
input limit of 1 MiB that is at most about 90 MiB, after a presentation, an audience and a nonce of 1 MiB
each. The memory is capped at 384 MiB when the module is built, which is what the heaviest call needs at the
largest input limit of 4 MiB: about 360 MiB. Beyond the cap an allocation fails and the call throws a
`RangeError`.

The stack of the module is 256 KiB. The heaviest case of the shared test data uses about 42 KB of it. A call
that needed more than the whole stack would stop with a WebAssembly trap, which is a
`WebAssembly.RuntimeError`, and could not overwrite the data of the module.

## Tests

`npm test` runs every case of the [shared test data](../../testdata/README.md) through the binding, with its
texts as strings and again as bytes, and compares the bytes `json()` gives for each result with the
expected document. Some of the cases hold the same text in two Unicode normalization forms, so a document
that was normalized on the way does not pass, and one has a status list whose compressed data ends early,
which takes the inflater through its `longjmp`. Then come the tests of the typed interface: the shape of the
results, times beyond 32 bits and negative times, an audience and a nonce outside ASCII, strings that are not
well-formed Unicode, bytes that are not UTF-8, the input limit, misuse, and repeated calls with a watch on the
allocator of the module, which is also made to fail at every allocation of a call.

The tests of [logging](#logging) take a valid result of each of the three kinds, hold it in 24 ways and write
each with 15 renderings, 1080 combinations: `String`, a template literal, `JSON.stringify` plain, indented
and with the replacer of a logger, `util.inspect` with its defaults, showing everything and without the
custom inspection, `util.format`, the methods of a console, the message of a failed assertion, a walk of
every property and prototype, enumeration, the structured clone format and the inspection of a structured
clone. In none of them is a claim value, a claim name, an identifier of the issuer or of the holder, the key
of the holder, the identifier of the credential or the document found, as text, as JSON, as hexadecimal
digits, as decimal numbers or as Base64. A control shows that the search finds each of them in every
rendering of a value that does not hide them, and in the verified data and the document a result hands out.

## License

Apache License 2.0. See [LICENSE](LICENSE). The package includes third-party material, see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
