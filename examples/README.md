# Examples

The examples are the same small verifier service, each written with one language binding of the library. It
shows a link and a QR code, receives the presentation a wallet sends in answer, verifies it with the binding
and stores the result in a SQLite database the service owns.

| Language | Folder | Needs |
|----------|--------|-------|
| Python | [python](python) | Python 3.10 or newer, the [Python binding](../bindings/python) and the `cryptography` package, which signs the request object. The standard library does the rest. |
| TypeScript | [typescript](typescript) | Node 22.13 or newer and the [TypeScript binding](../bindings/typescript). No other package at run time. |

There is no example for the Rust binding yet.

[SPEC.md](SPEC.md) says what every example does: the paths, the answers, the tables of the database and the
limits. The examples differ in language only.

[pq-demo](pq-demo) is something else: a [demonstration](#the-post-quantum-demonstration) of an issuer that signs
with ML-DSA-65. It is not one of the examples this page and SPEC.md describe.

## What they are and are not

**The examples are demonstrations. They are not hardened and must not be exposed to the Internet as they
are.** They show where the library sits in a service: which audience and nonce it is given, what is kept of
its answer, and what stays to be done around it.

- They are not registered with any trust registry.
- They do not check whether an issuer is trusted and do not check revocation or suspension. The library
  leaves both to the caller, see
  [What is checked and what is not](../docs/integration.md#responsibilities), and the examples add
  neither.
- They open no connection of their own and bind to `127.0.0.1` unless told otherwise.
- They have no authentication, no rate limit and no TLS.

[SPEC.md](SPEC.md#what-an-example-is-and-is-not) has the full list.

## The end to end test

[e2e](../e2e) holds a mock wallet and a driver, both in Python:

- [mock_wallet.py](../e2e/mock_wallet.py) plays the wallet's side against any example: it reads the link of
  the page, fetches the request object and checks its signature, builds a presentation and posts it. Its
  credential and its presentation come from the builders of
  [scripts/generate-test-credentials.py](../scripts/generate-test-credentials.py) and are signed with the
  test-only keys of that script. Everything it sends is synthetic.
- [run.py](../e2e/run.py) starts an example on a free port of `127.0.0.1` with a temporary database, a fixed
  clock and a test-only key, and runs the scenarios below. It compares every answer, the list of
  `GET /results` byte for byte after every scenario, and the tables of the database at the end.
- [qr_reader.py](../e2e/qr_reader.py) reads the QR code of the page the way a scanner does: it checks the
  finder, timing and alignment patterns, the format and version information and the error correction of
  every block, and gives the text back. It shares no code with the encoder of any example.

The document an example stores for a presentation is compared, byte for byte, with the one
`twdiw-verify-cli --json` writes for the same presentation, audience, nonce and time. That ties every example
to the same ground truth as the [shared test data](../testdata/README.md) of the bindings.

| Scenario | What must happen |
|----------|------------------|
| health | `GET /healthz` answers. |
| page and request object | The page shows the link of the specification, and the QR code, read back module by module, holds exactly that link. The request object has the header and the claims of the specification and a valid signature under the `did:key` of the service. |
| valid presentation | Accepted, and stored with the two claims that were asked for. |
| tampered presentation | One byte of the signature is changed: stored as `TWDIW_ERROR_INVALID_SIGNATURE`. |
| wrong nonce | Stored as `TWDIW_ERROR_NONCE_MISMATCH`. |
| wrong audience | Stored as `TWDIW_ERROR_AUDIENCE_MISMATCH`. |
| expired credential | The credential expired before the fixed clock: stored as `TWDIW_ERROR_EXPIRED`. |
| markup in a claim | A claim value with HTML markup and quotation marks is stored and listed exactly as it was sent, and the page shows it as text. |
| replayed state | A second presentation for a state that was answered is refused and stores nothing. |
| unknown state | Refused, and stores nothing. |
| oversized body | A body of 65537 bytes is refused and one of 65536 bytes is accepted. |
| content length | A form without a `Content-Length` gets 411 and one that declares too much gets 413. A length that is not a number, has thousands of digits or is given twice, and a `Transfer-Encoding`, are refused. None of them uses the state up. |
| truncated body | A body that ends before its declared length gets 400, and its state can still be answered. |
| wrong content type | Refused, and the state can still be answered. |
| malformed form | A form without one of its fields, with a field twice, with an empty presentation or with bytes that are not UTF-8 is refused. |
| paths | A path is compared as it was sent: a doubled or trailing slash, a dot segment, a percent-encoded character or a query string makes it another path, which gets 404 and opens no session. |
| methods | A method a path does not take gets 405, and so do `HEAD`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` and `TRACE` on every path. |
| parallel sessions | Two sessions answered at the same moment are both stored, each with its own state. |
| many connections | 64 connections opened at the same moment are all answered, within a second. |
| slow client | A request that is not finished is dropped after 10 seconds, and its state can still be answered. This scenario takes those 10 seconds. |
| refused start | A key file that holds no key, a key whose public half is not that of its private half, an unknown option and a value that cannot be used each end the example with one line and the status 2. |
| database | The tables have the columns of the specification and hold exactly the rows `GET /results` listed. |

The driver needs the command line tool of the C library and the `cryptography` package, which the mock
wallet checks the signature of the request object with. A request object whose signature does not verify
fails the scenario that fetched it. From the root of the repository, with the example installed as its
README describes:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTOOLS_ENABLED=ON
cmake --build build --target twdiw-verify-cli
pip install -r e2e/requirements.txt

python e2e/run.py --cli build/tools/twdiw-verify-cli -- python examples/python/verifier.py
python e2e/run.py --cli build/tools/twdiw-verify-cli -- node examples/typescript/dist/verifier.js
```

The command after `--` starts the example. The driver adds the options of the specification to it, prints
one line for each scenario and exits with 0 when all of them passed.

## The post-quantum demonstration

[pq-demo](pq-demo/README.md) plays an issuer, a wallet and a verifier in one Python process and compares an
ES256 issuer with an ML-DSA-65 one. It is not a service: it opens no port, has no database and ends with a
report. It does not follow [SPEC.md](SPEC.md), and the end to end test does not cover it. It has unit tests of
its own.

It uses the command line tool of the C library, built with the experimental
[ML-DSA-65 option](../docs/post-quantum.md), because the bindings do not support that algorithm.

## What was run

The examples were run with the mock wallet only. No example in this folder has received a presentation from
a real wallet. An earlier form of the same receiver did, once: on December 16, 2026 it received a
presentation from the official wallet app on an iPhone, which the command line tool of the library then
verified. The request object and the answers of the examples follow that receiver, see
[Where the exchange comes from](SPEC.md#where-the-exchange-comes-from).

The QR code of each example is read back in every run of the end to end test. The QR code of a page of each
example, with a link of 332 bytes, was also read once with `zbarimg`, a scanner that shares nothing with
the examples or with the test.
