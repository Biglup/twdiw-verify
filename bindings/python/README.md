# twdiw-verify for Python

Python binding of [twdiw-verify](../../README.en.md), the C library for verifying Taiwan Digital Identity Wallet
(數位憑證皮夾) credentials. It carries the C library compiled in as an extension module, so a credential that is
accepted from C is accepted here, and one that is refused is refused with the same result code.

- One package, `twdiw_verify`, with type hints. Its only dependency at run time is
  [cffi](https://cffi.readthedocs.io).
- The C sources are compiled when the package is installed. That needs a C compiler and nothing else: no
  CMake and no library installed beforehand.
- Offline. The binding never opens a connection: status lists and keys are downloaded by the caller.
- A check that fails is a result, never an exception.
- The interpreter lock is released while the C library works, and the functions can be called from several
  threads at once.

## Requirements

Python 3.10 and newer, a C compiler and the header files of Python, which Debian and Ubuntu ship as
`python3-dev`. pip 21.3 or newer is needed to install from a checkout, because older versions copy the folder
of the package elsewhere before they build it, away from the C sources.

The versions the tests are meant for are CPython 3.10 and a current stable line, on x86-64 Linux, and the
current stable line also on arm64 Linux, arm64 and x86-64 macOS and x86-64 Windows with MSVC. See
[Tests](#tests) for what was run.

## Installing

The package is on PyPI:

```bash
pip install twdiw-verify
```

PyPI has wheels for CPython 3.10 to 3.14 on Linux with glibc 2.28 or newer (x86-64 and arm64), macOS 11 or
newer (arm64 and x86-64) and Windows (x86-64). A wheel has the C library compiled in, so it needs no compiler.
Elsewhere pip builds the source distribution, which needs what a checkout needs. Every wheel passed the whole
test suite on its platform before it was published. [RELEASING.md](../../RELEASING.md) describes how a
release is made.

## Installing from a checkout

To try a change, the package is installed from a checkout of the repository, or from a source distribution
built from one.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install ./bindings/python
```

pip downloads what the build needs, which is setuptools and cffi, compiles the C sources in [lib](../../lib)
where they are and installs the package. The tests run against the installed package:

```bash
cd bindings/python
python -m unittest
```

A source distribution carries a copy of the C sources, of the shared test data and of the `VERSION` file, so
it installs and is tested on a machine that does not have the repository. Built from a git checkout it
carries the files git tracks in those folders and no other, so a file has to be added to git before it is
distributed. Where git cannot say, as when it is built from an unpacked source distribution, it carries the C
sources, the headers, the license files and the test data by the patterns `build_extension.py` lists.

```bash
pip install build
python -m build --sdist bindings/python

pip install bindings/python/dist/twdiw_verify-0.1.0.tar.gz
```

## Usage

Importing the package prepares the C library. Every function is synchronous.

Every text a function takes, which is the credential, the presentation, the status list, the key, the
audience, the nonce and the members of a status entry, is a `str` or the `bytes` of its UTF-8 encoding, see
[Time and text](#time-and-text). Everything but the text that is verified is given by name.

Each example below is complete and runs as written from the root of the repository. Its inputs are samples of
the [shared test data](../../testdata/README.md), and its `now` is a time those samples are valid at. A
service gives the current time instead, `int(time.time())`, or leaves `now` out.

### A credential

```python
from pathlib import Path

from twdiw_verify import verify_credential

credential_text = Path("testdata/inputs/credential.txt").read_text(encoding="utf-8").strip()
result = verify_credential(credential_text, now=1781000000)

credential = result.credential()

if credential is not None:
    print(credential.issuer, credential.types, credential.expires_at)

    for claim in credential.claims:
        print(claim.name, claim.value, claim.raw_value)
else:
    print(result.error_name, result.message)
```

`print(result)` is safe and `print(credential)` is not, see [Logging](#logging).

### A presentation

The audience is the `client_id` of the request the verifier sent to the wallet, and the nonce is the `nonce`
of that request, new for every request. Both have to be named in every call.

```python
from pathlib import Path

from twdiw_verify import verify_presentation

presentation_text = Path("testdata/inputs/presentation.txt").read_text(encoding="utf-8").strip()
request_nonce = "n-0S6_WzA2Mj"
result = verify_presentation(
    presentation_text,
    audience="https://verifier.example/api/oidvp/response",
    nonce=request_nonce,
    now=1781000000,
)

presentation = result.presentation()

if presentation is not None:
    for credential in presentation.credentials:
        print(credential.issuer, credential.claims)
else:
    print(result.error_name, result.message)
```

`skip_audience_check=True` and `skip_nonce_check=True` accept a presentation made for any audience or with
any nonce, and the audience or the nonce may then be `None`. Without the audience check a presentation made
for one verifier is accepted by another, and without the nonce check a presentation that was seen once is
accepted again until it expires. Skipping a check has to be a deliberate choice. `None` as the audience or as
the nonce while its check is not skipped is misuse and raises a `ValueError`. An empty text in its place
reaches the library, which refuses the presentation with `TWDIW_ERROR_INVALID_ARGUMENT`.

### A status list

This is the offline half of the revocation and suspension check. The caller downloads the list from the
address a status entry of a verified credential names, obtains the key the list is signed with, and asks for
one entry at a time.

```python
from pathlib import Path

from twdiw_verify import check_status_list, verify_credential

inputs = Path("testdata/inputs")
credential_text = (inputs / "credential.txt").read_text(encoding="utf-8").strip()
trusted_key_set = (inputs / "status-keys.json").read_text(encoding="utf-8").strip()
downloaded_status_lists = {
    "https://issuer.example/api/status-list/ExampleMemberCredential/r0": inputs / "status-list-revocation.json",
    "https://issuer.example/api/status-list/ExampleMemberCredential/s0": inputs / "status-list-suspension.txt",
}
credential = verify_credential(credential_text, now=1781000000).credential()

if credential is not None:
    for entry in credential.status:
        result = check_status_list(
            downloaded_status_lists[entry.list].read_text(encoding="utf-8").strip(),
            key=trusted_key_set,
            status_list=entry.list,
            status_index=entry.index,
            status_purpose=entry.purpose,
            now=1781000000,
        )

        if result.set:
            print(f"Not accepted: {entry.purpose} is set or could not be checked ({result.error_name}).")
        else:
            print(f"The {entry.purpose} bit is not set.")
```

`set` is `False` only when the check succeeded and the bit of the entry is 0. On every failure it is `True`,
so a caller that reads `set` alone fails closed. `key` is the JSON text of one JSON Web Key or of a JSON Web Key
Set. With a set, `key_id` chooses the key, and when it is left out the key id the status list names is used.

`get_version()` gives the version of the C library the package was built from, which is also the version of
the package.

## Results

Every result has these attributes, and assigning to one raises a `FrozenInstanceError`:

| Attribute | Meaning |
|-----------|---------|
| `valid` | `True` only when the result code is `TWDIW_SUCCESS`. |
| `error_name` | The name of the result code, such as `TWDIW_ERROR_INVALID_SIGNATURE`. It does not change between versions, so it can be compared. |
| `error_code` | The result code as a number. |
| `message` | A sentence for people. It may be reworded. |

A `StatusListResult` also has `set`. Everything else is read through methods:

| Method | Gives |
|--------|-------|
| `json()` | The JSON document exactly as the C library wrote it, as `bytes`. Every binding gives the same document for the same input, byte for byte. |
| `json_text()` | The same document as a `str`. |
| `credential()` | Of a `CredentialResult`: what the credential says, or `None` when `valid` is `False`. |
| `presentation()` | Of a `PresentationResult`: what the presentation says, or `None` when `valid` is `False`. |

Nothing from a text the library refused is handed out. What was verified is plain data, in frozen dataclasses:

- A `Credential` has `issuer`, `subject`, `id`, `not_before`, `expires_at`, `types`, `schema`, `status`,
  `holder_public_key` and `claims`.
- A `Presentation` has `holder`, `audience`, `nonce`, `id`, `not_before`, `expires_at`, `holder_public_key`
  and `credentials`, a tuple of credentials with the fields above.

**Holder.** `holder` is the `sub` the issuer signed into the credentials. Every credential of a presentation
must have the same one, byte for byte: a presentation whose credentials name the holder by two different
identifiers is refused with `TWDIW_ERROR_HOLDER_MISMATCH`. One key can be written as more than one `did:key`,
so to recognize the same holder across presentations, for a limit per person or to find a repeat, compare
`holder_public_key`, which is the stable identity of the holder key. A presentation in which two credentials
have the same issuer-signed header and payload is refused with `TWDIW_ERROR_DECODING`, whatever their
disclosures or the encoding of their signature.

The types are exported, and a type checker knows the credential is there once what `credential()` gave was
compared with `None`. Sequences are tuples.

**Claims.** `claims` keeps the order of the disclosures in the credential. Each `Claim` has `name`, `value` and
`raw_value`. `raw_value` is the JSON text of the value as the issuer wrote it, but for the white space outside
its strings. `value` is what the `json` module makes of that text, which is not always the same thing: a
number with a fraction or an exponent becomes a `float`, which loses digits or becomes infinite outside the
range of a double, and of a member name an object holds twice only the last value is kept. An integer is an
`int` with all its digits, unless it has more digits than the interpreter converts, which is 4300 unless
`sys.set_int_max_str_digits` says otherwise: it then becomes a `float` as well. Read `raw_value` when the
value is needed exactly.

**Exceptions.** A function raises only when it is misused or when memory runs out: a `TypeError` for an
argument of the wrong type, a `ValueError` for a time, a clock skew or an input limit out of range, for a text
longer than the [input limit](#input-limit) and for a `str` that is not well-formed Unicode, and a
`MemoryError` when there is no memory for the buffers of a call. A `RuntimeError` would mean the C library
wrote a document it never writes, which is a defect to report.

### Logging

A result is safe to print, to log and to serialize. What it gives through `json()`, `json_text()`,
`credential()` and `presentation()` is not.

In Python, data leaves an object through its text, through its attributes, which printers, serializers and
object walkers read, and through the copies `copy` and `pickle` make. A result is made so that none of the
three leads to what a credential discloses:

- **Text.** `repr`, `str`, an f-string, `format`, the `%` operator, `print`, `pprint`, `logging` and a
  traceback that shows local variables give the type, the validity, the name of the result code and the
  result code, such as `CredentialResult(valid=False, error_name='TWDIW_ERROR_INVALID_SIGNATURE', error_code=6)`.
  A result is not a dataclass, so nothing generates a `repr` with every field for it and `pprint` does not
  take it apart.
- **Attributes.** The attributes of a result are the ones of the table above, and they are all `vars` and
  the instance dictionary hold. `json.dumps` with `default=vars` writes them, and with `default=str` it
  writes the text above. `dataclasses.asdict`, `astuple`, `fields` and `replace` raise a `TypeError`. The
  document and the verified data are behind methods, not properties, because code that reads every attribute
  reads a property.
- **What a result refers to.** The document and the verified data are not kept in the result, under any
  name: they are kept in a table of the module that is keyed by the result with a weak reference and lets go
  of them when the result is collected. A walk of every attribute and every slot, and a walk of everything
  the garbage collector says a result refers to, reach the attributes above and nothing else. Two other
  designs were tried and both leak to such a walk: a slot under a private name, which is still a slot, and a
  function that closes over the data, whose variables are read through `__closure__`.
- **Copies and pickles.** `copy.copy` and `copy.deepcopy` give the result itself, which refuses assignment
  and so needs no copy. That is not a guarantee against a caller who means to change it: assigning through
  `__dict__` works, as it did before, and changes the attributes of the table above and nothing of the
  document or the verified data. Pickling a result raises a `TypeError`, alone or inside another value,
  because a pickle would carry the document to wherever pickles are stored or sent. Pickle what `json()`
  gives to store the document on purpose.
- **In every nesting.** All of this holds however a result is reached: in a list, a tuple, a dict, a set, a
  named tuple, a dataclass, an attribute or a slot of an object, the arguments of an exception or a closure.

What is not guaranteed:

- `Credential`, `Presentation`, `Claim` and `StatusEntry` are dataclasses, and they are what the caller asked
  for. Printing, logging, serializing or pickling one of them, or what `json()` and `json_text()` give,
  writes everything in it: the claims, the identifiers of the issuer and of the holder, and the key of the
  holder. Only results are safe to log.
- Deliberate routes are out of scope, and each of them finds what a result discloses. Code that calls the
  methods of the objects it is given gets what the methods give. A scan of the whole heap with
  `gc.get_objects` finds the contents of the table. Following the weak references to a result and their
  referrers, as with `weakref.getweakrefs` and `gc.get_referrers`, reaches the table itself. So does code
  that reads the private state of the module on purpose, a debugger and a memory dump.

Two results are equal only when they are the same object, and a result can be the key of a dict.

## Time and text

- **The time is given, not read.** `now` is the current time in seconds since the Unix epoch, as an `int`. It
  reaches the library as a full 64 bit number: nothing is cut off at 32 bits. A time that does not fit in 64
  bits with a sign is refused with a `ValueError`. Only when `now` is left out, or is `None`, is the clock of
  the platform read. A negative time is handed to the library, which refuses it with
  `TWDIW_ERROR_INVALID_ARGUMENT`.
- **Times in a result are `int`.** `not_before` and `expires_at` are written in full by the library and read
  in full: an `int` has no limit.
- **`clock_skew`** is the number of seconds the clock may differ from the clock of the issuer and of the
  wallet, from 0 to 86400, which is one day. It is 0 when left out, which is what the wallet verifier applies.
- **A number is an `int`.** A `float`, also a whole one, and a `bool` are refused with a `TypeError`.
- **Texts are compared as UTF-8, byte for byte.** A `str` is encoded as UTF-8 before it is handed to the
  library, and the lengths the library gets are numbers of bytes, not of characters. Nothing is normalized:
  an audience in another Unicode normalization form is another audience.
- **A `str` must be well-formed Unicode.** A `str` can hold a surrogate, which has no UTF-8 encoding, and an
  encoder that repairs would put another character in its place, so that two different nonces would compare
  as equal. Such a `str` is refused with a `ValueError`. Nothing is repaired.
- **Bytes are handed over unchanged.** `bytes` reach the library as they are, with no copy. This is the way to
  verify a text exactly as it was received from the network: hand over the bytes that arrived and not a `str`
  decoded from them, because decoding replaces or refuses what is not UTF-8. Bytes that are not UTF-8 are for
  the library to refuse, with a result. A `bytearray` and a `memoryview` are refused with a `TypeError`: they
  can change while the library reads them. Convert them with `bytes(...)`.

```python
from pathlib import Path

from twdiw_verify import verify_credential

received_bytes = Path("testdata/inputs/credential.txt").read_bytes().rstrip(b"\n")
result = verify_credential(received_bytes, now=1781000000)

print(result.valid, result.error_name)
```

## Input limit

Each text handed to a call may have up to `max_input_length` bytes of UTF-8, which is 1 MiB when left out
(`DEFAULT_MAX_INPUT_LENGTH`, 1048576). A longer text is refused with a `ValueError` that names the limit,
before it is encoded and before anything is allocated for it. The limit applies to each text on its own: the
credential, the presentation, the status list, the key, the key id, the audience, the nonce and the members
of a status entry.

```python
from pathlib import Path

from twdiw_verify import verify_credential

credential_text = Path("testdata/inputs/credential.txt").read_text(encoding="utf-8").strip()
result = verify_credential(credential_text, now=1781000000, max_input_length=64 * 1024)

print(result.valid, result.error_name)
```

`max_input_length` is a whole number from 0 to `LARGEST_MAX_INPUT_LENGTH`, which is 4 MiB (4194304). A wallet
credential or presentation is a few kilobytes and a status list a few tens of kilobytes, so a service that
takes texts from outside does well to lower the limit. The limit exists because of what a text costs, see
[Memory](#memory).

## Threads

The C library has one step that must come before any other in a program with threads: it builds the tables of
its inflater. The package takes that step when it is imported. The interpreter imports a module under a lock,
so no thread reaches the library before the tables are built, whichever thread imports the package first.

After that every function can be called from several threads at the same time. Each call has its own
buffers, and the library keeps no other state. cffi releases the global interpreter lock for the time a call
spends in the C library, so that part of the work of several threads runs in parallel. The interpreter lock is
held while the arguments are checked and while the document is read into the result.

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

Each call allocates two buffers with the allocator of the C runtime, of the sizes the library asks for, and
releases them before it returns, also when it raises. The buffers are sized for the worst case of a text of
the given length. On a 64 bit platform that is about 94 bytes for each byte of a credential, 143 for each byte
of a presentation, and for a status list 51 for each byte of the list and 48 for each byte of the key.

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

When the buffers cannot be allocated the call raises `MemoryError` and leaves nothing behind.

## Tests

`python -m unittest`, run in `bindings/python`, tests the installed package:

- Every case of the [shared test data](../../testdata/README.md) runs through the binding, with its texts as
  `str` and again as `bytes`, and the bytes `json()` gives are compared with the expected document. Some of the
  cases hold the same text in two Unicode normalization forms, so a document that was normalized on the way
  does not pass, and one has a status list whose compressed data ends early, which takes the inflater through
  its `longjmp`.
- The typed interface: the shape of the results, times beyond 32 bits and negative times, an audience and a
  nonce outside ASCII, strings that are not well-formed Unicode, bytes that are not UTF-8, the input limit and
  misuse.
- Logging: a valid result of each of the three kinds is held in 26 ways and written with 25 renderings, 1950
  combinations. The renderings are `repr`, `str`, `ascii`, an f-string, `format`, the `%` operator, `print`,
  `pprint`, `reprlib`, `logging`, a traceback with local variables, the message of a failed assertion,
  `json.dumps` with `str`, `repr`, `vars` and the instance dictionary as its `default`, `vars`,
  `dataclasses.asdict` and `astuple`, `inspect.getmembers`, a walk of every attribute, a walk of what the
  garbage collector reaches, `pickle` with every protocol, `__reduce_ex__`, and a shallow and a deep copy. In
  none of them is a claim value, a claim name, an identifier of the issuer or of the holder, the key of the
  holder, the identifier of the credential or the document found, as text, as the `repr` of its bytes, as
  hexadecimal digits, as decimal numbers or as Base64. A control shows that the search finds each of them in
  every rendering of a value that does not hide them, and in the verified data and the document a result
  hands out.
- Threads: 16 threads run every case 6 times at the same moment, 12096 calls of which 3552 are status list
  checks, and each document is compared. Another test starts a new interpreter 5 times, in which 16 threads
  import the package and check a status list as their first act.
- Memory: a new interpreter makes 27000 calls, of which 21000 reach the buffers and 6000 are refused as
  misuse before that. The memory `tracemalloc` sees may grow by 64 KiB and the peak resident set size
  `resource.getrusage` reports by 2 MiB. On Linux, another interpreter limits its own address space and must
  get `MemoryError`, and a working library afterwards. macOS refuses that limit and Windows has no `resource`
  module, so that part runs on Linux only, and on Windows the memory test is skipped.

What that does and does not show:

- The memory test shows that no call leaves its buffers or its result behind. How small a leak it catches
  was measured by adding one of a fixed size, taken from the allocator of the C runtime, to every call that
  reaches the buffers: on x86-64 Linux with glibc a leak of 80 bytes or more for each such call failed the
  test in every one of 6 runs for each size, with 80 bytes landing exactly on the allowance, and a leak of 72
  bytes or less passed every run. Without a leak the peak grew by 0 to 0.4 MiB over 30 runs. So the test
  catches a leak of about 100 bytes for each call and misses a smaller one, and it is not a tool that follows
  every allocation, as valgrind is. `tracemalloc` sees only what the interpreter allocates, not the buffers
  of the C library, and the peak resident set size is a high-water mark of the whole process, counted in
  steps of 128 KiB here. The C library itself allocates nothing, and its own tests run under valgrind and the
  sanitizers.
- The thread tests show correct results under concurrency on one machine. They are not a proof that no race
  exists.
- The workflow of the repository runs the tests on CPython 3.10 and a current stable line, which is 3.14, on
  x86-64 Linux with gcc, and on 3.14 on arm64 Linux with gcc, arm64 and x86-64 macOS with Apple clang and
  x86-64 Windows with MSVC, from a checkout and from a source distribution. The release workflow runs them
  against every wheel it builds, CPython 3.10 to 3.14 on those five platforms. Outside the workflow only
  CPython 3.10 with gcc 11 was run. PyPy, the free-threaded build of CPython, musl and 32 bit platforms were
  not run, and nothing here proves that the package builds or works there.
- The C sources of the library are compiled as C99 without extensions, as its CMake build compiles them, and
  gcc 11 gave no warning.
- `mypy --strict` reports no issue on the package. The extension module is described to type checkers by a
  stub written by hand, `_simple.pyi`, which a type checker does not compare with the C header: the C
  compiler does that for the declarations in `build_extension.py`. The tests are not type checked, and no
  type checker is part of the workflow.

## License

Apache License 2.0. See [LICENSE](LICENSE). The package includes third-party material, see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
