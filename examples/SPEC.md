# Example verifier

This document says what every example in this folder does. An example is a small HTTP service that shows a
link and a QR code, receives the presentation a wallet sends in answer, verifies it with one language binding
of the library and stores the result in a SQLite database. The examples differ in language only: the same
requests get the same answers and leave the same rows behind, and [the end to end test](../e2e/run.py) holds
each of them to this document.

The words must and must not are requirements on an example.

## Where the exchange comes from

Three things in this document come from [the format document](../docs/credential-format.md): the form of the
`did:key` identifier, see [did:key construction](../docs/credential-format.md#didkey-construction), the form
a wallet posts with its fields `state`, `vp_token` and `presentation_submission`, see
[Transport](../docs/credential-format.md#transport), and the rule that a presentation carries the `client_id`
and the `nonce` of the request object as its `aud` and its `nonce`, see
[Structure](../docs/credential-format.md#structure).

Everything else that passes between the service and a wallet is a choice of this repository that the format
document does not cover: the scheme and the parameters of [the link](#the-link), the header and the payload
of [the request object](#the-request-object), the content type the request object is served with, and the
answer `{"code":0,"message":"success"}`. These follow a receiver that was exercised once with the official
wallet app, on December 16, 2026. They say what that one exchange was made of, and they may need adjusting
for other versions of the wallet.

## What an example is and is not

An example is a demonstration of how the library is used. It is not a product and it is not hardened.

- It is not registered with any trust registry.
- It does not check whether the issuer of a credential is trusted, and it does not check revocation or
  suspension. It stores the issuer identifier of every credential, and looking the issuer up is left to the
  reader, as is fetching a status list and checking it with the library.
- It does not check that the credential a wallet presents has the type that was asked for, that it discloses
  the fields that were asked for, or that `presentation_submission` describes the presentation. The stored
  claims are there for the reader to decide on.
- It opens no connection of its own. It only answers requests.
- It has no authentication, no rate limit and no TLS. Whoever can reach it can read every stored result at
  `GET /results` and on the page.
- It must not be exposed to the Internet as it is. It binds to `127.0.0.1` unless it is told otherwise.

## Command line

| Option | Default | Meaning |
|--------|---------|---------|
| `--listen HOST:PORT` | `127.0.0.1:8080` | The address to bind. Port `0` takes a free port. |
| `--base-url URL` | `http://HOST:PORT` with the bound port | The address a wallet reaches the service at. A slash at its end is dropped. |
| `--type TYPE` | Required | The credential type to ask for. |
| `--field NAME` | Required, may be repeated | A field of the credential to ask for. |
| `--database PATH` | `verifier.sqlite3` | The SQLite database file. It is created when it does not exist. |
| `--now SECONDS` | The system clock | A fixed time in seconds since the Unix epoch, used in place of the clock everywhere. It is for tests. |
| `--key FILE` | A new key at every start | The P-256 private key of the service, as a JSON Web Key with the members `kty`, `crv`, `x`, `y` and `d`. A file whose `x` and `y` are not the public key of its `d` is refused. |

When the service is ready it writes two lines to the standard output, the first of which the end to end test
waits for:

```
Listening on http://HOST:PORT
client_id: <the identifier of the service>
```

When an option, the key file, the database or the address cannot be used, the service writes nothing to the
standard output, writes one line that starts with `error: ` to the standard error and exits with the
status `2`.

## Identity of the service

The service has one P-256 key. Its identifier, the `client_id`, is the `did:key` of that key in the form the
wallet uses, see [did:key construction](../docs/credential-format.md#didkey-construction): `did:key:z`
followed by the base58 text of the bytes `0xD1 0xD6 0x03` and the JSON text
`{"kty":"EC","crv":"P-256","x":"<x>","y":"<y>"}`, with the members in that order and no white space. The
identifier is derived from the key, so a key file is all that is needed to keep it from one start to the next.

A key that is generated at start is gone when the service stops.

## Sessions

Every `GET /` opens a session. A session has:

- a `state`: 32 random bytes as base64url without padding, 43 characters,
- a `nonce`: 32 other random bytes, written the same way,
- a time it expires at: the time of the service plus 300 seconds,
- the request object, signed when the session is opened.

Limits:

- A session is forgotten once the time of the service reaches the time it expires at. With `--now` the time
  does not advance, so no session expires.
- The service remembers 64 sessions. Opening one more forgets the oldest, answered or not.
- Each state is answered once. The first `POST /response` that names a state and carries a well-formed form
  uses the state up, whether the presentation then verifies or not.

Sessions are kept in memory and are gone when the service stops. Results are kept in the database.

## The link

The link a wallet opens is:

```
modadigitalwallet://authorize?client_id=<client_id>&request_uri=<base URL>/request/<state>
```

Both values are percent-encoded: every byte of their UTF-8 text other than a letter, a digit, `-`, `.`, `_`
and `~` is written as `%` and two uppercase hexadecimal digits.

## The request object

The request object is a JWT in JWS compact serialization, signed with ES256 by the key of the service. The
signature is the 64 bytes R then S.

Header, with the members in this order:

| Member | Value |
|--------|-------|
| `alg` | `ES256` |
| `typ` | `oauth-authz-req+jwt` |
| `kid` | The `client_id`, a `#`, and the `client_id` again without its leading `did:key:` |

Payload, with the members in this order:

| Member | Value |
|--------|-------|
| `response_type` | `vp_token` |
| `response_mode` | `direct_post` |
| `client_id` | The `client_id`. The wallet makes it the `aud` of the presentation. |
| `response_uri` | `<base URL>/response` |
| `nonce` | The nonce of the session. The wallet makes it the `nonce` of the presentation. |
| `state` | The state of the session. The wallet sends it back. |
| `presentation_definition` | See below. |
| `client_metadata` | `{"vp_formats":{"jwt_vc":{"alg":["ES256"]},"jwt_vp":{"alg":["ES256"]}}}` |
| `iss` | The `client_id` |
| `aud` | The `client_id` |
| `exp` | The time the session expires at |

`presentation_definition`, for the type `<type>` and the fields `<field 1>` to `<field n>` of the command
line:

```json
{
  "id": "<type>",
  "purpose": "{\"client\":\"twdiw-verify example verifier\",\"terms_uri\":\"\",\"scenario\":\"Example\",\"purpose\":\"Demonstration of an offline verifier\"}",
  "submission_requirements": [{"name": "Example", "rule": "all", "from": "Group_1"}],
  "input_descriptors": [
    {
      "id": "<type>_1",
      "name": "{\"org_tw_name\":\"twdiw-verify example verifier\",\"vc_name\":\"<type>\"}",
      "group": ["Group_1"],
      "constraints": {
        "fields": [
          {"filter": {"contains": {"const": "<type>"}, "type": "array"}, "path": ["$.type"]},
          {"path": ["$.credentialSubject.<field 1>"]},
          {"path": ["$.credentialSubject.<field n>"]}
        ],
        "limit_disclosure": "required"
      }
    }
  ]
}
```

`purpose` and `name` are JSON texts carried in strings. The header, the payload and those two texts are
written with no white space outside strings and with characters outside ASCII as they are, not as escape
sequences.

## Paths

Paths are compared exactly, byte for byte, with the target of the request line as it was sent. Nothing is
normalized: `//`, `/healthz/`, `/./healthz` and `/%68ealthz` are not paths of the service. A query string
is part of the target, so it makes a path another path: `GET /results?limit=1` is answered `404` like any
path that is not listed, and whatever follows `/request/` is taken as the state, a query string included.

Every answer the service writes has a `Content-Length` and the headers `Cache-Control: no-store` and
`Connection: close`, and the service closes the connection after it. A JSON body has the content type
`application/json`, no white space outside strings and its members in the order shown.

A client has 10 seconds to send its request. The connection of a client that takes longer is closed, with
a `408` answer of the HTTP library or with none, and the request is not acted on. The Python example counts
the 10 seconds from the last bytes it received and the TypeScript example from the start of the request.

The service takes at least 64 connections that are opened at the same moment, without making any of them
wait to be accepted.

### `GET /`

Opens a session and answers `200` with the content type `text/html; charset=utf-8`. The page has:

- the link as text, in the element `<a id="wallet-link" href="<link>">`,
- the link as a QR code, in an `<svg id="qr">` element that is part of the page. The page loads nothing from
  anywhere else,
- the 10 newest results of the database, in the element `<table id="results">`, which is made of `tr`, `th`
  and `td` elements only. A result is shown with the raw values of its claims.

The link and every text of a result are escaped where they are put in the page: `&`, `<`, `>`, `"` and `'`
are written as character references, so that nothing a wallet sends is read as markup.

The QR code holds the UTF-8 bytes of the link in byte mode, at error correction level L. The `svg` element
has the attribute `viewBox="0 0 N N"`, where N is the number of modules along a side of the code plus a
light border of 4 modules on each side. The dark modules are drawn by one `path` element, the only one of
the `svg` element, whose `d` attribute is a sequence of `M<x>,<y>h<w>v1h-<w>z`: a run of `w` dark modules
that starts at column `x` of row `y`, counted from 0 at the left and at the top of the view box. Everything
else is light.

The rest of the page is not fixed by this document.

### `GET /request/<state>`

| Case | Status | Content type | Body |
|------|--------|--------------|------|
| The state is known and was not answered | `200` | `application/oauth-authz-req+jwt` | The request object of the session |
| The state was answered | `409` | `application/json` | `{"code":409,"message":"state already used"}` |
| The state is unknown or expired | `404` | `application/json` | `{"code":404,"message":"unknown state"}` |

### `POST /response`

The wallet posts a form with the content type `application/x-www-form-urlencoded` and the fields `state`,
`vp_token` and `presentation_submission`, see [Transport](../docs/credential-format.md#transport). The checks
run in the order of this table and the first that fails gives the answer:

| Check | Status | Body |
|-------|--------|------|
| The request says how long its body is, see below. | `411`, `413` or another status from `400` to `499` | See below |
| The content type is `application/x-www-form-urlencoded`, in any letter case and with or without parameters. | `415` | `{"code":415,"message":"unsupported content type"}` |
| The body is a well-formed form, see below. | `400` | `{"code":400,"message":"malformed form"}` |
| The state is known. | `404` | `{"code":404,"message":"unknown state"}` |
| The state was not answered before. | `409` | `{"code":409,"message":"state already used"}` |
| The presentation verifies. | `400` | `{"code":400,"message":"invalid presentation"}` |

When every check passes the answer is `200` with the body `{"code":0,"message":"success"}`, which is the
answer the wallet took as success in [the exchange these examples follow](#where-the-exchange-comes-from).

The length of the body is the value of the one `Content-Length` header of the request, a decimal number:

| Case | Status | Body |
|------|--------|------|
| The request has no `Content-Length` header and no `Transfer-Encoding` header. | `411` | `{"code":411,"message":"length required"}` |
| The `Content-Length` is 1 to 15 decimal digits and the number is above 65536. The body is not read. | `413` | `{"code":413,"message":"body too large"}` |
| The `Content-Length` is anything else than decimal digits, has more than 15 digits, or is there more than once, or the request has a `Transfer-Encoding` header. | From `400` to `499` | Not fixed |
| The body ends before the length the request gave it. | `400` | Not fixed |

The last two rows are refused by the example or by the HTTP library of its language, whichever sees the
request first, and this document fixes neither the exact status of the third row nor the body of either. In
all four rows nothing is stored and the state of the form, if there is one, can still be answered.

A form is well formed when its body is valid UTF-8, and when, read the way the `application/x-www-form-urlencoded`
parser of the URL Standard reads it, each of `state`, `vp_token` and `presentation_submission` is there
exactly once and neither `state` nor `vp_token` is empty. Other fields are ignored, and so is the value of
`presentation_submission`.

The presentation is verified with the binding, with:

- the `client_id` of the service as the audience,
- the nonce of the session as the nonce,
- the time of the service as the current time, and a clock skew of 0,
- 65536 bytes as the input limit.

No check is skipped. A result is stored for every presentation that reaches the library, valid or not, and
for no other request.

### `GET /results`

Answers `200` with a JSON array of the 100 newest results, newest first. Each is an object with these members,
in this order:

| Member | Type | Content |
|--------|------|---------|
| `id` | number | The id of the row |
| `received_at` | number | The time of the service when the presentation was stored |
| `state` | string | The state of the session |
| `valid` | boolean | Whether the presentation verified |
| `error` | string | The name of the result code of the library, such as `TWDIW_SUCCESS` |
| `error_code` | number | The result code as a number |
| `holder` | string or null | The identifier of the holder, null when the presentation did not verify |
| `credential_count` | number | The number of credentials of the presentation, 0 when it did not verify |
| `document` | string | The JSON document of the library, as text, unchanged |
| `claims` | array | The disclosed claims, in the order they were stored, each an object with `credential_index`, `issuer`, `name` and `raw_value` |

### `GET /healthz`

Answers `200` with the body `{"status":"ok"}`.

### Everything else

Each path answers these methods and no other:

| Path | Methods |
|------|---------|
| `/`, `/request/<state>`, `/results`, `/healthz` | `GET` |
| `/response` | `POST` |

| Case | Status | Body |
|------|--------|------|
| `GET` or `POST` to a path that is not listed above | `404` | `{"code":404,"message":"not found"}` |
| `GET /response`, or `POST` to another path that is listed above | `405` | `{"code":405,"message":"method not allowed"}` |
| `HEAD`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` or `TRACE` to any path | `405` | `{"code":405,"message":"method not allowed"}`, without the body for `HEAD` |

A path that starts with `/request/` counts as listed.

Any other method gets the same `405` when the HTTP library of the language hands the request to the
example. A method the library does not hand over is answered by the library: with `400`, `405` or `501`,
or by closing the connection. The same goes for a request that is not HTTP.

## Database

The service creates these two tables when they do not exist, with these names, columns and types:

```sql
CREATE TABLE IF NOT EXISTS results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  received_at INTEGER NOT NULL,
  state TEXT NOT NULL UNIQUE,
  valid INTEGER NOT NULL,
  error TEXT NOT NULL,
  error_code INTEGER NOT NULL,
  holder TEXT,
  credential_count INTEGER NOT NULL,
  document TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS claims (
  result_id INTEGER NOT NULL REFERENCES results (id),
  credential_index INTEGER NOT NULL,
  issuer TEXT NOT NULL,
  name TEXT NOT NULL,
  raw_value TEXT NOT NULL
);
```

One row of `results` is written for each presentation that reaches the library:

| Column | Content |
|--------|---------|
| `received_at` | The time of the service, in seconds since the Unix epoch |
| `state` | The state of the session |
| `valid` | 1 when the presentation verified, 0 otherwise |
| `error`, `error_code` | The name and the number of the result code of the library |
| `holder` | The identifier of the holder, NULL when the presentation did not verify |
| `credential_count` | The number of credentials of the presentation, 0 when it did not verify |
| `document` | The JSON document the library wrote, byte for byte. It is never built again from the typed result. |

For a presentation that verified, one row of `claims` is written for each disclosed claim, credential after
credential and, within a credential, in the order of its disclosures:

| Column | Content |
|--------|---------|
| `result_id` | The id of the row of `results` |
| `credential_index` | The position of the credential in the presentation, from 0 |
| `issuer` | The identifier of the issuer of that credential |
| `name` | The name of the claim |
| `raw_value` | The value of the claim as JSON text, as the binding gives it |

The row of `results` and its rows of `claims` are written in one transaction.

## Limits

| Limit | Value |
|-------|-------|
| Body of `POST /response` | 65536 bytes |
| Input limit handed to the binding | 65536 bytes |
| Lifetime of a state | 300 seconds |
| Presentations accepted for a state | 1 |
| Sessions remembered | 64 |
| Time a client has to send its request | 10 seconds |
| Digits of a `Content-Length` that is answered `413` | 15 |
| Results listed by `GET /results` | 100 |
| Results listed on the page | 10 |
