# Testing with the sandbox

This guide describes how to run a credential or a presentation from the Ministry of Digital Affairs sandbox
through the command line tool.

**Most of this guide is untested.** The library has so far been run only against synthetic credentials, built
from the layout in [credential-format.md](credential-format.md). Nobody has yet taken a credential from the
sandbox and run it through the tool. Every step below carries one of two marks:

- **Exercised** means the step was run as written, with the synthetic files in
  `tools/twdiw-verify-cli/tests/fixtures`.
- **Untested** means the step is written from the ministry's source code or from general knowledge of the
  sandbox, and was not run. Expect to adapt it.

The guide names no sandbox API call and no address other than the ministry's `wallet.gov.tw` domain, because
none has been confirmed. The only endpoints it cites are the ones [credential-format.md](credential-format.md)
documents from the ministry's source code.

If you run an untested step, a report of what worked and what did not is welcome. Read
[What to share and what not to share](#what-to-share-and-what-not-to-share) first.

## What you need

- A build of the tool:

  ```bash
  cmake -S . -B build -DTOOLS_ENABLED=ON
  cmake --build build
  ```

  **Exercised.**

- An account on the wallet sandbox, which the ministry runs under `wallet.gov.tw`. **Untested.** How to
  register, and what an account is allowed to do, is described by the ministry and not here.
- The wallet application on a phone, set up for the sandbox, if you want a presentation made by a wallet.
  **Untested.**

## Step 1: keep access tokens out of the repository

The sandbox gives an account access tokens for its issuer and verifier services. **Untested**: how many
tokens an account gets and what each of them is for are not confirmed. The addresses of the sandbox services
are not confirmed either, so the example below names no host and leaves them empty.

Keep the tokens, and the addresses once you know them, in a file named `.env` at the root of your working copy
and nowhere else:

```bash
TWDIW_ISSUER_ACCESS_TOKEN=
TWDIW_VERIFIER_ACCESS_TOKEN=
TWDIW_ISSUER_API_URL=
TWDIW_VERIFIER_API_URL=
TWDIW_REGISTRY_URL=
```

`TWDIW_ISSUER_ACCESS_TOKEN` and `TWDIW_VERIFIER_ACCESS_TOKEN` are the tokens. `TWDIW_ISSUER_API_URL` and
`TWDIW_VERIFIER_API_URL` are the base addresses of the issuer and verifier services, and `TWDIW_REGISTRY_URL`
is the address of the trust registry that step 5 queries. **Untested**: the values of all three addresses are
unconfirmed. Fill them in from what the sandbox shows your account.

`.env` and `.env.*` are listed in `.gitignore`. Check that git ignores the file before you put a token in it:

```bash
git check-ignore -v .env
```

The command prints the rule that matches. If it prints nothing, stop. **Exercised.**

Rules that have no exception:

- Never commit a token, and never put one in a file that is tracked.
- Never paste a token into an issue, a pull request, a commit message or a log you attach.
- If a token was exposed, revoke it in the sandbox and get a new one. **Untested**: that the sandbox lets an
  account revoke a token is unconfirmed. If it does not, ask the ministry how to replace the token. Removing
  the token from a later commit does not undo the exposure.

The tool does not read `.env` and needs neither a token nor an address. They are only for talking to the
sandbox.

## Step 2: obtain a credential or a presentation

**Untested.** What you need to end up with is one of two strings. Their layout is described in
[credential-format.md](credential-format.md).

A credential is what the issuer returns to the wallet at the end of the issuance exchange:

```
<header>.<payload>.<signature>~<disclosure 1>~<disclosure 2>~...~<disclosure n>
```

A presentation is the single JWT the wallet sends to a verifier:

```
<header>.<payload>.<signature>
```

Ways to get one, none of them exercised:

- **A presentation, from a verifier you control.** The wallet posts the presentation to the `response_uri` of
  the verifier's request, as the form field `vp_token`. If your sandbox account lets you receive that request
  at your own address, save the value of `vp_token`. Also record the `client_id` and the `nonce` of the request
  your verifier sent: the tool needs both to check the presentation.
- **A presentation, from the ministry's verifier service.** The ministry's verifier validates presentations
  at `POST /api/presentation/validation`. Whether the sandbox gives an account the presentation it received,
  and not only the result of validating it, is not confirmed.
- **A credential, from the issuance exchange.** The credential is in the answer the issuer gives the wallet.
  Whether the sandbox shows that answer to an account, or whether it can only be seen by running the wallet's
  side of the exchange yourself, is not confirmed.
- **A credential, out of a presentation.** Each entry of `vp.verifiableCredential` in the payload of a
  presentation is a credential, with only the disclosures the holder chose. The tool already verifies each of
  them when it verifies the presentation, so there is no need to split them out.

A credential made for the sandbox still names a holder key and holds whatever data was typed into it. Use
made up data when you create one.

## Step 3: save it to a file

Put the string in a text file, alone. The tool ignores white space before and after it, so a final line feed
does no harm. Line breaks inside the string do: it must be on one line.

Keep the file outside the working copy, so it cannot be committed by accident. The examples below use
`~/twdiw-samples/credential.txt` and `~/twdiw-samples/presentation.txt`.

**Untested** with a sandbox credential. The files in `tools/twdiw-verify-cli/tests/fixtures` have the same
form, one string followed by a line feed, and are read by the tool in its tests. **Exercised.**

The tool refuses an input larger than 256 KiB.

## Step 4: run the tool

A credential:

```bash
./build/tools/twdiw-verify-cli ~/twdiw-samples/credential.txt
```

A presentation that answers a request, with the `client_id` and the `nonce` of that request:

```bash
./build/tools/twdiw-verify-cli ~/twdiw-samples/presentation.txt \
  --audience "<client_id of the request>" --nonce "<nonce of the request>"
```

A presentation the wallet made with no request, as it does to hand a credential over NFC. Such a presentation
names the holder as its own audience and carries a nonce the wallet chose, so there is nothing to compare:

```bash
./build/tools/twdiw-verify-cli ~/twdiw-samples/presentation.txt --skip-audience-check --skip-nonce-check
```

The tool reads the standard input when no file is named:

```bash
./build/tools/twdiw-verify-cli < ~/twdiw-samples/credential.txt
```

All four forms are **exercised** with the synthetic files, and **untested** with anything from the sandbox.
To see the tool work before you have a sandbox credential:

```bash
cd tools/twdiw-verify-cli/tests/fixtures
../../../../build/tools/twdiw-verify-cli credential.txt --now "$(cat now.txt)"
../../../../build/tools/twdiw-verify-cli presentation.txt --now "$(cat now.txt)" \
  --audience "$(cat presentation-audience.txt)" --nonce "$(cat presentation-nonce.txt)"
```

`--now` sets the time to verify at, in seconds since the Unix epoch. The synthetic files need it because
their validity period is fixed. A sandbox credential is verified at the time of the system clock, so leave
`--now` out unless you want to test an expired or a not yet valid one.

`--clock-skew` sets how many seconds the clock that gives the time may be from the clock of the issuer or of
the wallet. A credential or a presentation is then accepted that many seconds before its validity period
starts and that many seconds after it ends. The default is 0, so a presentation made on a phone whose clock
is a few seconds ahead of the computer is refused as not yet valid. The wallet verifier accepts a
presentation up to 30 seconds before its start, which `--clock-skew 30` matches:

```bash
./build/tools/twdiw-verify-cli ~/twdiw-samples/presentation.txt --clock-skew 30 \
  --audience "<client_id of the request>" --nonce "<nonce of the request>"
```

This form is **exercised** with the synthetic files and **untested** with anything from the sandbox.

### Reading the output

The last line is the answer:

| Last line | Exit code | Meaning |
|-----------|-----------|---------|
| `RESULT: VALID` | 0 | Every offline check passed. |
| `RESULT: INVALID (<reason>)` | 1 | The library refused the input. Nothing from the input is printed. |
| An `error:` line and no `RESULT` line | 2 | The verification was not run: bad arguments, a file that cannot be read, an empty input, one that is too large, or an input that is neither a credential nor a presentation. |

The tool decides whether the input is a credential or a presentation unless `--credential` or `--presentation`
says so. When it decides and the input is not even a JWS in compact serialization, for example because the
wrong file was saved, it ends with exit code 2 and says that the input is not a credential or a presentation.

The `Verified at` line ends with `(system clock)` or `(given with --now)`, so the output shows which time the
validity period was compared with. The `Clock skew allowed` line under it shows the value of `--clock-skew`
that was used.

An `INVALID` result on a real sandbox credential is not proof that the credential is bad. The library was
written from the ministry's source code and has not met a real credential, so the first thing to suspect is a
difference between that reading and what the sandbox issues. The open questions at the end of
[credential-format.md](credential-format.md) list the points most likely to differ. The reasons that are most
useful to report:

| Reason | What it suggests |
|--------|------------------|
| `Invalid encoding.` | A part of the input does not have the layout the library expects: a missing claim, a claim of another type, or an issuer identifier written another way. |
| `Unsupported algorithm or feature.` | The input uses something the library deliberately refuses, for example another `typ`, another kind of key in the identifier, or a selective disclosure feature outside `vc.credentialSubject`. |
| `Invalid signature.` | The key the library read from the issuer or holder identifier is not the key that signed. |
| `Element not found.` | A disclosure has no digest in `_sd`. The digest computation may differ from the issuer's. |
| `Expired.` or `Not yet valid.` | The time is outside the validity period. Check the system clock, try again with `--clock-skew 30` if the wallet clock may be ahead, then see the open question about time zones. |

## Step 5: do the checks the tool does not do

A `VALID` result means the input is authentic and well formed. The tool does not use the network, so it does
not check issuer trust, revocation, suspension or the credential schema, and it says so on every run. To
finish by hand, all **untested**:

- **Issuer trust.** The tool prints the issuer DID. The lookup is an HTTP GET of
  `<registry URL>/<issuer DID>`, where the registry URL ends in `/api/did/`. The wallet uses
  `<registry host>/api/did/<issuer DID>`. The answer is a JSON object, and the integer `data.status` in it must
  be 1. The other values are 0, not yet on chain, 2, revoked, and 3, failed qualification. Which host serves
  the registry of the sandbox is not confirmed.
- **Revocation and suspension.** The tool prints the list URL, the index and the purpose of every status
  entry. The list URL has the form `<base path>api/status-list/<credential type>/<group>` and answers with
  `{"statusList": "<status list JWT>"}`. The bit string is in `vc.credentialSubject.encodedList` of that JWT:
  standard base64 of a GZIP stream. The bit for index `i` is in byte `i / 8`, with `i % 8 = 0` as the most
  significant bit. A bit of 1 means revoked in a revocation list and suspended in a suspension list. The
  signature of the status list has to be verified as well, with the key set at the `jku` of its header. The
  tool cannot verify a status list.
- **Schema.** The tool prints the schema identifier, which is the address of a JSON Schema to check the
  disclosed claims against.

## What to share and what not to share

When you report a result:

- Share the last line of the output and the exit code.
- Share which step of this guide you followed and what you had to change.
- Do not share access tokens, in any form.
- Do not share a credential or a presentation that holds data about a real person. The disclosed claims are
  readable by anyone who has the string.
- A sandbox credential made with made up data can help to find the cause of a failure. Share it only if you
  are sure of what it holds, and say that it comes from the sandbox.
