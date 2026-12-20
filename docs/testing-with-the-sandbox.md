# Testing with the sandbox

This guide describes how to run a credential or a presentation from the Ministry of Digital Affairs sandbox
through the command line tool.

**Part of this guide has been exercised against the sandbox, and part of it has not.** On December 16, 2026
one credential was issued by the sandbox, read back and run through the tool, and its issuer was looked up in
the trust registry. Its status list and the key set of that list were downloaded and run through the tool
with it. No presentation has been taken from the sandbox, no credential was revoked there and no status list
with a set bit was seen, so the checks of disclosures and of presentations, and what the tool does for a
revoked credential, have only been run on synthetic data, built from the layout in
[credential-format.md](credential-format.md). Every step below carries one of two marks:

- **Exercised** means the step was run. The mark says with what: with the synthetic files in
  `tools/twdiw-verify-cli/tests/fixtures`, or against the sandbox on December 16, 2026. A sandbox step was
  run once, with one account and one credential.
- **Untested** means the step is written from the ministry's source code or from the API descriptions the
  sandbox publishes, and was not run. Expect to adapt it.

The sandbox publishes a description of the calls of each service on a Swagger page:

| Service | Base address | Swagger page |
|---------|--------------|--------------|
| Issuer | `https://issuer-sandbox.wallet.gov.tw` | `https://issuer-sandbox.wallet.gov.tw/swaggerui/` |
| Verifier | `https://verifier-sandbox.wallet.gov.tw` | `https://verifier-sandbox.wallet.gov.tw/swaggerui/` |

The calls in this guide are the ones those two descriptions list. The sandbox can change, so read the pages
before you rely on a call. This guide covers the sandbox only. Nothing in it was run against the production
services.

If you run an untested step, a report of what worked and what did not is welcome. Read
[What to share and what not to share](#what-to-share-and-what-not-to-share) first.

## What you need

- A build of the tool:

  ```bash
  cmake -S . -B build -DTOOLS_ENABLED=ON
  cmake --build build
  ```

  **Exercised.**

- An account on the wallet sandbox, which the ministry runs under `wallet.gov.tw`. How to register, and what
  an account is allowed to do, is described by the ministry and not here. A general account was used for the
  steps marked as exercised against the sandbox.
- The wallet application on a phone, set up for the sandbox. It receives the credential in step 3.
  **Exercised** against the sandbox on December 16, 2026. How to set the application up is described by the
  ministry and not here.

## Step 1: keep access tokens out of the repository

The sandbox gives an account one access token for the issuer service and another for the verifier service.
The API descriptions say that each token arrives in the account activation message of its service, and that
the two are not interchangeable. Both services take the token in an HTTP header named `Access-Token`.
**Exercised** against the sandbox on December 16, 2026 for the issuer token. **Untested** for the verifier
token.

Keep the tokens and the addresses in a file named `.env` at the root of your working copy and nowhere else:

```bash
TWDIW_ISSUER_ACCESS_TOKEN=
TWDIW_VERIFIER_ACCESS_TOKEN=
TWDIW_ISSUER_API_URL=https://issuer-sandbox.wallet.gov.tw
TWDIW_VERIFIER_API_URL=https://verifier-sandbox.wallet.gov.tw
TWDIW_REGISTRY_URL=https://frontend-uat.wallet.gov.tw/api/did
```

`TWDIW_ISSUER_ACCESS_TOKEN` and `TWDIW_VERIFIER_ACCESS_TOKEN` are the tokens. `TWDIW_ISSUER_API_URL` and
`TWDIW_VERIFIER_API_URL` are the base addresses of the issuer and verifier services, and `TWDIW_REGISTRY_URL`
is the address of the trust registry that step 6 queries. The issuer address and the registry address
answered the calls in this guide on December 16, 2026. The verifier address is the one its API description
names, and no call was made to it.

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

The examples below load the file into the environment of the shell first, so that no token is typed on a
command line or written into a script:

```bash
set -a
. ./.env
set +a
```

Do not add `--verbose` or `--trace` to the `curl` commands of this guide, and do not run them under `set -x`:
each of those prints the `Access-Token` header.

## Step 2: create a credential type in the issuer console

**Exercised** against the sandbox on December 16, 2026.

A credential is issued from a template that the account defines in the sandbox console:

1. In the issuer module, open VC management, then VC creation management.
2. Create a template. The one used for this guide was given a template code, a display name, a validity
   period, IAL level 1 and two custom fields restricted to letters and digits.
3. Open the details page of the template and copy the value labeled "Document type (credentialType)". For a
   general account it is the template code prefixed with `00000000_`.

That prefixed value is the `vcUid` the issuance call takes. The bare template code is not.

All general accounts belong to one organization, which the console shows as "General Account Organization",
and the templates of other general accounts are listed in the same view. The console is in Traditional
Chinese, and the labels above are given in English. Treat everything you enter as visible to other accounts:
use an invented template name, invented field names and invented values only.

## Step 3: issue a credential to the wallet

**Exercised** against the sandbox on December 16, 2026. The call was made once, with two fields. The commands
show one way to write it.

The issuance call is `POST /api/qrcode/data` on the issuer service, with the `Access-Token` header and a
JSON body:

| Member | Content |
|--------|---------|
| `vcUid` | The value from step 2 |
| `fields` | An array with one `{"ename": "<field name>", "content": "<value>"}` object for each field of the template |
| `issuanceDate` | Optional. The API description gives it as `yyyyMMdd`. Not used in the run. |
| `expiredDate` | Optional. The API description gives it as `yyyyMMdd`. Not used in the run. |

```bash
mkdir -p ~/twdiw-samples

curl --silent --show-error --request POST "$TWDIW_ISSUER_API_URL/api/qrcode/data" \
  --header "Access-Token: $TWDIW_ISSUER_ACCESS_TOKEN" \
  --header "Content-Type: application/json" \
  --data '{
    "vcUid": "<vcUid>",
    "fields": [
      {"ename": "<name of field 1>", "content": "<value of field 1>"},
      {"ename": "<name of field 2>", "content": "<value of field 2>"}
    ]
  }' \
  --output ~/twdiw-samples/issue.json
```

The answer has the HTTP status 201 and three members:

| Member | Content |
|--------|---------|
| `transactionId` | The identifier to read the credential back with in step 4. Keep it. |
| `qrCode` | The QR code for the wallet, as a PNG image in a data URL |
| `deepLink` | A link that opens the wallet application on a phone |

Scan the QR code with the wallet application and accept the credential there. One way to get the image out of
the answer, if `jq` is installed:

```bash
jq -r .qrCode ~/twdiw-samples/issue.json | sed 's/^data:image\/png;base64,//' | base64 -d \
  > ~/twdiw-samples/issue-qr.png
```

The issuer service has a second issuance call, `POST /api/qrcode/nodata`, whose body holds `vcUid` only.
**Untested.**

## Step 4: read the credential back

**Exercised** against the sandbox on December 16, 2026.

After the wallet has scanned the QR code, the issuer service returns the credential at
`GET /api/credential/nonce/<transactionId>`, with the `Access-Token` header and the `transactionId` of
step 3:

```bash
curl --silent --show-error "$TWDIW_ISSUER_API_URL/api/credential/nonce/<transactionId>" \
  --header "Access-Token: $TWDIW_ISSUER_ACCESS_TOKEN" \
  --output ~/twdiw-samples/lookup.json
```

The answer has the HTTP status 200 and is an object with one member, `credential`. The API description says
the call answers with an error until the wallet has scanned the QR code. That case is **untested**.

**What this call returns is the signed part of the credential, without its disclosures.** A credential as the
wallet receives it has this layout, described in [credential-format.md](credential-format.md):

```
<header>.<payload>.<signature>~<disclosure 1>~<disclosure 2>~...~<disclosure n>
```

The value of `credential` was the first part only:

```
<header>.<payload>.<signature>
```

It has no `~` and no disclosure. The disclosures, which hold the values of the fields, are delivered to the
wallet and are not returned by this call. The consequences:

- The tool can verify this string: the signature, the type, the validity period and the agreement of `sub`
  and `cnf.jwk` do not depend on the disclosures.
- The tool shows no disclosed claims for it, and its check of disclosures against the digests in `_sd` has
  nothing to work on.
- Checking disclosures on real data needs a credential with its disclosures, which in practice means a
  presentation. See step 7.

Put the string in a text file, alone:

```bash
jq -r .credential ~/twdiw-samples/lookup.json > ~/twdiw-samples/credential.txt
```

The tool ignores white space before and after the string, so a final line feed does no harm. Line breaks
inside the string do: it must be on one line. The tool refuses an input larger than 256 KiB.

Keep these files outside the working copy, so they cannot be committed by accident. The examples use
`~/twdiw-samples`. The files in `tools/twdiw-verify-cli/tests/fixtures` have the same form, one string
followed by a line feed, and are read by the tool in its tests. **Exercised** with the synthetic files.

A credential made for the sandbox still names a holder key and holds whatever data was typed into it. Use
made up data when you create one.

## Step 5: run the tool

A credential:

```bash
./build/tools/twdiw-verify-cli ~/twdiw-samples/credential.txt
```

**Exercised** against the sandbox on December 16, 2026, with the string from step 4 and a tool built from the
main branch. The last line was `RESULT: VALID`, with no disclosed claims. The issuer key that the tool reads
from the `did:key` identifier in `iss` verified the ES256 signature, and the checks of the type header, of the
validity period and of the agreement of `sub` and `cnf.jwk` passed. The check of disclosures was not
exercised, because the input held none.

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

All four forms are **exercised** with the synthetic files. The two presentation forms are **untested** with
anything from the sandbox. To see the tool work before you have a sandbox credential:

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
| `RESULT: INVALID (<reason>)` | 1 | The library refused the input, and nothing from the input is printed. Or the input passed and a status list given with `--status-list` makes it invalid: the reason then starts with `Revoked`, `Suspended` or `Status unknown`, see step 6. |
| An `error:` line and no `RESULT` line | 2 | The verification was not run: bad arguments, a file that cannot be read, an empty input, one that is too large, an input that is neither a credential nor a presentation, a status list file that holds no status list, or a status key file the key cannot be taken from. |

The tool decides whether the input is a credential or a presentation unless `--credential` or `--presentation`
says so. When it decides and the input is not even a JWS in compact serialization, for example because the
wrong file was saved, it ends with exit code 2 and says that the input is not a credential or a presentation.

The `Verified at` line ends with `(system clock)` or `(given with --now)`, so the output shows which time the
validity period was compared with. The `Clock skew allowed` line under it shows the value of `--clock-skew`
that was used.

An `INVALID` result on a real sandbox credential is not proof that the credential is bad. The library was
written from the ministry's source code and has met one real credential, of one type, without its
disclosures. The first thing to suspect is still a difference between that reading and what the sandbox
issues. The open questions at the end of [credential-format.md](credential-format.md) list the points most
likely to differ. The reasons that are most useful to report:

| Reason | What it suggests |
|--------|------------------|
| `Invalid encoding.` | A part of the input does not have the layout the library expects: a missing claim, a claim of another type, or an issuer identifier written another way. |
| `Unsupported algorithm or feature.` | The input uses something the library deliberately refuses, for example another `typ`, another kind of key in the identifier, or a selective disclosure feature outside `vc.credentialSubject`. |
| `Invalid signature.` | The key the library read from the issuer or holder identifier is not the key that signed. |
| `Element not found.` | A disclosure has no digest in `_sd`. The digest computation may differ from the issuer's. |
| `Expired.` or `Not yet valid.` | The time is outside the validity period. Check the system clock, try again with `--clock-skew 30` if the wallet clock may be ahead, then see the open question about time zones. |

## Step 6: do the checks the tool does not do

A `VALID` result means the input is authentic and well formed. The tool does not use the network, so it does
not check issuer trust or the credential schema, it checks revocation and suspension only against status
lists that are given to it in files, and it says on every run what it left unchecked. To finish by hand:

- **Issuer trust.** **Exercised** against the sandbox on December 16, 2026. The tool prints the issuer DID.
  The lookup is an HTTP GET of `<registry URL>/<issuer DID>` and takes no access token:

  ```bash
  curl --silent --show-error "$TWDIW_REGISTRY_URL/<issuer DID>"
  ```

  The answer is a JSON object, and the integer `data.status` in it must be 1. The other values are 0, not yet
  on chain, 2, revoked, and 3, failed qualification. For the issuer of the sandbox credential the answer had
  `code` 0, `data.status` 1 and the name of the issuer's organization, which is in Traditional Chinese and
  reads "Digital Credential Wallet Sandbox" in English.
- **Revocation and suspension.** **Exercised** against the sandbox on December 16, 2026 for one revocation
  list in which no bit was set, and with the synthetic files. **Untested** against the sandbox for a list with
  a set bit and for a suspension list.
  The tool prints the list URL, the index and the purpose of every status entry. The sandbox credential
  carried one entry, for revocation, with a list address of the form
  `https://issuer-vc.wallet.gov.tw/api/status-list/<vcUid>/r0`, and no suspension entry. The tool does not
  download the list, but it checks a list that is given to it in a file. The three steps below were run once
  for that entry. The tool printed `Status: bit 0, not set in status list 1` under it and ended with
  `RESULT: VALID`.

  1. Download the list of each status entry. The list URL takes no access token and answers with
     `{"statusList": "<status list JWT>"}`:

     ```bash
     curl --silent --show-error "<List URL of the status entry>" --output status-list-r0.json
     ```

  2. Download the key set the list is signed with. The header of the status list JWT names its address in
     `jku` and the key in it in `kid`. From the source code the address is `api/keys` under the base path of
     the issuer, the same address the `jku` of the sandbox credential named, and the answer is
     `{"keys": [<issuer public JWK>, <status list public JWK>]}`. The address takes no access token. In the
     sandbox the answer held two P-256 keys with the key ids `key-1` and `key-2`, and the list named `key-2`:

     ```bash
     curl --silent --show-error "https://issuer-vc.wallet.gov.tw/api/keys" --output status-keys.json
     ```

     Whether that address is the right one for a given list is for you to check against the `jku` of the
     list. The tool does not read `jku`. It takes the key set as given, so the answer it gives is only as
     good as the place the key set came from.

  3. Run the tool with both files. Give `--status-list` once for each list:

     ```bash
     ./build/tools/twdiw-verify-cli credential.txt --status-list status-list-r0.json --status-key status-keys.json
     ```

     The tool takes the key whose key id is the `kid` of the list header from the key set, or the one named
     with `--status-kid`. It verifies the signature of each list, its validity period, and that it is the
     list of the entry by its address and its purpose, then reads the bit. Under each status entry a line
     says what was found:

     | Line | Meaning |
     |------|---------|
     | `Status: bit 0, not set in status list <n>` | The credential is not revoked, or not suspended, according to that list. |
     | `Status: bit 1, SET in status list <n>` | The credential is revoked or suspended. The result is `INVALID`. |
     | `Status: UNKNOWN, status list <n> was refused (<reason>)` | The list did not pass, so the status is not known. The result is `INVALID`. |
     | `Status lists: <n> of the lists given are the list of this entry. The bit is set when any of them has it set.` | More than one file holds the list of the entry. All of them were read, and the line above it reports the bit as set when any of them has it set. |
     | `Status: NOT CHECKED, none of the status lists given is the list of this entry` | No file given holds the list with the address and the purpose of the entry. The result is not changed, and the notice at the end counts the entry. |

     The run with the synthetic files, from the folder `tools/twdiw-verify-cli/tests/fixtures`, is:

     ```bash
     ../../../../build/tools/twdiw-verify-cli credential.txt --now 1781000000 \
       --status-list status-list-revocation.json --status-list status-list-suspension.txt \
       --status-key status-keys.json
     ```

  A status list of the issuer is valid for one day, so download it shortly before the run. A list that is
  refused as `Expired.` is an old download. A list refused as `Invalid signature.` was verified with a key
  that did not sign it: check that the key set is the one at the `jku` of the list and that `--status-kid`,
  if given, names the status list key and not the issuer key. A refusal as `Invalid encoding.` or
  `Status list mismatch.` on a real list is most likely a difference between the layout this library was
  written from and what the sandbox serves, and is worth reporting: one real status list has been examined,
  a revocation list with no bit set.

  What the bit string looks like, for a check by hand: it is in `vc.credentialSubject.encodedList` of the
  JWT, as standard base64 of a GZIP stream. The bit for index `i` is in byte `i / 8`, with `i % 8 = 0` as the
  most significant bit. A bit of 1 means revoked in a revocation list and suspended in a suspension list.
- **Schema.** **Untested.** The tool prints the schema identifier, which is the address of a JSON Schema to
  check the disclosed claims against. In the sandbox credential it was an address under
  `https://frontend-uat.wallet.gov.tw/api/schema/`. It was not downloaded.

## Step 7: what has not been exercised

Everything in this step is **untested**. The calls are the ones the API descriptions list.

### Presentations

The sandbox verifier service has two calls, both with the `Access-Token` header and the verifier token:

| Call | Input | Answer |
|------|-------|--------|
| `GET /api/oidvp/qrcode` | Query parameters `ref`, the code of a verification template defined in the verifier console, and `transactionId`, an identifier of at most 50 characters that the caller makes up and does not reuse | `transactionId`, `qrcodeImage` and `authUri`, a link that opens the wallet application |
| `POST /api/oidvp/result` | A JSON body `{"transactionId": "<transactionId>"}` | `verifyResult`, `resultDescription`, `transactionId` and `data` |

`data` is a list with one object for each credential presented. Each object has `credentialType` and `claims`,
a list of objects with `ename`, `cname` and `value`.

**The verifier result does not return the signed presentation.** It gives the outcome of the ministry's own
verification and the claims in clear text. There is no JWT in it for the tool to verify, so these two calls
cannot be used to run a presentation through the tool, and they do not show whether this library checks
real disclosures correctly.

A presentation in signed form is the single JWT the wallet sends to a verifier:

```
<header>.<payload>.<signature>
```

Ways that could give one, none of them exercised:

- **A verifier you control.** The wallet posts the presentation to the `response_uri` of the verifier's
  request, as the form field `vp_token`. If you can make the wallet answer a request that points at your own
  address, save the value of `vp_token`. Also record the `client_id` and the `nonce` of the request your
  verifier sent: the tool needs both to check the presentation. Whether the sandbox wallet accepts such a
  request is not confirmed.
- **A presentation the wallet makes with no request**, as it does to hand a credential over NFC.

Each entry of `vp.verifiableCredential` in the payload of a presentation is a credential, with only the
disclosures the holder chose. The tool already verifies each of them when it verifies the presentation, so
there is no need to split them out.

### Revocation through the API

The issuer service revokes a credential at `PUT /api/credential/<cid>/revocation`, with the `Access-Token`
header. `<cid>` is the last path segment of the `jti` of the credential, which the tool prints as
`Credential id`. The API description lists `revocation` as the only action, says the answer holds
`credentialStatus` with the value `REVOKED`, and says a revocation cannot be undone.

A credential revoked this way is the test the status list check still needs: download its revocation list
again after the call, as in step 6, and run the tool with it. The expected last line is
`RESULT: INVALID (Revoked: the bit of a revocation entry is set in its status list.)`. How long the issuer
takes to publish a list with the new bit is not known.

### Production

No production host was contacted. The addresses, the accounts and the tokens of this guide are those of the
sandbox.

## What to share and what not to share

When you report a result:

- Share the last line of the output and the exit code.
- Share which step of this guide you followed and what you had to change.
- Do not share access tokens, in any form.
- Do not share a credential or a presentation that holds data about a real person. The disclosed claims are
  readable by anyone who has the string.
- A sandbox credential made with made up data can help to find the cause of a failure. Share it only if you
  are sure of what it holds, and say that it comes from the sandbox.
