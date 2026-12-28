# Integration guide

When to use twdiw-verify, how to deploy it, and what your application must still do.

## Deployment patterns

### 1. Backend service

A web service in Node, Python, Go, Rust, Java or .NET receives presentations and calls a binding.

```mermaid
flowchart LR
    W["Wallet app"] -- "vp_token" --> S["Your backend"]
    S -- "binding call" --> L["twdiw-verify"]
    S --> DB["Your database"]
    S -. "registry, status lists" .-> N["Network"]
```

- Use the binding for your language; see [bindings/](../bindings/README.md).
- Cache registry answers and status lists with a short lifetime that matches your risk.
- Start from an [example verifier](../examples/README.md).

### 2. Embedded reader or kiosk

A device at a door or counter verifies on the spot, with intermittent or no connectivity.

```mermaid
flowchart LR
    W["Wallet app"] -- "presentation" --> D["Device"]
    D -- "C call" --> L["twdiw-verify"]
    C["Periodic sync"] -. "status lists, trusted issuers" .-> D
```

- Link the static library; no heap, about 6 to 8 KB of stack.
- Sync status lists and the list of trusted issuer DIDs when the device is online.
- Decide in advance how stale a status list may be before the device refuses.

### 3. Independent second check

Run the library next to the ministry's verifier modules and compare verdicts. A disagreement is a signal to
investigate before accepting.

### 4. Offline audit

Use the command line tool to check credentials and presentations saved from production or from the sandbox.
See [command-line.md](command-line.md).

## Responsibilities

| The library does | Your application must |
|------------------|-----------------------|
| Verify the issuer signature with the key in the issuer's `did:key` | Look the issuer DID up in the trust registry and accept only status 1 (effective) |
| Check `nbf` and `exp` against the time you pass | Pass an accurate current time, and choose a clock skew of at most one day |
| Check every disclosed claim against the signed digests | Decide which claims the use case requires, and refuse otherwise |
| Check the presentation is signed by the credential's holder key | Generate an unpredictable nonce per request and accept it once |
| Check every credential of a presentation names the same holder, refuse two credentials with the same issuer-signed header and payload whatever their disclosures or signature encoding, and return that `sub` as the holder | Recognize a returning holder by the holder public key, not by the holder identifier |
| Compare audience and nonce with the values you expect | Pass the audience and nonce of the request this answer belongs to |
| Verify a status list with the key you supply and read the bit | Download the status list and its key set, and trust the key |
| Return the schema identifier | Validate claims against the schema if your use case needs it |
| Refuse malformed, oversized or tampered input | Limit request sizes at your transport layer too |

## Checklist before going live

- [ ] Every verification passes the current time from a synchronized clock.
- [ ] The nonce is random, bound to one request, and rejected on reuse.
- [ ] The issuer DID of every accepted credential is effective in the trust registry.
- [ ] Every status entry of every accepted credential is checked against a fresh status list.
- [ ] The status list key comes from the issuer's published key set over HTTPS.
- [ ] Only the claims you need are requested, stored and logged.
- [ ] A limit per holder, or a check for a repeat, goes by the holder public key, which is the stable identity
      of the holder key. One key can be written as more than one `did:key`.
- [ ] Presentations, not bare credentials, are accepted wherever you need to know who presents a credential. A
      credential alone shows only that its `sub` and `cnf.jwk` name the same key; only a presentation proves
      the presenter holds that key.
- [ ] The nonce, not the presentation text or its hash, is the replay key. An ES256 signature has more than
      one valid encoding, because RFC 7518 does not require a low S, so the same presentation can be written
      as different texts.
- [ ] The key set given for a status list holds only keys of the issuer you trust. A status list is also
      checked for its period, its `typ`, its `vc.type` and its `statusPurpose`, and its `jti` must equal the
      `statusListCredential` address in the status entry of the credential, not the address you downloaded it
      from. Its `iss` is never read, so a list signed by any key of the set is accepted. The C core takes one
      public key; the simple layer and the bindings take a key set and pick the key by `kid`.
- [ ] Code that reads a disclosure value does not assume member names are unique. A value can repeat a member
      name; the bindings differ in what they keep, so check the README of your binding. The raw value
      (`rawValue`, `raw_value`, `RawValue` or `rawValue()`, by binding) keeps the issuer's text apart from
      white space outside its strings: read it when the exact value matters.
- [ ] Verification results, not credentials, are what you log. Results are safe to log in every binding.
- [ ] Input size limits are enforced before calling the library.
- [ ] Multithreaded C programs call `twdiw_gzip_initialize` once at start-up; bindings do this for you.
- [ ] The library version is pinned, and upgrades are tested against your own fixtures.

A library built with the experimental option `TWDIW_ML_DSA_ENABLED` adds these points. See
[post-quantum.md](post-quantum.md).

- [ ] An ML-DSA-65 issuer identifier is trusted on its own, by the same lookup as any other. A valid ML-DSA-65
      signature does not make an issuer trusted.
- [ ] The ES256 identifier of an issuer that has moved to ML-DSA-65 is no longer trusted. Until then its ES256
      credentials verify, forged ones included if its key is broken.
- [ ] The stack has room for about 18 to 19 KB instead of 6 to 8 KB, more without optimization, and the workspace
      and the request limits have room for credentials of about 11 KB instead of 2.5 KB.

## Choosing the interface

| You are writing | Use |
|-----------------|-----|
| C or C++ | `twdiw/verify.h` and `twdiw/status/status_list.h`: typed results, your own workspace |
| A new language binding | `twdiw/simple/simple.h`: text in, one JSON document out |
| An application in one of the six languages | The binding for that language |
| A script or a one-off check | `twdiw-verify-cli` |

## Checking revocation and suspension in C

Each entry of `credential.status` names a status list by its address, the index of the credential in it and
what the list tells: `revocation` or `suspension`. The caller downloads what the issuer serves at that address
and the key the list is signed with, and the library does the rest offline. It verifies the signature of the
list before it reads anything from it, checks its validity period, checks that the list has the address and
the purpose of the entry, decompresses its bit string and reads the bit of the credential.

```c
#include <twdiw/twdiw.h>

#define MAX_STATUS_LIST_LENGTH 4096U

static char               list_text[TWDIW_STATUS_LIST_MAX_TEXT_SIZE(MAX_STATUS_LIST_LENGTH)];
static twdiw_json_token_t list_tokens[TWDIW_STATUS_LIST_MAX_TOKENS(MAX_STATUS_LIST_LENGTH)];
static byte_t             list_bytes[TWDIW_STATUS_LIST_MAX_BYTES_SIZE(MAX_STATUS_LIST_LENGTH)];

bool is_in_good_standing(
  const twdiw_credential_status_t* status,
  const char*                      answer,
  size_t                           answer_length,
  const byte_t*                    status_list_key,
  int64_t                          now);

bool
is_in_good_standing(
  const twdiw_credential_status_t* status,
  const char*                      answer,
  size_t                           answer_length,
  const byte_t*                    status_list_key,
  int64_t                          now)
{
  twdiw_status_list_workspace_t workspace = { 0 };
  twdiw_slice_t                 token     = { 0 };
  bool                          is_set    = true;

  workspace.text        = list_text;
  workspace.text_size   = sizeof(list_text);
  workspace.tokens      = list_tokens;
  workspace.tokens_size = sizeof(list_tokens) / sizeof(list_tokens[0]);
  workspace.bytes       = list_bytes;
  workspace.bytes_size  = sizeof(list_bytes);

  if (answer_length > MAX_STATUS_LIST_LENGTH)
  {
    return false;
  }

  if (twdiw_status_list_get_token(answer, answer_length, list_tokens, workspace.tokens_size, &token) != TWDIW_SUCCESS)
  {
    return false;
  }

  const twdiw_error_t result = twdiw_status_list_check(
    token.text,
    token.length,
    status_list_key,
    TWDIW_ES256_PUBLIC_KEY_SIZE,
    status,
    now,
    NULL,
    &workspace,
    &is_set);

  return (result == TWDIW_SUCCESS) && !is_set;
}
```

`answer` is what the issuer serves at `status->list`: a JSON object whose `statusList` member is the list, a
JWT. `status_list_key` is the P-256 key the list must be signed with, X then Y. The function is called once for
every entry of every credential, and a credential is in good standing only when it returns true for all of
them.

A program that checks status lists from more than one thread must call `twdiw_gzip_initialize` once, from one
thread, before any other thread calls `twdiw_status_list_check` or `twdiw_gzip_decompress`. See
[platform.md](platform.md).

The check fails closed. `is_set` is false only when the function returns `TWDIW_SUCCESS` and the bit is 0. Any
other result means the status is not known, and a credential whose status is not known is not to be accepted.

The status list key is not the key of the issuer identifier. The header of a status list names it: `jku` is
the address of a key set, a JSON object with a `keys` array, and `kid` is the key id of the key in it.
`twdiw_jwk_set_get_es256_public_key` reads the key with a given id out of such a set once it is downloaded and
parsed with `twdiw_json_parse`. The library does not decide whether that key is to be trusted. A key fetched
from an address that the list itself names proves nothing on its own, so the caller needs a reason to trust
the address, or a copy of the key obtained some other way.

The bit string may be up to 64 KiB once decompressed, `TWDIW_STATUS_LIST_MAX_SIZE`, four times the 16 KiB the
issuer writes. A list that expands to more is refused before anything is written past that bound, whatever
memory the workspace has. A workspace sized with the macros above is never too small. One that is sized for
the lists of the wallet can be much smaller: about 1.3 times the length of the list in text, 64 tokens, and
the 16 KiB of the bit string plus the few dozen bytes it compresses to.
[lib/include/twdiw/status/status_list.h](../lib/include/twdiw/status/status_list.h) lists every check in the order
it runs and the error code each failure gives.

## Error handling

| Outcome | What you get | What to do |
|---------|--------------|------------|
| Valid | A result with the verified data | Continue with registry and status checks |
| Invalid | A result with an error name such as `TWDIW_ERROR_INVALID_SIGNATURE` | Refuse; log the error name, not the input |
| Misuse | An exception or error in the binding's language | Fix the calling code |
| Internal defect | A binding-specific internal error, never a crash | Report it |

Error names are stable across versions. Messages are for people and may be reworded.
