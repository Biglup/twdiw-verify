# Post-quantum issuer signatures

An optional part of the C library that verifies credentials whose issuer signed with ML-DSA-65, the signature
scheme of [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), in the form
[RFC 9964](https://www.rfc-editor.org/info/rfc9964) defines for JOSE.

**It is experimental and off by default.**

- The ministry's wallet does not issue such credentials. Every credential it issues is signed with ES256, see
  [credential-format.md](credential-format.md). The credentials this part is tested with are synthetic.
- This is independent work. It is not affiliated with the ministry and not endorsed by it.
- Functions, names and results of this part may change or be removed in any version.

## What is supported

| Part of the format | With the option |
|--------------------|-----------------|
| Issuer signature of a credential | ES256, or ML-DSA-65 with an empty context string, as RFC 9964 requires |
| Issuer identifier | The `did:key` form of the wallet, with a P-256 key or with an RFC 9964 key inside: `kty` `AKP`, `alg` `ML-DSA-65`, `pub` |
| Presentation | May carry credentials of both kinds of issuer. The holder signs it with ES256 |
| Holder key: `sub`, `cnf.jwk` and the signature of the presentation | P-256 and ES256 only. An ML-DSA-65 key there is refused |
| Status lists | ES256 only |
| ML-DSA-44, ML-DSA-87, HashML-DSA, signatures that combine two algorithms | Refused |
| `did:key` identifiers with the raw ML-DSA-65 code of the multicodec table, `0x1211` | Refused |
| Language bindings | Not supported. They compile the library without this part and have no setting for it |
| Encryption, such as that of data in a QR code | Not part of the library, with or without the option |

The library only verifies. It has no code to create ML-DSA keys or signatures.

## Enabling it

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTOOLS_ENABLED=ON -DTWDIW_ML_DSA_ENABLED=ON
cmake --build build
./build/tools/twdiw-verify-cli tools/twdiw-verify-cli/tests/fixtures/credential-ml-dsa-65.txt --now 1781000000
```

The last command verifies a synthetic credential and ends with `RESULT: VALID`. The same command in a build
without the option ends with `RESULT: INVALID (Unsupported algorithm or feature.)`.

No call changes. `twdiw_credential_verify` and `twdiw_presentation_verify` accept both kinds of issuer, and so
do the functions of `twdiw/simple/simple.h` and the command line tool. The option also adds
`twdiw_ml_dsa_65_verify`, `twdiw_jwk_to_ml_dsa_65_public_key`, `twdiw_did_key_to_ml_dsa_65_public_key` and
`twdiw_jws_verify_ml_dsa_65`.

A CMake target that links `twdiw-verify` in the same build gets the definition `TWDIW_ML_DSA_ENABLED` with it.
A program that uses an installed library must define `TWDIW_ML_DSA_ENABLED` itself, or the headers declare the
library as if it had been built without the option.

In a build without the option none of this code is compiled, and these credentials are refused with
`TWDIW_ERROR_UNSUPPORTED`.

## How the algorithm is chosen

The type of the key inside the issuer identifier, `iss`, chooses the algorithm. The header never does: its
`alg` has to announce the algorithm the key already chose, or the credential is refused.

| Key in `iss` | `alg` in the header | Result |
|--------------|---------------------|--------|
| P-256 | `ES256` | The signature is verified as ES256 |
| P-256 | Anything else | `TWDIW_ERROR_UNSUPPORTED` |
| ML-DSA-65 | `ML-DSA-65` | The signature is verified as ML-DSA-65 |
| ML-DSA-65 | Anything else | `TWDIW_ERROR_UNSUPPORTED` |
| Another kind of key | Anything | `TWDIW_ERROR_UNSUPPORTED` |

Substitution fails for these reasons:

- **Another algorithm in the header.** It does not match the type of the key.
- **Another key in `iss`.** `iss` is in the signed payload, so the signature of the real issuer no longer
  verifies. An attacker who signs the changed payload with a key of their own gets a valid signature of their
  own identifier, which is not the identifier of the issuer.
- **A signature of the other algorithm.** It has another length and is refused before it is verified.

With either algorithm, your application decides whether the identifier in `iss` is trusted.

## What it protects, and what it does not

ES256 rests on a problem that a large enough quantum computer solves. An attacker with one could compute the
private key of an issuer from its identifier, which carries the public key, and sign credentials in its name.
ML-DSA is designed to resist that attack.

- **Turning the option on protects nothing by itself.** An ES256 credential can be forged by such an attacker
  for as long as your verifier trusts the ES256 identifier of its issuer, whatever other algorithms the
  verifier also accepts. An issuer is protected only when its ML-DSA-65 identifier is trusted and its ES256
  identifier no longer is.
- **The new identifier has to be trusted on its own.** The library does not link the two identifiers of one
  issuer. The ministry's trust registry was not tested with identifiers of this kind or of this length.
- **The holder is not protected.** The holder key is a P-256 key and it is written in the credential. An
  attacker who computes its private key and has the credential can present it as the holder.
- **Status lists are not protected.** They are signed with ES256.

[examples/pq-demo](../examples/pq-demo/README.md) shows what the trust list and a P-256 holder key mean for an
attack, with a simulated issuer, wallet and verifier. Its README lists what would have to change in the wallet
app, issuers, verifiers and the trust registry.

## Cost

The figures compare the first ES256 credential and presentation of the unit test fixtures with the same ones
signed by an ML-DSA-65 issuer: three disclosed claims, two status entries, one credential in the presentation.

| | ES256 issuer | ML-DSA-65 issuer |
|---|---|---|
| Public key | 64 bytes | 1952 bytes |
| Signature | 64 bytes | 3309 bytes |
| Issuer identifier | 186 characters | 3623 characters |
| Credential | 2520 characters | 11435 characters |
| Presentation of one credential | 4457 characters | 16344 characters |
| Work buffer of `twdiw_simple_credential_verify`, 64-bit | 207079 bytes | 938077 bytes |
| Stack of `twdiw_credential_verify`, with optimization | 5.5 to 7.5 KB | 17.8 to 18.1 KB |
| Stack of `twdiw_credential_verify`, without | About 9 KB | About 18.8 KB |
| Stack of `twdiw_presentation_verify`, with optimization | 6 to 8 KB | 18.3 to 18.6 KB |
| Stack of `twdiw_presentation_verify`, without | About 9.6 KB | About 19.4 KB |
| Time of `twdiw_credential_verify` | 0.4 ms | 2.6 ms |
| Time of `twdiw_presentation_verify` | 0.8 ms | 3.2 ms |

- **Sizes** are those of the fixtures. A JWK with other members or white space gives a longer identifier. The work
  buffer is the result of `twdiw_simple_credential_get_work_size` for each length. It covers the worst case for
  a text of that length, not what this credential uses.
- **Stack** is given as in [verify.h](../lib/include/twdiw/verify.h). It was measured on x86-64 Linux with gcc 11
  and clang 14, by filling the stack with a pattern and reading how much of it a call overwrote. An ES256
  credential needs practically the same stack in a library built with the option.
- **Time** is the median of 1000 calls, in each of three runs, on one x86-64 laptop with an Intel Core i7-1265U
  and gcc 11.4 at `-O3`. It is an example of the proportions, not a benchmark.

Most of the time is not the signature. Reading the key out of the identifier takes about 2.2 ms, because the
time to decode base58 grows with the square of its length. Verifying the ML-DSA-65 signature of the example
token of RFC 9964 takes about 0.08 ms, and the ES256 signature of the credential about 0.36 ms.

Two limits grow with the option, also for input that is then refused:

- An identifier may have 4096 characters of base58 instead of 1024. The most expensive text of that length was
  measured at about 2.7 ms with optimization, against 0.17 ms. See
  [base58.h](../lib/include/twdiw/encoding/base58.h).
- A workspace or a request limit chosen for the credentials of the wallet is too small for these. The example in
  the [README](../README.en.md) has room for 8192 characters.

The compiled library grows by about 19 KB, from 169629 to 188859 bytes as `size` counts them, with gcc 11.4 at
`-O3` on x86-64.

## How it is checked

The ML-DSA code is [mldsa-native](https://github.com/pq-code-package/mldsa-native), vendored unmodified. What is
proven about it is not what is proven about HACL\*. [assurance.md](assurance.md#the-ml-dsa-65-option) states what
applies to this build and what does not, and lists the tests.
