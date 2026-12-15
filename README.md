# twdiw-verify

C library for verifying Taiwan Digital Identity Wallet (數位憑證皮夾) credentials.

**Unofficial.** This library is not affiliated with or endorsed by the Ministry of Digital Affairs.

[繁體中文](README.zh-TW.md)

## Status

Early development. The library verifies a credential and a presentation offline: signatures, validity
periods, holder binding, disclosures, and the audience and nonce of a presentation.

**It does not check whether the issuer is trusted, or whether a credential was revoked or suspended.** Those
checks need the network. A successful verification returns the issuer identifier and the status list entries
of each credential so the caller can do them.

| Component | State |
|-----------|-------|
| Base64url encoding and decoding | Done |
| Base58 decoding | Done |
| JSON parsing | Done |
| JWS compact parsing and ES256 verification, P-256 keys from JWK | Done |
| P-256 keys from did:key identifiers | Done |
| SD-JWT parsing | Done |
| Issuer signature verification (ES256) | Done |
| Disclosure digest checks | Done |
| Holder key binding | Done |
| Credential verification: issuer signature, validity period, holder binding, disclosures | Done |
| Presentation verification: holder signature, audience, nonce, every credential it carries | Done |
| Revocation and suspension status | Not checked. The status list entries are returned for the caller to check. |
| Issuer trust registry | Not checked. The issuer identifier is returned for the caller to look up. |
| Credential schema | Not checked. The schema identifier is returned for the caller to check. |

## Goals

The wallet's reference verifier is a set of Java services. This library aims to provide the same checks as
portable C99 with no heap allocation, so that credentials can be verified on embedded devices and from other
languages through bindings.

## Building

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DTESTING_ENABLED=ON
cmake --build build
ctest --test-dir build
```

The tests need GoogleTest and a C++17 compiler. The library itself needs only a C99 compiler.

## How the code is checked

| Check | Tool | Command |
|-------|------|---------|
| Unit tests | GoogleTest | `ctest --test-dir build` |
| Memory errors and undefined behaviour | AddressSanitizer, UBSan | `-DSANITIZERS_ENABLED=ON` |
| Memory leaks | Valgrind | `valgrind ./build/lib/twdiw-verify-tests` |
| Coding standard | cppcheck with MISRA C:2012 | see [MISRA.md](MISRA.md) |
| Static analysis | cppcheck, clang-tidy | `-DCLANG_TIDY_ENABLED=ON` |
| Fuzzing | libFuzzer | `-DCMAKE_BUILD_TYPE=Fuzz` |
| Bounded proofs | CBMC | `./scripts/run-cbmc.sh` |

### What the proofs cover

The harnesses in `proofs/cbmc` are bounded model checking proofs. Each one states its bounds, and holds for
every input within them:

- `base64url_decode_harness.c`: the decoder is free of out of bounds access, overflow and undefined shifts for
  all inputs of up to 9 characters and all output buffer sizes up to 8 bytes, and reports the correct length.
- `base64url_round_trip_harness.c`: decoding inverts encoding for all byte strings of up to 6 bytes.
- `base58_decode_harness.c`: the base58 decoder is free of the same errors for all inputs of up to 24 characters and
  all output buffer sizes up to 24 bytes. A decoded result fits the buffer and has no more bytes than the input has
  characters.
- `json_parse_harness.c`: the JSON parser is free of out of bounds access, overflow and undefined shifts for all
  texts of up to 8 characters and all token arrays of up to 3 tokens. When it accepts a text, every token lies
  inside the text and links only to tokens of the document. When it rejects one, the document holds no tokens.
- `json_object_get_harness.c`: the object lookup, the array lookup, the string comparison and the string copy are
  free of the same errors for all documents of up to 4 tokens over a text of up to 8 characters, with names of up
  to 4 characters and output buffers of up to 6 characters. The tokens are arbitrary, so the proof covers documents
  the parser would never produce, with offsets, lengths and links that point anywhere. A value that is found is a
  token of the document, and a copied string fits the buffer and ends with a terminator.
- `jws_parse_harness.c`: the splitting of a JWS is free of the same errors for all tokens of up to 10 characters.
  When it accepts a token, the three parts are not empty, lie inside the token and cover it completely. When it
  rejects one, the view holds nothing. Decoding the header and the payload into buffers of up to 6 bytes is free of
  the same errors, and a decoded part fits the buffer and ends with a terminator.
- `sd_jwt_parse_harness.c`: the splitting of an SD-JWT credential is free of the same errors for all texts of up to
  11 characters and disclosure arrays of up to 3 entries. When it accepts a text, the token and the disclosures are
  not empty, lie inside the text one after the other and cover it except for an optional final tilde. When it
  rejects one, the view holds nothing. The check of the disclosures against the payload is not part of the proof.

They are not proofs for inputs of unbounded length.

## License

Apache License 2.0. See [LICENSE](LICENSE).
