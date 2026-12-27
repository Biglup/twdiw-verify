# MISRA Compliance

The C sources under `lib/src` and `lib/include` use the MISRA C:2012 guidelines as their coding standard.
The check analyses the sources under `lib/src`. The headers under `lib/include` are analysed only as far
as the sources include them.

Compliance is checked with cppcheck and its MISRA addon on every pull request. The rule texts are licensed
material and are not part of this repository. The CI job reads them from the repository secret
`MISRA2012_RULESET`, which holds the rule texts file encoded in base64. The job fails without the secret. A
pull request from a fork does not receive repository secrets, so the job fails there too, whatever the change
is. Such a change has to be checked locally, as described below, or by a maintainer from a branch of this
repository.

## Deviations

| Rule | Category | Rationale |
|------|----------|-----------|
| 15.5: A function should have a single point of exit at the end | Advisory | Argument checks return early so the main logic of each function stays unindented and easy to review. |
| 11.8: A cast shall not remove any const or volatile qualification from the type pointed to by a pointer | Required | HACL* declares the message it hashes as a non-const pointer, although it only reads from it. The SHA-256 wrapper in `lib/src/crypto/sha256.c` takes the message as const and casts the qualifier away in the single call that hands it to HACL*. The cast is suppressed on that line only, and `-Wcast-qual` is turned off for that file only. |
| 11.4: A conversion should not be performed between a pointer to object and an integer type | Advisory | The functions of `twdiw/simple/simple.h` take one work buffer of bytes, at any address, and carve the arrays of structures the library decodes into out of it, so that a language binding has a single block of memory to manage and no alignment to arrange. `carve` in `lib/src/simple/simple.c` converts the address of the buffer to `uintptr_t` once, rounds it up to the strictest alignment among those structures, and converts the rounded address plus an offset that is a multiple of that alignment back to a pointer for each of the three kinds of structure. Going through the integer is what makes the rounding possible, and it keeps the deviation to this advisory rule: a cast between the pointer types would break the required rule 11.3. The conversions are suppressed on those four lines only. |

Rule 15.5 is suppressed for the whole library. Rule 11.4 applies to four lines of one function. Rule 11.8 is the
only deviation from a required rule and applies to one line. There are no deviations from mandatory rules.

## Design choices that keep the deviation list short

- The library does not allocate memory. Every function writes into buffers supplied by the caller.
- The library does not perform input or output.
- The cryptography is not written here. SHA-256 and ECDSA P-256 come from HACL*, a formally verified library
  vendored under `lib/external`. The optional ML-DSA-65 verification comes from mldsa-native, vendored in the
  same place. Vendored code is third-party code and is outside the scope of the check.
- The inflate that decompresses the bit string of a status list is not written here either. It is puff, from
  the contrib folder of zlib, vendored unmodified under `lib/external`. It uses `setjmp` and `longjmp`, which
  rule 21.4 does not allow in the sources of the library, and the wrapper in `lib/src/encoding/gzip.c` calls
  it without using either.

## Running the check locally

Place a copy of the MISRA C:2012 rule texts at `scripts/misra/misra2012` (the path is ignored by git), then run:

```bash
./scripts/misra/check_misra.sh -c /usr/bin -o ./scripts/misra/.results
```
