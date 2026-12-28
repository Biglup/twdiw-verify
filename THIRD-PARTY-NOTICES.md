# Third-Party Notices

twdiw-verify is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)). It includes the third-party
material listed below. Each item stays under its own license.

## HACL*

HACL* is a formally verified cryptographic library. twdiw-verify uses it for SHA-256 and for ECDSA signature
verification over P-256, and compiles it into the library.

- Source: https://github.com/hacl-star/hacl-star
- Commit: `f557259007db9933442dde10aa995c1b00bd3446`
- License: MIT. The full text is in [lib/external/hacl/LICENSE.txt](lib/external/hacl/LICENSE.txt).
- Copyright (c) 2016-2022 INRIA, CMU and Microsoft Corporation. Copyright (c) 2022-2023 HACL* Contributors.

Files, all under `lib/external/hacl`:

| Files | Taken from | Use |
|-------|------------|-----|
| `Hacl_Hash_SHA2.c`, `Hacl_P256.c` | `dist/gcc-compatible` | Compiled into the library. |
| `Hacl_Hash_SHA2.h`, `Hacl_P256.h`, `Hacl_Krmllib.h`, `Hacl_Streaming_Types.h`, `Hacl_IntTypes_Intrinsics.h`, `Hacl_IntTypes_Intrinsics_128.h`, `lib_intrinsics.h`, `internal/*.h` except `internal/Hacl_Bignum_Base.h` | `dist/gcc-compatible` | Headers needed by the two sources above. |
| `internal/Hacl_Bignum_Base.h` | `dist/msvc-compatible` | A header needed by `Hacl_P256.c`. It differs from the copy in `dist/gcc-compatible` only in four helpers `Hacl_P256.c` does not call, which take their scratch space with `alloca` instead of a variable length array, which MSVC does not support. |
| `karamel/include/**`, `karamel/krmllib/dist/minimal/*.h` | `dist/karamel` | Support headers of KaRaMeL, the compiler that produces the HACL* C code. Their file headers state: Copyright (c) INRIA and Microsoft Corporation, licensed under the Apache 2.0 and MIT Licenses. |

## puff

puff is a small implementation of inflate, the decompression half of deflate, written by Mark Adler as part of
zlib. twdiw-verify uses it to decompress the bit string of a status list, and compiles it into the library.

- Source: https://github.com/madler/zlib, folder `contrib/puff`
- Commit: `3a4e51569cbdf19726935cd308e69d395d051935`
- Version: 2.3, 21 Jan 2013
- License: zlib license. The full text is in [lib/external/puff/LICENSE.txt](lib/external/puff/LICENSE.txt) and
  at the top of `puff.h`.
- Copyright (C) 2002-2013 Mark Adler.

Files, all under `lib/external/puff`:

| Files | Taken from | Use |
|-------|------------|-----|
| `puff.c` | `contrib/puff` | Compiled into the library. Not modified. |
| `puff.h` | `contrib/puff` | Header of the source above. Not modified. |

## mldsa-native

mldsa-native is a portable C implementation of ML-DSA, the signature scheme of FIPS 204. twdiw-verify uses it
for the experimental verification of ML-DSA-65 signatures, and compiles it into the library only when the CMake
option `TWDIW_ML_DSA_ENABLED` is ON. The option is off by default. Key generation and signing are left out of
the build by the configuration in `lib/src/crypto/ml_dsa_native_config.h`, which is part of twdiw-verify.

- Source: https://github.com/pq-code-package/mldsa-native
- Commit: `c9999d77599a9f0f0281ad745ad59a83f177b22c`
- Version: 2.1.0
- License: Apache License 2.0, ISC or MIT, at the choice of the user. The full text is in
  [lib/external/mldsa-native/LICENSE](lib/external/mldsa-native/LICENSE).
- Copyright (c) The mldsa-native project authors. Some files also state: Copyright (c) The mlkem-native project
  authors. The license file also names Dougall Johnson (2020) and Arm Limited (2022).

Files, all under `lib/external/mldsa-native` and none of them modified:

| Files | Taken from | Use |
|-------|------------|-----|
| `LICENSE` | the top folder | The license text. |
| `mldsa_native.c` | `mldsa` | Compiled into the library. It includes every other source below. |
| `mldsa_native.h` | `mldsa` | The public header. |
| `src/*.c`, `src/*.h`, `src/zetas.inc` | `mldsa/src` | Sources and headers of the portable C implementation. |
| `src/fips202/*.c`, `src/fips202/*.h` | `mldsa/src/fips202` | The SHAKE functions, in portable C. |

The assembly and intrinsics backends in the `native` folders and the default configuration file are not included.

## Wycheproof

Wycheproof is a collection of test vectors that check cryptographic implementations against known attacks. The
ECDSA P-256 with SHA-256 vectors and the ML-DSA-65 vectors are used by the unit tests only. They are not part of
the built library.

- Source: https://github.com/C2SP/wycheproof
- License: Apache License 2.0.
- Files used: `testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json` and
  `testvectors_v1/mldsa_65_verify_test.json`.

Files, both converted to a C++ header by `scripts/generate-wycheproof-vectors.py`:

| File | Content |
|------|---------|
| `lib/tests/crypto/es256_wycheproof_vectors.h` | The ECDSA P-256 with SHA-256 vectors. |
| `lib/tests/crypto/ml_dsa_65_wycheproof_vectors.h` | The ML-DSA-65 vectors. Of the 210 cases, 203 are checked for the outcome Wycheproof gives. The other 7 have a context string, which the library does not take: JOSE signatures always use an empty one. |
