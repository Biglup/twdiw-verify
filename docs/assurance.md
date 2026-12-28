# Assurance

How twdiw-verify is checked, what each check covers, and how to run it yourself. Every check below runs in
continuous integration, with one exception: fuzzing runs on pull requests only, for 60 seconds per target, and
not on a push to `main`. The workflow of a binding runs when that binding, `lib/`, the shared test data or its
own workflow file change. The workflows of the Python, Rust, Java, Go and .NET bindings also run when
`VERSION` changes, and the one of Go also when `go.mod` changes. The other workflows run on every pull request
and every push to `main`, except three. The Git Checks workflow runs on pull requests only. The examples
workflow runs only when the files it uses change. The release workflow runs on every version tag, on a pull
request or a push to a release branch that changes the files it uses, and when it is started by hand.

## At a glance

| Practice | Tool | Covers | CI workflow |
|----------|------|--------|-------------|
| Coding standard | [MISRA C:2012](https://misra.org.uk/) via the cppcheck MISRA addon | Every source in `lib/src` | Static Code Analysis |
| Bounded proofs | [CBMC](https://www.cprover.org/cbmc/) | Nine harnesses over the parsers and decoders | Formal Verification |
| Verified cryptography | [HACL\*](https://github.com/hacl-star/hacl-star) | ES256 (P-256 ECDSA) and SHA-256 | Vendored, unmodified |
| Unit tests | [GoogleTest](https://github.com/google/googletest) | The library and the command line tool | Build and Unit Tests |
| Memory safety | [AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html), [UBSan](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html) | The whole test suite, gcc and clang | Build and Unit Tests |
| Memory errors and leaks | [Valgrind](https://valgrind.org/) | The whole test suite | Memory Leak Detection |
| Fuzzing | [libFuzzer](https://llvm.org/docs/LibFuzzer.html) | Nine fuzz targets, each reaching success from an empty corpus | Fuzzing |
| Static analysis | cppcheck, [clang-tidy](https://clang.llvm.org/extra/clang-tidy/) | Library sources, warnings as errors | Static Code Analysis, Build and Unit Tests |
| Formatting | clang-format 15 | All C sources | Static Code Analysis |
| Cross-language equivalence | Shared test data | Every case of the shared test data, reproduced byte for byte by all six bindings | One workflow per binding |

## MISRA C:2012

[MISRA C](https://misra.org.uk/) is the coding standard used for safety-critical C in automotive, aerospace and
medical software. It restricts the language to a subset with defined, analyzable behavior.

- The library sources report **zero violations**.
- Three deviations are documented, each limited to the lines that need it:

| Rule | Category | Where | Why |
|------|----------|-------|-----|
| 15.5 single exit | Advisory | Throughout | Early returns on argument checks keep functions flat and reviewable |
| 11.8 cast removes `const` | Required | One line in `lib/src/crypto/sha256.c` | HACL\* declares a read-only input as non-const |
| 11.4 pointer to integer | Advisory | Four lines in `lib/src/simple/simple.c` | Aligning arrays inside one caller buffer for bindings |

Full rationale: [MISRA.md](../MISRA.md). Run it: `./scripts/misra/check_misra.sh -c /usr/bin -o ./scripts/misra/.results`
(needs the MISRA rule texts, which are licensed and not in the repository).

## Bounded proofs with CBMC

[CBMC](https://www.cprover.org/cbmc/) is a bounded model checker for C. It explores **every** execution of a
function for **every** input up to a stated size, and proves the absence of out-of-bounds access, arithmetic
overflow, undefined shifts and failed assertions. A test checks the inputs it is given; a bounded proof checks
all of them within the bound.

Run it: `CBMC=/path/to/cbmc ./scripts/run-cbmc.sh`

### What the proofs cover

The harnesses in `proofs/cbmc` are bounded model checking proofs. Each one states its bounds, and holds for
every input within them:

- `base64url_decode_harness.c`: the decoder is free of out of bounds access, overflow and undefined shifts for
  all inputs of up to 9 characters and all output buffer sizes up to 8 bytes, and reports the correct length.
- `base64url_round_trip_harness.c`: decoding inverts encoding for all byte strings of up to 6 bytes.
- `base64_decode_harness.c`: the decoder of base64 with padding is free of the same errors for all inputs of up
  to 13 characters and all output buffer sizes up to 10 bytes. Accepted input is a whole number of groups of four
  characters, and the decoded length fits the buffer and is at most two less than the largest length the input
  can decode to.
- `gzip_decompress_harness.c`: the reader of the GZIP container is free of the same errors for all inputs of up
  to 64 bytes and all output buffer sizes up to 8 bytes, with every combination of flags and optional fields.
  The inflate itself is not part of the proof: a stand-in gives every outcome an inflate that keeps to its
  contract can have. The range handed to the inflate is not empty and lies inside the input, before the
  trailer, and the length reported on success fits the buffer.
- `base58_decode_harness.c`: the base58 decoder is free of the same errors for all inputs of up to 24 characters and
  all output buffer sizes up to 24 bytes. A decoded result fits the buffer and has no more bytes than the input has
  characters.
- `json_parse_harness.c`: the JSON parser is free of out of bounds access, overflow and undefined shifts for all
  texts of up to 8 characters and all token arrays of up to 3 tokens. When it accepts a text, every token lies
  inside the text and links only to tokens of the document. When it rejects one, the document holds no tokens.
- `json_object_get_harness.c`: the object lookup, the array lookup, the string comparisons and the string copy are
  free of the same errors for all documents of up to 5 tokens over a text of up to 12 characters, with names of up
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

## Verified cryptography

No cryptography is written by hand. Signature verification and hashing come from
[HACL\*](https://github.com/hacl-star/hacl-star), a library whose C code is generated from implementations
proven correct, memory safe and free of secret-dependent timing in [F\*](https://www.fstar-lang.org/). The
vendored files are unmodified; see [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md). This does not extend to
the experimental ML-DSA-65 verification, see [The ML-DSA-65 option](#the-ml-dsa-65-option).

ES256 is tested against all 262 [Wycheproof](https://github.com/C2SP/wycheproof) P-256 vectors and the
RFC 7515 known-answer example.

## Fuzzing

Nine [libFuzzer](https://llvm.org/docs/LibFuzzer.html) targets, one per parser and per entry point. Targets that
need signed input embed signed fixtures and mutate around them, so that the success path is reached from an
empty corpus, not only the error paths.

Run them: `cmake -S . -B build/fuzz -DCMAKE_BUILD_TYPE=Fuzz -DCMAKE_C_COMPILER=clang && cmake --build build/fuzz`,
then run each binary in `build/fuzz/fuzz/`.

## Sanitizers and Valgrind

| Build | Command |
|-------|---------|
| AddressSanitizer and UBSan | `cmake -S . -B build -DTESTING_ENABLED=ON -DSANITIZERS_ENABLED=ON && cmake --build build && ctest --test-dir build` |
| Valgrind | `valgrind --error-exitcode=1 --leak-check=full ./build/lib/twdiw-verify-tests` |

## The ML-DSA-65 option

The CMake option `TWDIW_ML_DSA_ENABLED`, off by default, adds the experimental verification described in
[post-quantum.md](post-quantum.md). Its ML-DSA code is
[mldsa-native](https://github.com/pq-code-package/mldsa-native) 2.1.0, vendored unmodified and compiled as
portable C, for verification only, with `MLD_CONFIG_REDUCE_RAM`, which trades speed for a smaller stack.

### What is proven about mldsa-native

These statements come from the README, the
[SOUNDNESS.md](https://github.com/pq-code-package/mldsa-native/blob/c9999d77599a9f0f0281ad745ad59a83f177b22c/SOUNDNESS.md)
and the
[CI configuration](https://github.com/pq-code-package/mldsa-native/blob/c9999d77599a9f0f0281ad745ad59a83f177b22c/.github/workflows/cbmc.yml)
of the vendored version. The proofs are the work of its authors. They were not run again here.

| Claim of mldsa-native | Applies to this build? |
|-----------------------|------------------------|
| CBMC proofs show the absence of various classes of undefined behavior in the C code, including out-of-bounds memory access and integer overflow. They cover all C code of its `src` and `src/fips202` folders except the Armv8.1-M backend and the debug code | Yes, as proofs about the C source. The CI of mldsa-native runs them for ML-DSA-65 with and without `MLD_CONFIG_REDUCE_RAM`. Its proof configuration differs from this build in other settings, for example it does not leave out signing |
| HOL Light proofs show that its AArch64 and x86-64 assembly and its RV32IM arithmetic backend are functionally correct and memory safe | No. No assembly backend is compiled here |
| The assembly is proven to have secret-independent timing | No, for the same reason. Verification uses no private key |
| Isabelle proofs cover ways to compute the decomposition used in ML-DSA | No. Its README calls them experimental and says they do not operate on the source level |

What this leaves open:

- **The C code is not proven to compute ML-DSA.** The proofs of the C code are about undefined behavior, not
  about the result. That the result is right rests on tests. This is the main difference from ES256 here, whose
  C code is generated from an implementation proven correct.
- **The compiler is not covered.** The proofs are about the C source. An ordinary compiler, gcc, clang or MSVC,
  turns it into machine code, and nothing is proven about its output.
- **Some proofs rest on one solver.** SOUNDNESS.md says that a few of the CBMC proofs, mostly of top-level
  functions, are discharged by Z3 only, so an error in that solver could go undetected.
- **The proofs stop at mldsa-native.** The wrapper, the key readers and the choice of the algorithm in this
  library have no proofs. The harnesses in `proofs/cbmc` are built without the option.

### How the option is checked here

| Practice | With the option |
|----------|-----------------|
| Test vectors | 203 of the 210 Wycheproof ML-DSA-65 verification vectors. The other 7 use a context string, which JOSE does not. The example key and token of RFC 9964 |
| Unit tests and sanitizers | The whole test suite, with gcc and clang on x86-64 Linux, gcc on arm64 Linux and Apple clang on arm64 macOS. On Windows with MSVC, without sanitizers |
| Substitution | Fixtures that mix keys, header algorithms and signatures of both schemes, and ML-DSA-65 keys in `sub` and `cnf` |
| Fuzzing | The three targets that reach this code, `did_key_fuzzer`, `jws_fuzzer` and `verify_fuzzer`, for 60 seconds each on pull requests. They start from the example of RFC 9964 and from signed fixtures |
| Valgrind | The tests of this part, except the two that change a token one character at a time, which take minutes there |
| clang-tidy, cppcheck and MISRA C:2012 | The sources in `lib/src`, including the code of the option. mldsa-native is outside their scope, like the other vendored code |

There is no real data to test with, because the wallet does not issue such credentials.

## The bindings

Each binding has its own workflow, with a matrix of the minimum and current language versions. Every binding
must:

- reproduce every case of the [shared test data](../testdata/) byte for byte;
- pass concurrency, repeated-call memory and API tests;
- prove that a result cannot leak what a credential discloses, over a table of result kinds, ways of holding a
  result and ways of rendering it, with a control that shows the search finds a leak when there is one.

See [bindings/ADDING-A-BINDING.md](../bindings/ADDING-A-BINDING.md).

## Real-data validation

On December 16, 2026 the library verified a credential issued by the ministry's sandbox, checked it against its
real status list, and verified a presentation of it made by the official iPhone wallet app. See
[testing-with-the-sandbox.md](testing-with-the-sandbox.md).

## Limits

- Proofs are bounded: they hold for inputs up to the stated sizes, not for unbounded input.
- The proofs cover parsers and decoders, not the verification logic as a whole, which is covered by tests and
  fuzzing.
- The unit tests run on x86-64 and arm64 Linux, arm64 and x86-64 macOS and x86-64 Windows. MISRA, the proofs,
  fuzzing and valgrind run on x86-64 Linux only.
- The library has not had an external security audit.
- The ML-DSA-65 option is experimental, and its C code is not proven to compute ML-DSA. See
  [The ML-DSA-65 option](#the-ml-dsa-65-option).
