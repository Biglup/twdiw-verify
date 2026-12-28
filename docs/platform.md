# Platform requirements

What the static library needs from the platform it is linked into, and where it has been tested.

## Summary

| Requirement | Detail |
|-------------|--------|
| Compiler | C99. Tested with gcc and clang on x86-64 and arm64 Linux, Apple clang on arm64 and x86-64 macOS, and MSVC and MinGW-w64 gcc on x86-64 Windows |
| C library | A hosted C library is needed to build; freestanding builds are not supported as is |
| Heap | None at run time. `malloc`, `calloc` and `free` must still resolve at link time unless unused sections are discarded |
| `setjmp` and `longjmp` | Needed by the status list check (inflate) |
| Threads | Call `twdiw_gzip_initialize` once before threads use status lists. Bindings do this |
| Stack | About 5.5 to 8 KB with optimization, 9 to 10 KB without, measured on x86-64 |
| Symbol clashes | Exports `Hacl_*` and `puff`; do not link another copy of HACL\* or puff |

These are the requirements of the default build. The experimental option `TWDIW_ML_DSA_ENABLED` changes the stack
and the exported symbols, see [The ML-DSA-65 option](#the-ml-dsa-65-option).

## Details

The sources of the library, in `lib/src`, do not allocate, do no input or output and call no function of the
C library. The archive needs more than that, because of the code vendored under `lib/external`: HACL* for the
cryptography and puff, the inflate implementation from the contrib folder of zlib, for the bit string of a
status list:

- **Symbols at link time.** `nm -u libtwdiw-verify.a` lists `malloc`, `calloc`, `free`, `memcpy` and `memset`.
  The three allocation functions are named by the streaming hash functions of `Hacl_Hash_SHA2.c`. The library
  never calls those, so no memory is allocated at run time, but the symbols must resolve when the program is
  linked. They are not needed only when the library is compiled with `-ffunction-sections` and the program is
  linked with `--gc-sections`, so that the linker discards the functions that are not used. `memcpy` and
  `memset` are needed in every case. A compiler with hardening turned on adds symbols of its own, such as
  `__stack_chk_fail` and `__memcpy_chk` with the gcc of Ubuntu, and a build without optimization also names
  `fprintf`, `exit` and `stderr`.
- **`setjmp` and `longjmp`.** puff leaves a compressed stream that is cut short with `longjmp`, so the archive
  also names `_setjmp` and `longjmp`, or `__longjmp_chk` with hardening turned on. Only
  `twdiw_gzip_decompress`, `twdiw_gzip_initialize` and `twdiw_status_list_check` reach that code. A platform
  without `setjmp` and `longjmp` cannot link the status list check as is.
- **Writable static storage, and a call to `twdiw_gzip_initialize` in a program with threads.** puff keeps
  the tables of the fixed deflate codes in about 750 bytes of static storage and builds them the first time a
  block that uses them is inflated. Everything else in the library works on the memory of the caller only. A
  call that fails before the bit string is inflated, or whose bit string has no such block, does not build the
  tables. Two threads that inflate their first such block at the same time write the tables at the same time
  and can leave them wrong for as long as the program runs, after which status lists are refused or, where
  the checksum of the bit string does not catch it, read wrongly. **A program with more than one thread must
  call `twdiw_gzip_initialize` once, from one thread, before any other thread calls `twdiw_gzip_decompress` or
  `twdiw_status_list_check`.** It inflates a small block the library carries, so the tables are built when it
  returns and are only read afterwards. Calling it more than once is harmless. A program with a single thread
  does not need to call it.
- **A hosted C library to build.** The vendored KaRaMeL headers include `stdio.h`, `stdlib.h`, `string.h` and,
  on Linux, `endian.h`. A freestanding build does not work as is.
- **No other copy of HACL\* or of puff.** The archive exports 60 global `Hacl_*` symbols and the symbol `puff`.
  They clash with another copy of HACL* or of puff linked into the same program. zlib itself does not define
  `puff`.
- **Stack.** With a wallet credential, `twdiw_credential_verify` was measured at 5.5 to 7.5 kilobytes of stack
  and `twdiw_presentation_verify` at 6 to 8 kilobytes when the library is built with optimization, and at about
  9 and 9.6 kilobytes when it is built without. Most of it is used by the HACL* code. With a status list of the
  wallet, `twdiw_status_list_check` was measured at 5.3 to 7.5 kilobytes with optimization and at about 8.7
  without: the signature check is its deepest part too, and the decompression, which runs after it, stays
  below it at 2 to 2.7 kilobytes with optimization and 1.3 to 2.1 without. The measurements were
  taken on x86-64 Linux with gcc 11 and clang 14. They are not guarantees: the need changes with the compiler,
  its options and the target, so measure on the target when the stack is tight. The headers give the figure of
  each function. The functions for language bindings need 0.2 to 0.8 kilobytes more than the ones they call.
- **Tested platforms.** CI builds the library and runs its unit tests and the tests of the command line tool
  on every change on five platforms: x86-64 Linux with gcc 11 and clang 14, arm64 Linux with gcc and clang,
  arm64 and x86-64 macOS with Apple clang, and x86-64 Windows with MSVC. On Linux and macOS the tests run
  under AddressSanitizer and UndefinedBehaviorSanitizer, on Windows without them. The Java and .NET bindings
  compile the library with MinGW-w64 gcc on Windows. 32 bit, big endian and freestanding targets are untested.
  The stack figures above were measured on x86-64 Linux only. MSVC has no variable length arrays, so one
  header of HACL\* comes from its MSVC-compatible distribution, see
  [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md).

## The ML-DSA-65 option

The CMake option `TWDIW_ML_DSA_ENABLED`, off by default, adds the experimental verification described in
[post-quantum.md](post-quantum.md). A build without it is not affected. With it:

- **Stack.** A credential of an ML-DSA-65 issuer was measured at 17.8 to 18.1 kilobytes of stack in
  `twdiw_credential_verify` and at 18.3 to 18.6 in `twdiw_presentation_verify` with optimization, and at about
  18.8 and 19.4 kilobytes without, by the method and with the limits given above. A credential signed with ES256
  needs practically the same stack as in the default build.
- **Symbols.** The archive also exports the four ML-DSA functions of the headers and six symbols that start with
  `twdiw_mldsa_native_`. The prefix is set in the configuration of the vendored mldsa-native, so another copy of
  mldsa-native can be linked into the same program. With gcc 11.4 on x86-64 Linux at `-O3`, `nm -u` lists the
  same C library functions as in the default build.
- **Compiler.** mldsa-native is compiled as portable C, without its assembly backends and intrinsics. On Windows it
  includes `windows.h` for `SecureZeroMemory`.
- **Tested platforms.** CI builds the option and runs the tests with it on x86-64 Linux with gcc and clang, arm64
  Linux with gcc, arm64 macOS with Apple clang and x86-64 Windows with MSVC. x86-64 macOS is not tested with it.
