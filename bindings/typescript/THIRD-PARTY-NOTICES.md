# Third-Party Notices

This package is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)). Its WebAssembly module is
compiled from the C sources of twdiw-verify together with the third-party material listed below, so the
package redistributes that material in compiled form. Each item stays under its own license.

## HACL*

HACL* is a formally verified cryptographic library. twdiw-verify uses it for SHA-256 and for ECDSA signature
verification over P-256.

- Source: https://github.com/hacl-star/hacl-star
- Commit: `f557259007db9933442dde10aa995c1b00bd3446`
- License: MIT.

```
MIT License

Copyright (c) 2016-2022 INRIA, CMU and Microsoft Corporation
Copyright (c) 2022-2023 HACL* Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

The support headers of KaRaMeL, the compiler that produces the HACL* C code, are compiled in with it. Their
file headers state: Copyright (c) INRIA and Microsoft Corporation, licensed under the Apache 2.0 and MIT
Licenses.

## puff

puff is a small implementation of inflate, the decompression half of deflate, written by Mark Adler as part of
zlib. twdiw-verify uses it, unmodified, to decompress the bit string of a status list.

- Source: https://github.com/madler/zlib, folder `contrib/puff`
- Commit: `3a4e51569cbdf19726935cd308e69d395d051935`
- Version: 2.3, 21 Jan 2013
- License: zlib license.

```
  Copyright (C) 2002-2013 Mark Adler, all rights reserved
  version 2.3, 21 Jan 2013

  This software is provided 'as-is', without any express or implied
  warranty.  In no event will the author be held liable for any damages
  arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose,
  including commercial applications, and to alter it and redistribute it
  freely, subject to the following restrictions:

  1. The origin of this software must not be misrepresented; you must not
     claim that you wrote the original software. If you use this software
     in a product, an acknowledgment in the product documentation would be
     appreciated but is not required.
  2. Altered source versions must be plainly marked as such, and must not be
     misrepresented as being the original software.
  3. This notice may not be removed or altered from any source distribution.

  Mark Adler    madler@alumni.caltech.edu
```

## Emscripten system libraries

The module is built with Emscripten 4.0.10, which links the parts of its runtime the library needs into the
module. This section and the three after it name everything the link map of the build lists from that
runtime. Emscripten's own part is the start code of a module without a main function, the support for
`setjmp` and `longjmp`, and the functions that grow the memory for the allocator.

- Source: https://github.com/emscripten-core/emscripten
- License: MIT, and the University of Illinois/NCSA Open Source License. The MIT text follows.

```
Copyright (c) 2010-2014 Emscripten authors, see AUTHORS file.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## musl

The function that gives the address of `errno` comes from musl, the C library Emscripten carries. No other
function of musl is in the module.

- Source: https://musl.libc.org
- License: MIT.

```
Copyright © 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

## dlmalloc

The memory allocator is dlmalloc 2.8.6, written by Doug Lea and released to the public domain, as explained at
https://creativecommons.org/publicdomain/zero/1.0/.

## LLVM compiler-rt

The multiplication of 128 bit integers, which the HACL* code for P-256 uses, comes from the builtins of LLVM
compiler-rt.

- Source: https://github.com/llvm/llvm-project, folder `compiler-rt/lib/builtins`
- License: Apache License 2.0 with LLVM Exceptions. The text of the Apache License 2.0 is in [LICENSE](LICENSE),
  and the exceptions follow.

```
---- LLVM Exceptions to the Apache 2.0 License ----

As an exception, if, as a result of your compiling your source code, portions
of this Software are embedded into an Object form of such source code, you
may redistribute such embedded portions in such Object form without complying
with the conditions of Sections 4(a), 4(b) and 4(d) of the License.

In addition, if you combine or link compiled forms of this Software with
software that is licensed under the GPLv2 ("Combined Software") and if a
court of competent jurisdiction determines that the patent provision (Section
3), the indemnity provision (Section 9) or other Section of the License
conflicts with the conditions of the GPLv2, you may retroactively and
prospectively choose to deem waived or otherwise exclude such Section(s) of
the License, but only in their entirety and only with respect to the Combined
Software.
```
