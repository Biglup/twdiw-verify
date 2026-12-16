# Third-Party Notices

This binding is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)). Its native library is
compiled from the C sources of twdiw-verify together with the third-party material listed below. A source
bundle of the binding carries that material as source, under `vendor/lib/external`, and a jar carries it in
compiled form, next to a copy of this file in `META-INF`. Each item stays under its own license.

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
