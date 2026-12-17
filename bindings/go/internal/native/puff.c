/**
 * \file puff.c
 *
 * \author angel.castillo
 *
 * Copyright 2026 Biglup Labs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/* DEFINITIONS ***************************************************************/

/**
 * puff is vendored code and is compiled without warnings, as lib/CMakeLists.txt compiles it. A
 * compiler that cannot switch its warnings off from inside a source keeps them.
 */
#if defined(__clang__)
#pragma clang diagnostic ignored "-Weverything"
#endif

/**
 * puff leaves an inflate that runs out of input with longjmp. With MinGW-w64 on 64 bit Windows,
 * setjmp records the frame of its caller, and longjmp then unwinds the stack the way Windows
 * unwinds it for an exception, frame by frame up to that one. That unwinding fails on the threads
 * the Go runtime runs C code on when several goroutines call the library at once, and the process
 * stops with an access violation. This macro tells the headers of MinGW-w64 to give setjmp no
 * frame, and longjmp then restores the registers setjmp saved, as it does on other systems, which
 * is all puff needs: every frame it leaves is C code of its own, with nothing to clean up.
 */
#if defined(_WIN64) && defined(__MINGW64__)
#define __USE_MINGW_SETJMP_NON_SEH
#endif

/* INCLUDES ******************************************************************/

#include "../../../../lib/external/puff/puff.c"
