/**
 * \file export.h
 *
 * \author angel.castillo
 * \date   Dec 15, 2026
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_EXPORT_H
#define BIGLUP_LABS_INCLUDE_TWDIW_EXPORT_H

/* DECLARATIONS **************************************************************/

#ifndef TWDIW_EXPORT
#if defined(_MSC_VER) && defined(TWDIW_VERIFY_DLL)
#define TWDIW_EXPORT __declspec(dllexport) extern
#else
#define TWDIW_EXPORT extern
#endif
#endif

#ifndef TWDIW_NODISCARD
#if defined(__GNUC__) || defined(__clang__)
#define TWDIW_NODISCARD __attribute__((warn_unused_result))
#else
#define TWDIW_NODISCARD
#endif
#endif

#endif // BIGLUP_LABS_INCLUDE_TWDIW_EXPORT_H
