/**
 * \file export.h
 * \brief Defines the macros that mark the public functions of the library.
 *
 * Contains \ref TWDIW_EXPORT, which sets the linkage of a public function, and
 * \ref TWDIW_NODISCARD, which asks the compiler to warn when a result is ignored.
 *
 * \ingroup errors
 *
 * \author angel.castillo
 *
 * \cond LICENSE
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
 * \endcond
 */

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_EXPORT_H
#define BIGLUP_LABS_INCLUDE_TWDIW_EXPORT_H

/** \addtogroup errors
 *  \{ */

/* DECLARATIONS **************************************************************/

/**
 * \brief Declares a public function of the library.
 *
 * Expands to \c extern. With Microsoft Visual C++ and \c TWDIW_VERIFY_DLL defined, it also
 * exports the function from the DLL. Define the macro before including any header to override
 * it.
 */
#ifndef TWDIW_EXPORT
#if defined(_MSC_VER) && defined(TWDIW_VERIFY_DLL)
#define TWDIW_EXPORT __declspec(dllexport) extern
#else
#define TWDIW_EXPORT extern
#endif
#endif

/**
 * \brief Marks a function whose result must not be ignored.
 *
 * Expands to \c __attribute__((warn_unused_result)) with GCC and Clang, and to nothing with
 * other compilers. Define the macro before including any header to override it.
 */
#ifndef TWDIW_NODISCARD
#if defined(__GNUC__) || defined(__clang__)
#define TWDIW_NODISCARD __attribute__((warn_unused_result))
#else
#define TWDIW_NODISCARD
#endif
#endif

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_EXPORT_H
