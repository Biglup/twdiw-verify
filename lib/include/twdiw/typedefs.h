/**
 * \file typedefs.h
 * \brief Declares the basic types the library uses.
 *
 * Includes the standard headers for fixed-width integers, \c size_t and \c bool, and defines
 * \ref byte_t.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_TYPEDEFS_H
#define BIGLUP_LABS_INCLUDE_TWDIW_TYPEDEFS_H

/* INCLUDES ******************************************************************/

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** \addtogroup errors
 *  \{ */

/* DECLARATIONS **************************************************************/

/**
 * \brief A single octet of binary data.
 */
typedef uint8_t byte_t;

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_TYPEDEFS_H
