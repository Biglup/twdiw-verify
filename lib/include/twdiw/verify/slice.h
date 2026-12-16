/**
 * \file slice.h
 * \brief Declares the text slice that verification results use.
 *
 * Contains \ref twdiw_slice_t, a pointer and length pair that refers to text owned by the caller.
 *
 * \ingroup verification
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_SLICE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_SLICE_H

/* INCLUDES ******************************************************************/

#include <twdiw/typedefs.h>

/** \addtogroup verification
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief A piece of text inside a buffer owned by the caller.
 *
 * The text is UTF-8 and has no null terminator. Use \c length to find its end.
 *
 * \remarks Nothing is copied. The text points into the text storage of the workspace given to
 *          the function that produced the slice.
 *
 * \warning That workspace must outlive the slice and must not be modified while the slice is in
 *          use.
 *
 * \see twdiw_verify_workspace_t
 */
typedef struct
{
    /**
     * \brief First character, or NULL when the slice is empty.
     */
    const char* text;

    /**
     * \brief Number of characters in \c text.
     */
    size_t length;
} twdiw_slice_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_SLICE_H
