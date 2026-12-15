/**
 * \file slice.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_SLICE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_SLICE_H

/* INCLUDES ******************************************************************/

#include <twdiw/typedefs.h>

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief A piece of text inside a buffer that someone else owns.
 *
 * Nothing is copied for the caller. The text points into the text storage of the workspace
 * given to the function that produced the slice, so that workspace must outlive the slice and
 * must not be modified while the slice is in use. The text is UTF-8 and has no null terminator: use \c length to
 * know where it ends.
 */
typedef struct
{
    /**
     * \brief The first character, or NULL when the slice holds nothing.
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

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERIFY_SLICE_H
