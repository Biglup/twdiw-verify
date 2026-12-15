/**
 * \file twdiw.cpp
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

/* INCLUDES ******************************************************************/

#include <twdiw/twdiw.h>

#include <gtest/gtest.h>

/* DECLARATIONS **************************************************************/

extern "C" {

/**
 * \brief Gets the size of a JSON token as a C translation unit that includes only the umbrella
 *        header sees it.
 *
 * \return The size of \ref twdiw_json_token_t in bytes.
 */
size_t twdiw_c_json_token_size(void);
}

/* UNIT TESTS ****************************************************************/

TEST(twdiw_umbrella_header, givesTheSameTypesToCAndCpp)
{
  EXPECT_EQ(twdiw_c_json_token_size(), sizeof(twdiw_json_token_t));
}
