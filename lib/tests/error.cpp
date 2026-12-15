/**
 * \file error.cpp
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

/* INCLUDES ******************************************************************/

#include <twdiw/error.h>

#include <gtest/gtest.h>

/* UNIT TESTS ****************************************************************/

TEST(twdiw_error_to_string, describesEveryKnownCode)
{
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_SUCCESS), "Successful operation.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_GENERIC), "Generic error.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_POINTER_IS_NULL), "Argument is a NULL pointer.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE), "Insufficient buffer size.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_INVALID_ARGUMENT), "Invalid argument.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_DECODING), "Invalid encoding.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_INVALID_SIGNATURE), "Invalid signature.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_UNSUPPORTED), "Unsupported algorithm or feature.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_ELEMENT_NOT_FOUND), "Element not found.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_NOT_YET_VALID), "Not yet valid.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_EXPIRED), "Expired.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_HOLDER_MISMATCH), "Holder key mismatch.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_AUDIENCE_MISMATCH), "Audience mismatch.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_NONCE_MISMATCH), "Nonce mismatch.");
  EXPECT_STREQ(twdiw_error_to_string(TWDIW_ERROR_STATUS_LIST_MISMATCH), "Status list mismatch.");
}

TEST(twdiw_error_to_string, describesUnknownCodes)
{
  EXPECT_STREQ(twdiw_error_to_string(static_cast<twdiw_error_t>(99999)), "Unknown error.");
}
