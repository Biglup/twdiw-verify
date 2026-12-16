/**
 * \file json_type.h
 * \brief Declares the kinds of value a JSON token can hold.
 *
 * Contains \ref twdiw_json_type_t.
 *
 * \ingroup json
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_TYPE_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_TYPE_H

/** \addtogroup json
 *  \{ */

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Kinds of JSON value.
 *
 * \see twdiw_json_token_t
 */
typedef enum
{
  /**
   * \brief An object. Its members follow it as pairs of a name token and a value token.
   */
  TWDIW_JSON_TYPE_OBJECT = 0,

  /**
   * \brief An array. Its elements follow it.
   */
  TWDIW_JSON_TYPE_ARRAY = 1,

  /**
   * \brief A string: a value or the name of an object member.
   */
  TWDIW_JSON_TYPE_STRING = 2,

  /**
   * \brief A number.
   */
  TWDIW_JSON_TYPE_NUMBER = 3,

  /**
   * \brief The literal \c true or \c false.
   */
  TWDIW_JSON_TYPE_BOOLEAN = 4,

  /**
   * \brief The literal \c null.
   */
  TWDIW_JSON_TYPE_NULL = 5
} twdiw_json_type_t;

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JSON_JSON_TYPE_H
