/**
 * \file version.h
 * \brief Defines the version number of the library.
 *
 * Contains the major, minor and patch numbers and the version string.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERSION_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERSION_H

/** \addtogroup errors
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Major version number of the library.
 *
 * \remarks The version is defined here, so that every build of the sources knows it, and in the
 *          \c VERSION file of the repository. The two must match: the build stops when they
 *          differ.
 *
 * \see TWDIW_VERSION_STRING, twdiw_simple_get_version
 */
#define TWDIW_VERSION_MAJOR 0U

/**
 * \brief Minor version number of the library.
 */
#define TWDIW_VERSION_MINOR 1U

/**
 * \brief Patch version number of the library.
 */
#define TWDIW_VERSION_PATCH 0U

/**
 * \brief Version of the library as text: the major, minor and patch numbers separated by
 *        periods.
 */
#define TWDIW_VERSION_STRING "0.1.0"

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERSION_H
