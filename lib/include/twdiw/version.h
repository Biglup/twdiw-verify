/**
 * \file version.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_VERSION_H
#define BIGLUP_LABS_INCLUDE_TWDIW_VERSION_H

/* CONSTANTS *****************************************************************/

/**
 * \brief The major number of the version of the library.
 *
 * The version is kept here, so that it is known to the sources however they are built, and in
 * the \c VERSION file of the repository. The two must say the same: the build stops when they
 * do not.
 */
#define TWDIW_VERSION_MAJOR 0U

/**
 * \brief The minor number of the version of the library.
 */
#define TWDIW_VERSION_MINOR 1U

/**
 * \brief The patch number of the version of the library.
 */
#define TWDIW_VERSION_PATCH 0U

/**
 * \brief The version of the library as text: the three numbers with a dot between them.
 */
#define TWDIW_VERSION_STRING "0.1.0"

#endif // BIGLUP_LABS_INCLUDE_TWDIW_VERSION_H
