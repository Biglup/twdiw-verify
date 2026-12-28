/**
 * \file ml_dsa_native_config.h
 * \brief Configuration of the vendored mldsa-native library.
 *
 * Replaces the configuration file mldsa-native ships with. It is selected with
 * \c MLD_CONFIG_FILE and leaves only the verification of ML-DSA-65 signatures in portable C:
 * no key generation, no signing, no random source, no heap and no assembly backends.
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

#ifndef BIGLUP_LABS_SRC_CRYPTO_ML_DSA_NATIVE_CONFIG_H
#define BIGLUP_LABS_SRC_CRYPTO_ML_DSA_NATIVE_CONFIG_H

/* CONSTANTS *****************************************************************/

/**
 * \brief The parameter set: ML-DSA-65.
 */
#define MLD_CONFIG_PARAMETER_SET 65

/**
 * \brief Prefix of every symbol mldsa-native exports, so that a program can link another copy of it.
 */
#define MLD_CONFIG_NAMESPACE_PREFIX twdiw_mldsa_native

/**
 * \brief Keeps the functions only mldsa-native itself calls out of the symbol table.
 */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

/**
 * \brief Leaves out the generation of keys.
 */
#define MLD_CONFIG_NO_KEYPAIR_API

/**
 * \brief Leaves out the creation of signatures.
 */
#define MLD_CONFIG_NO_SIGN_API

/**
 * \brief Leaves out every function that needs a random source.
 */
#define MLD_CONFIG_NO_RANDOMIZED_API

/**
 * \brief Trades speed for a smaller stack.
 */
#define MLD_CONFIG_REDUCE_RAM

#endif // BIGLUP_LABS_SRC_CRYPTO_ML_DSA_NATIVE_CONFIG_H
