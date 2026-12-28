/**
 * \file twdiw.h
 * \brief Includes every public header of the library.
 *
 * Include this header to use the whole C interface. It also defines the documentation groups
 * of the library.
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_TWDIW_H
#define BIGLUP_LABS_INCLUDE_TWDIW_TWDIW_H

/**
 * \mainpage twdiw-verify C API reference
 *
 * twdiw-verify is a C99 library that verifies, offline, the verifiable credentials of the
 * Taiwan Digital Identity Wallet. It checks SD-JWT credentials and the presentations that carry
 * them: ES256 signatures, \c did:key issuer and holder keys, validity periods, holder binding,
 * selective disclosures and status lists for revocation and suspension. It does not allocate
 * memory, keeps no global state other than the inflate tables, and is MISRA C:2012 compliant.
 *
 * \section mainpage_modules Modules
 *
 * - \ref verification : verifies credentials and presentations. Start here.
 * - \ref binding : the same checks through text-in, JSON-out functions for other languages.
 * - \ref status : verifies status lists and reads the revocation or suspension bit.
 * - \ref sdjwt : splits SD-JWT credentials and checks their disclosures.
 * - \ref jose : parses and verifies JSON Web Signatures and reads JSON Web Keys.
 * - \ref did : reads the public key of a \c did:key identifier.
 * - \ref crypto : ES256 signature verification and SHA-256.
 * - \ref encoding : base64, base64url, base58 and GZIP.
 * - \ref json : the strict, non-allocating JSON parser.
 * - \ref errors : result codes, version, basic types and export macros.
 *
 * \section mainpage_example Minimal verification
 *
 * \code{.c}
 * #include <twdiw/twdiw.h>
 *
 * static char text[TWDIW_CREDENTIAL_MAX_TEXT_SIZE(4096U)];
 * static twdiw_json_token_t tokens[128];
 * static twdiw_sd_jwt_disclosure_t disclosures[32];
 *
 * bool
 * is_authentic(const char* sd_jwt, size_t sd_jwt_length, int64_t now)
 * {
 *   const twdiw_verify_workspace_t workspace = {
 *     text, sizeof(text), tokens, 128U, disclosures, 32U
 *   };
 *
 *   twdiw_credential_t credential;
 *
 *   return twdiw_credential_verify(sd_jwt, sd_jwt_length, now, NULL, &workspace, &credential) ==
 *     TWDIW_SUCCESS;
 * }
 * \endcode
 *
 * \section mainpage_not_checked What the library does not check
 *
 * \warning A successful verification means a credential is authentic and well formed, not that
 *          it should be accepted. The library has no network access and no clock:
 *          - Issuer trust: look up the issuer identifier in the trust registry of the wallet.
 *          - Revocation and suspension: download each status list the credential names and the
 *            key that signs it, then call \ref twdiw_status_list_check.
 *          - Credential schema: download the schema the credential names and check the
 *            disclosed claims against it.
 *          - Current time: pass it to every function that takes \c now.
 *          - Nonce replay: issue a new nonce for every request and accept it once.
 */

/**
 * \defgroup verification Verification
 * \brief Verifies wallet credentials and presentations.
 *
 * The main entry points of the C interface, the options they take, the workspace they use and
 * the results they return.
 *
 * A library built with the CMake option \c TWDIW_ML_DSA_ENABLED also accepts credentials whose
 * issuer signed with ML-DSA-65. That part is experimental and off by default.
 */

/**
 * \defgroup binding Binding interface
 * \brief Verification functions that take text and numbers and write one JSON document.
 *
 * Intended for wrappers in other languages. Each function works in one caller-provided buffer
 * and has a companion function that computes the buffer size.
 */

/**
 * \defgroup status Status lists
 * \brief Verifies status lists and reads the revocation or suspension bit of a credential.
 */

/**
 * \defgroup sdjwt SD-JWT
 * \brief Splits SD-JWT credentials and checks that their disclosures match signed digests.
 */

/**
 * \defgroup jose JOSE
 * \brief Parses and verifies JSON Web Signatures and reads P-256 JSON Web Keys.
 *
 * A library built with the CMake option \c TWDIW_ML_DSA_ENABLED also verifies ML-DSA-65
 * signatures of tokens and reads ML-DSA-65 JSON Web Keys. That part is experimental and off by
 * default.
 */

/**
 * \defgroup did DID
 * \brief Reads the P-256 public key a \c did:key identifier carries.
 *
 * A library built with the CMake option \c TWDIW_ML_DSA_ENABLED also reads ML-DSA-65 keys from
 * such identifiers. That part is experimental and off by default.
 */

/**
 * \defgroup crypto Cryptography
 * \brief Verifies ES256 signatures and computes SHA-256 digests with HACL*.
 *
 * A library built with the CMake option \c TWDIW_ML_DSA_ENABLED also verifies ML-DSA-65
 * signatures with mldsa-native. That part is experimental and off by default.
 */

/**
 * \defgroup encoding Encoding
 * \brief Decodes base64, base64url and base58, and decompresses GZIP.
 */

/**
 * \defgroup json JSON
 * \brief Parses JSON text strictly into caller-provided tokens.
 */

/**
 * \defgroup errors Errors and version
 * \brief Result codes, version numbers, basic types and export macros.
 */

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/crypto/ml_dsa_65.h>
#include <twdiw/crypto/sha256.h>
#include <twdiw/did/did_key.h>
#include <twdiw/encoding/base58.h>
#include <twdiw/encoding/base64.h>
#include <twdiw/encoding/base64url.h>
#include <twdiw/encoding/gzip.h>
#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/jose/jwk.h>
#include <twdiw/jose/jws.h>
#include <twdiw/jose/jws_view.h>
#include <twdiw/json/json.h>
#include <twdiw/json/json_document.h>
#include <twdiw/json/json_token.h>
#include <twdiw/json/json_type.h>
#include <twdiw/sdjwt/sd_jwt.h>
#include <twdiw/sdjwt/sd_jwt_claim.h>
#include <twdiw/sdjwt/sd_jwt_disclosure.h>
#include <twdiw/sdjwt/sd_jwt_view.h>
#include <twdiw/simple/simple.h>
#include <twdiw/status/status_list.h>
#include <twdiw/status/status_list_options.h>
#include <twdiw/status/status_list_workspace.h>
#include <twdiw/typedefs.h>
#include <twdiw/verify.h>
#include <twdiw/verify/credential.h>
#include <twdiw/verify/credential_options.h>
#include <twdiw/verify/credential_status.h>
#include <twdiw/verify/presentation.h>
#include <twdiw/verify/presentation_options.h>
#include <twdiw/verify/slice.h>
#include <twdiw/verify/verify_workspace.h>
#include <twdiw/version.h>

#endif // BIGLUP_LABS_INCLUDE_TWDIW_TWDIW_H
