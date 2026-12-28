/**
 * \file jws.h
 * \brief Declares the parsing, decoding and verification of JSON Web Signatures.
 *
 * Contains \ref twdiw_jws_parse, \ref twdiw_jws_verify_es256, the functions that decode the
 * header and the payload of a token, and the limits on the JOSE header.
 *
 * A library built with the CMake option \c TWDIW_ML_DSA_ENABLED also has
 * \ref twdiw_jws_verify_ml_dsa_65, which verifies ML-DSA-65 signatures. That part is
 * experimental and off by default.
 *
 * \ingroup jose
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWS_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWS_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/crypto/ml_dsa_65.h>
#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/jose/jws_view.h>
#include <twdiw/typedefs.h>

/** \addtogroup jose
 *  \{ */

/* CONSTANTS *****************************************************************/

/**
 * \brief Maximum size, in bytes of decoded JSON text, of a JOSE header that
 *        \ref twdiw_jws_verify_es256 accepts.
 *
 * The header is decoded on the stack into a buffer of this size plus a null terminator. The
 * headers the wallet and the issuer produce hold the algorithm, the type and either a key ID
 * with a key set URL or one P-256 public key, which is well under half of this size. The same
 * limit applies to a token signed with ML-DSA-65. A header that carries an ML-DSA-65 public key
 * exceeds it.
 */
#define TWDIW_JWS_MAX_HEADER_SIZE 512U

/**
 * \brief Maximum number of JSON values in a JOSE header that \ref twdiw_jws_verify_es256
 *        accepts.
 *
 * The header object, every member name, every member value and everything nested in a value
 * count as one value each. A header that carries a P-256 public key next to the algorithm and
 * the type has 15 values. An array of this many \ref twdiw_json_token_t is kept on the stack
 * next to the decoded header. The same limit applies to a token signed with ML-DSA-65.
 */
#define TWDIW_JWS_MAX_HEADER_VALUES 32U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief Splits a JWS in compact serialization into its header, payload and signature.
 *
 * The token must consist of exactly three parts separated by periods. Each part must have at
 * least one character, all from the base64url alphabet. The parts are not decoded.
 *
 * \param[in] token The token. It does not need a null terminator.
 * \param[in] length Number of characters in \p token.
 * \param[out] jws Receives the parts, which refer to \p token. On failure every pointer is NULL
 *             and every length is zero, including when \p token is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p token or \p jws is NULL.
 * \retval TWDIW_ERROR_DECODING \p token is not a compact JWS.
 *
 * \remarks Padding, white space and the disclosures that follow the signature of an SD-JWT are
 *          rejected. Split off the disclosures before calling this function, or use
 *          \ref twdiw_sd_jwt_parse.
 *
 * \remarks A part can still fail to decode later, because of its length or its trailing bits.
 *          \ref twdiw_jws_verify_es256 refuses a token with such a part.
 *
 * \see twdiw_jws_t, twdiw_jws_verify_es256
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_jws_parse(const char* token, size_t length, twdiw_jws_t* jws);

/**
 * \brief Verifies the ES256 signature of a JWS and the header that announces it.
 *
 * The header must announce ES256 and no critical extension, and the signature must verify
 * with the given key over the encoded header, a period and the encoded payload. The key is
 * never taken from the header: the caller decides which key must have signed the token.
 *
 * \param[in] jws The token, as split by \ref twdiw_jws_parse.
 * \param[in] public_key The public key of the signer: X then Y, 32 bytes each, big endian.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be
 *            \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p jws or \p public_key is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p public_key_size is wrong, \p jws does not hold the
 *         parts of a parsed token, or the signing input is 4 GiB or more.
 * \retval TWDIW_ERROR_UNSUPPORTED The header exceeds \ref TWDIW_JWS_MAX_HEADER_SIZE or
 *         \ref TWDIW_JWS_MAX_HEADER_VALUES, has no \c alg member, has an \c alg other than the
 *         string \c ES256, or has a \c crit member.
 * \retval TWDIW_ERROR_DECODING The header, payload or signature is not valid base64url, the
 *         header is not a JSON object, or the header has more than one \c alg or \c crit
 *         member.
 * \retval TWDIW_ERROR_INVALID_SIGNATURE The signature does not decode to
 *         \ref TWDIW_ES256_SIGNATURE_SIZE bytes, does not verify with the key, or the key is not
 *         a point on the curve.
 *
 * \remarks The checks run in this order; the first one that fails determines the result:
 *          -# The header decodes to at most \ref TWDIW_JWS_MAX_HEADER_SIZE bytes.
 *          -# The header is a JSON object of at most \ref TWDIW_JWS_MAX_HEADER_VALUES values. A
 *             header with more values yields \ref TWDIW_ERROR_UNSUPPORTED even when it is not
 *             valid JSON.
 *          -# The header has one \c alg member, and it is the string \c ES256. Every other
 *             algorithm, including \c none, is refused.
 *          -# The header has no \c crit member. No extension that must be understood is
 *             supported.
 *          -# The payload is valid base64url, so a token that verifies has a payload that
 *             \ref twdiw_jws_decode_payload can decode.
 *          -# The signature decodes to exactly \ref TWDIW_ES256_SIGNATURE_SIZE bytes.
 *          -# The signature is valid for the ASCII characters of the encoded header, a period
 *             and the encoded payload, under the given key.
 *
 * \remarks The other header members are not examined.
 *
 * \remarks Stack use: nothing is allocated. While the header is checked, the decoded header and
 *          its JSON values live on the stack: \ref TWDIW_JWS_MAX_HEADER_SIZE bytes plus a
 *          terminator for the text and \ref TWDIW_JWS_MAX_HEADER_VALUES tokens of 48 bytes each,
 *          about 2 KB on a 64-bit target. The signature check of \ref twdiw_es256_verify runs
 *          afterwards and needs more than twice that. A compiler may release the header storage
 *          before the signature check or keep both at once, so the total varies. Including the
 *          functions it calls, the function was measured at 4.9 to 7 KB with optimization and
 *          about 8 KB without. See \ref twdiw_es256_verify for the measurement method and its
 *          limits.
 *
 * \code{.c}
 * twdiw_jws_t jws;
 * twdiw_error_t result = twdiw_jws_parse(token, token_length, &jws);
 *
 * if (result == TWDIW_SUCCESS)
 * {
 *   result = twdiw_jws_verify_es256(&jws, public_key, TWDIW_ES256_PUBLIC_KEY_SIZE);
 * }
 *
 * if (result != TWDIW_SUCCESS)
 * {
 *   printf("Refused: %s\n", twdiw_error_to_string(result));
 * }
 * \endcode
 *
 * \see twdiw_jws_parse, twdiw_es256_verify, twdiw_did_key_to_es256_public_key
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_jws_verify_es256(const twdiw_jws_t* jws, const byte_t* public_key, size_t public_key_size);

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * \brief Verifies the ML-DSA-65 signature of a JWS and the header that announces it (RFC 9964).
 *
 * The header must announce ML-DSA-65 and no critical extension, and the signature must verify
 * with the given key over the encoded header, a period and the encoded payload. The key is
 * never taken from the header, and neither is the algorithm: this function accepts only
 * ML-DSA-65 and \ref twdiw_jws_verify_es256 accepts only ES256. The caller chooses between them
 * by the type of the key that must have signed the token, never by what the token says.
 *
 * Experimental. The library has this function only when it is built with the CMake option
 * \c TWDIW_ML_DSA_ENABLED. The wallet does not issue such tokens.
 *
 * \param[in] jws The token, as split by \ref twdiw_jws_parse.
 * \param[in] public_key The public key of the signer, in the encoding of FIPS 204.
 * \param[in] public_key_size Size of \p public_key in bytes. Must be
 *            \ref TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p jws or \p public_key is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p public_key_size is wrong, or \p jws does not hold the
 *         parts of a parsed token.
 * \retval TWDIW_ERROR_UNSUPPORTED The header exceeds \ref TWDIW_JWS_MAX_HEADER_SIZE or
 *         \ref TWDIW_JWS_MAX_HEADER_VALUES, has no \c alg member, has an \c alg other than the
 *         string \c ML-DSA-65, or has a \c crit member.
 * \retval TWDIW_ERROR_DECODING The header, payload or signature is not valid base64url, the
 *         header is not a JSON object, or the header has more than one \c alg or \c crit
 *         member.
 * \retval TWDIW_ERROR_INVALID_SIGNATURE The signature does not decode to
 *         \ref TWDIW_ML_DSA_65_SIGNATURE_SIZE bytes or does not verify with the key.
 *
 * \remarks The checks are those of \ref twdiw_jws_verify_es256, in the same order and with the
 *          same results, with one exception: this function has no limit on the length of the
 *          signing input, so it does not refuse one of 4 GiB or more. Apart from that, only the
 *          algorithm and the sizes of the key and the signature differ.
 *
 * \remarks Stack use: nothing is allocated. The decoded signature lives on the stack while
 *          \ref twdiw_ml_dsa_65_verify runs. Including the functions it calls, the function was
 *          measured at 15.6 to 15.8 KB with optimization and about 16.5 KB without. The method is
 *          the one described in \ref twdiw_es256_verify.
 *
 * \see twdiw_jws_parse, twdiw_ml_dsa_65_verify, twdiw_did_key_to_ml_dsa_65_public_key
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_jws_verify_ml_dsa_65(const twdiw_jws_t* jws, const byte_t* public_key, size_t public_key_size);

#endif /* TWDIW_ML_DSA_ENABLED */

/**
 * \brief Decodes the JOSE header of a JWS into its JSON text.
 *
 * The text is only decoded. It is not checked to be JSON.
 *
 * \param[in] jws The token, as split by \ref twdiw_jws_parse.
 * \param[out] output Buffer that receives the decoded text followed by a null terminator. On
 *             failure it holds an empty string, including when \p jws or \p output_length is
 *             NULL, unless \p output_size is zero.
 * \param[in] output_size Size of \p output in bytes. Must be at least
 *            \ref twdiw_base64url_get_decoded_length of the header length, plus one.
 * \param[out] output_length Receives the number of bytes decoded, not counting the null
 *             terminator. Set to zero on failure, including when \p jws or \p output is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p jws, \p output or \p output_length is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p jws does not hold the parts of a parsed token.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p output is too small.
 * \retval TWDIW_ERROR_DECODING The header is not valid base64url.
 *
 * \warning Do not trust the header until the verification function for the type of the signer's
 *          key accepts the token: \ref twdiw_jws_verify_es256 for a P-256 key,
 *          \ref twdiw_jws_verify_ml_dsa_65 for an ML-DSA-65 key.
 *
 * \see twdiw_jws_decode_payload, twdiw_jws_verify_es256, twdiw_jws_verify_ml_dsa_65
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_jws_decode_header(const twdiw_jws_t* jws, char* output, size_t output_size, size_t* output_length);

/**
 * \brief Decodes the payload of a JWS.
 *
 * The payload is only decoded. It can contain any bytes, so use \p output_length, not the
 * terminator, to find its end.
 *
 * \param[in] jws The token, as split by \ref twdiw_jws_parse.
 * \param[out] output Buffer that receives the decoded payload followed by a null terminator. On
 *             failure it holds an empty string, including when \p jws or \p output_length is
 *             NULL, unless \p output_size is zero.
 * \param[in] output_size Size of \p output in bytes. Must be at least
 *            \ref twdiw_base64url_get_decoded_length of the payload length, plus one.
 * \param[out] output_length Receives the number of bytes decoded, not counting the null
 *             terminator. Set to zero on failure, including when \p jws or \p output is NULL.
 *
 * \return \ref TWDIW_SUCCESS on success.
 * \retval TWDIW_ERROR_POINTER_IS_NULL \p jws, \p output or \p output_length is NULL.
 * \retval TWDIW_ERROR_INVALID_ARGUMENT \p jws does not hold the parts of a parsed token.
 * \retval TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE \p output is too small.
 * \retval TWDIW_ERROR_DECODING The payload is not valid base64url.
 *
 * \warning Do not trust the payload until the verification function for the type of the signer's
 *          key accepts the token: \ref twdiw_jws_verify_es256 for a P-256 key,
 *          \ref twdiw_jws_verify_ml_dsa_65 for an ML-DSA-65 key.
 *
 * \see twdiw_jws_decode_header, twdiw_jws_verify_es256, twdiw_jws_verify_ml_dsa_65
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_jws_decode_payload(const twdiw_jws_t* jws, char* output, size_t output_size, size_t* output_length);

#ifdef __cplusplus
}
#endif /* __cplusplus */

/** \} */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWS_H
