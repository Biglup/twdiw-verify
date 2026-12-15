/**
 * \file jws.h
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

#ifndef BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWS_H
#define BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWS_H

/* INCLUDES ******************************************************************/

#include <twdiw/crypto/es256.h>
#include <twdiw/error.h>
#include <twdiw/export.h>
#include <twdiw/typedefs.h>

/* CONSTANTS *****************************************************************/

/**
 * \brief Largest JOSE header, in bytes of decoded JSON text, that
 *        \ref twdiw_jws_verify_es256 accepts.
 *
 * The header is decoded into a buffer of this size, plus a null terminator, on the stack. The
 * headers the wallet and the issuer produce hold the algorithm, the type and either a key id
 * with a key set URL or one P-256 public key, which is well under half of this size.
 */
#define TWDIW_JWS_MAX_HEADER_SIZE 512U

/**
 * \brief Largest number of JSON values a JOSE header may hold for
 *        \ref twdiw_jws_verify_es256 to accept it.
 *
 * The header object, every member name, every member value and everything nested in a value
 * count as one value each. A header that carries a P-256 public key next to the algorithm and
 * the type has 15 values. An array of this many \ref twdiw_json_token_t is kept on the stack
 * next to the decoded header.
 */
#define TWDIW_JWS_MAX_HEADER_VALUES 32U

/* DECLARATIONS **************************************************************/

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief The three parts of a JWS in compact serialization (RFC 7515 section 7.1).
 *
 * The parts are not copied. They point into the token that was parsed, so the token must
 * outlive the view. Each part is unpadded base64url text without a null terminator.
 */
typedef struct
{
    /**
     * \brief The encoded JOSE header. It is the start of the token.
     */
    const char* header;

    /**
     * \brief Number of characters in \c header.
     */
    size_t header_length;

    /**
     * \brief The encoded payload.
     */
    const char* payload;

    /**
     * \brief Number of characters in \c payload.
     */
    size_t payload_length;

    /**
     * \brief The encoded signature.
     */
    const char* signature;

    /**
     * \brief Number of characters in \c signature.
     */
    size_t signature_length;

    /**
     * \brief Number of characters the signature covers: the header, the separator and the
     *        payload, counted from \c header.
     */
    size_t signing_input_length;
} twdiw_jws_t;

/**
 * \brief Splits a JWS in compact serialization into its header, payload and signature.
 *
 * The token must be exactly three parts separated by a period. Each part must have at least
 * one character and only characters of the base64url alphabet. Anything else is rejected,
 * including padding, whitespace and the disclosures that follow the signature of an SD-JWT,
 * which have to be split off before calling this function.
 *
 * The parts are not decoded here. A part can still fail to decode later, because of its
 * length or its trailing bits. \ref twdiw_jws_verify_es256 refuses a token with such a part.
 *
 * \param[in] token The token. It does not need a null terminator.
 * \param[in] length Number of characters in \p token.
 * \param[out] jws Receives the parts. They refer to \p token. On failure every pointer is
 *             NULL and every length is zero.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         or \ref TWDIW_ERROR_DECODING if \p token is not a compact JWS.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t twdiw_jws_parse(const char* token, size_t length, twdiw_jws_t* jws);

/**
 * \brief Verifies the ES256 signature of a JWS and the header that announces it.
 *
 * The checks run in this order, and the first one that fails decides the result:
 *
 * -# The header decodes to at most \ref TWDIW_JWS_MAX_HEADER_SIZE bytes.
 * -# The header is a JSON object of at most \ref TWDIW_JWS_MAX_HEADER_VALUES values.
 * -# The header has one \c alg member and it is the string \c ES256. Every other algorithm,
 *    including \c none, is refused.
 * -# The header has no \c crit member. No extension that must be understood is supported.
 * -# The payload is valid base64url, so a token that verifies has a payload that
 *    \ref twdiw_jws_decode_payload can decode.
 * -# The signature decodes to exactly \ref TWDIW_ES256_SIGNATURE_SIZE bytes.
 * -# The signature is valid for the ASCII characters of the encoded header, a period and the
 *    encoded payload, under the given key.
 *
 * The other header members are not looked at. The key is not taken from the header: the caller
 * decides which key the token must be signed with.
 *
 * Nothing is allocated. The decoded header and its JSON values live on the stack while the
 * header is checked: \ref TWDIW_JWS_MAX_HEADER_SIZE bytes plus a terminator for the text and
 * \ref TWDIW_JWS_MAX_HEADER_VALUES tokens of 48 bytes each for the values, which is about 2.5
 * kilobytes on a 64 bit target. The signature check runs after that storage is released.
 *
 * \param[in] jws The token, as split by \ref twdiw_jws_parse.
 * \param[in] public_key The signer's public key: X then Y, 32 bytes each, big endian.
 * \param[in] public_key_size Size of \p public_key. It must be \ref TWDIW_ES256_PUBLIC_KEY_SIZE.
 *
 * \return \ref TWDIW_SUCCESS only if every check passes. \ref TWDIW_ERROR_POINTER_IS_NULL if a
 *         pointer is NULL. \ref TWDIW_ERROR_INVALID_ARGUMENT if \p public_key_size is wrong or
 *         \p jws does not hold the parts of a parsed token. \ref TWDIW_ERROR_UNSUPPORTED if the
 *         header is larger than the limits, has no \c alg member, has one that is not the string
 *         \c ES256, or has a \c crit member. \ref TWDIW_ERROR_DECODING if the header, the
 *         payload or the signature is not valid base64url, or the header is not a JSON object,
 *         or has more than one \c alg or \c crit member. \ref TWDIW_ERROR_INVALID_SIGNATURE if the signature does
 *         not have the size of an ES256 signature, does not match, or the key is not a point on
 *         the curve.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_jws_verify_es256(const twdiw_jws_t* jws, const byte_t* public_key, size_t public_key_size);

/**
 * \brief Decodes the JOSE header of a JWS into its JSON text.
 *
 * The text is only decoded. It is not checked to be JSON, and it is not to be trusted until
 * \ref twdiw_jws_verify_es256 has accepted the token.
 *
 * \param[in] jws The token, as split by \ref twdiw_jws_parse.
 * \param[out] output Buffer that receives the decoded text followed by a null terminator. On
 *             failure it holds an empty string, unless \p output_size is zero.
 * \param[in] output_size Size of \p output in bytes. It must be at least
 *            \ref twdiw_base64url_get_decoded_length of the header length, plus one.
 * \param[out] output_length Receives the number of bytes decoded, not counting the null
 *             terminator. On failure it is set to zero.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p jws does not hold the parts of a parsed token,
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p output is too small, or
 *         \ref TWDIW_ERROR_DECODING if the header is not valid base64url.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_jws_decode_header(const twdiw_jws_t* jws, char* output, size_t output_size, size_t* output_length);

/**
 * \brief Decodes the payload of a JWS.
 *
 * The payload is only decoded. It is not to be trusted until \ref twdiw_jws_verify_es256 has
 * accepted the token. It can hold any bytes, so use \p output_length, not the terminator, to
 * know where it ends.
 *
 * \param[in] jws The token, as split by \ref twdiw_jws_parse.
 * \param[out] output Buffer that receives the decoded payload followed by a null terminator.
 *             On failure it holds an empty string, unless \p output_size is zero.
 * \param[in] output_size Size of \p output in bytes. It must be at least
 *            \ref twdiw_base64url_get_decoded_length of the payload length, plus one.
 * \param[out] output_length Receives the number of bytes decoded, not counting the null
 *             terminator. On failure it is set to zero.
 *
 * \return \ref TWDIW_SUCCESS on success. \ref TWDIW_ERROR_POINTER_IS_NULL if a pointer is NULL,
 *         \ref TWDIW_ERROR_INVALID_ARGUMENT if \p jws does not hold the parts of a parsed token,
 *         \ref TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE if \p output is too small, or
 *         \ref TWDIW_ERROR_DECODING if the payload is not valid base64url.
 */
TWDIW_NODISCARD
TWDIW_EXPORT twdiw_error_t
twdiw_jws_decode_payload(const twdiw_jws_t* jws, char* output, size_t output_size, size_t* output_length);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif // BIGLUP_LABS_INCLUDE_TWDIW_JOSE_JWS_H
