/**
 * \file jwk.cpp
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

#include <twdiw/jose/jwk.h>

#include <twdiw/crypto/es256.h>

#include "../fixtures/status_lists.h"

#ifdef TWDIW_ML_DSA_ENABLED
#include "../fixtures/ml_dsa_65_key.h"
#endif /* TWDIW_ML_DSA_ENABLED */

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * X coordinate of the key of RFC 7515 appendix A.3, as the RFC writes it: 32 bytes.
 */
const std::string RFC_X = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";

/**
 * Y coordinate of the key of RFC 7515 appendix A.3, as the RFC writes it: 32 bytes.
 */
const std::string RFC_Y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

/**
 * \ref RFC_X with a zero byte in front: 33 bytes.
 */
const std::string RFC_X_WITH_ZERO = "AH_Nzidw9sRdQYPL7m_bS3tYBzM1e-nvE7rPbjx70VRF";

/**
 * \ref RFC_Y with a zero byte in front: 33 bytes. Its top bit is set, so this is how the wallet
 * writes it on Android.
 */
const std::string RFC_Y_WITH_ZERO = "AMfxRM0bvZt-hyzf7bnuufSzaV1uqQskrYpGIyiFiOWt";

/**
 * The key of RFC 7515 appendix A.3, with its private part, as the RFC prints it.
 */
const std::string RFC_JWK = "{\"kty\":\"EC\",\r\n"
                            " \"crv\":\"P-256\",\r\n"
                            " \"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\r\n"
                            " \"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\",\r\n"
                            " \"d\":\"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI\"\r\n"
                            "}";

/**
 * Public key of RFC 7515 appendix A.3: X then Y.
 */
const std::vector<uint8_t> RFC_PUBLIC_KEY = {
  0x7f,
  0xcd,
  0xce,
  0x27,
  0x70,
  0xf6,
  0xc4,
  0x5d,
  0x41,
  0x83,
  0xcb,
  0xee,
  0x6f,
  0xdb,
  0x4b,
  0x7b,
  0x58,
  0x07,
  0x33,
  0x35,
  0x7b,
  0xe9,
  0xef,
  0x13,
  0xba,
  0xcf,
  0x6e,
  0x3c,
  0x7b,
  0xd1,
  0x54,
  0x45,
  0xc7,
  0xf1,
  0x44,
  0xcd,
  0x1b,
  0xbd,
  0x9b,
  0x7e,
  0x87,
  0x2c,
  0xdf,
  0xed,
  0xb9,
  0xee,
  0xb9,
  0xf4,
  0xb3,
  0x69,
  0x5d,
  0x6e,
  0xa9,
  0x0b,
  0x24,
  0xad,
  0x8a,
  0x46,
  0x23,
  0x28,
  0x85,
  0x88,
  0xe5,
  0xad
};

/**
 * Value the output buffer is filled with before each call, to tell what the function wrote.
 */
const uint8_t FILLER = 0xa5U;

/**
 * \brief A coordinate as written in a key, and the 32 bytes it must be read as.
 */
struct Coordinate
{
    std::string          text;
    std::vector<uint8_t> bytes;
};

/**
 * \brief A key and the result reading it must give.
 */
struct RejectedKey
{
    std::string   text;
    twdiw_error_t expected;
};

/**
 * \brief Builds a P-256 key from the text of its coordinates.
 *
 * \param[in] x The X coordinate, as it is to appear between the quotes.
 * \param[in] y The Y coordinate, as it is to appear between the quotes.
 *
 * \return The JSON text of the key.
 */
std::string
make_key(const std::string& x, const std::string& y)
{
  return "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}";
}

/**
 * \brief Gives 32 bytes that are zero except for the last ones.
 *
 * \param[in] tail The last bytes.
 *
 * \return \p tail with zero bytes in front, 32 bytes in all.
 */
std::vector<uint8_t>
left_padded(const std::vector<uint8_t>& tail)
{
  std::vector<uint8_t> bytes(32U - tail.size(), 0U);

  bytes.insert(bytes.end(), tail.begin(), tail.end());

  return bytes;
}

/**
 * \brief Gives the bytes first, first + 1 and so on.
 *
 * \param[in] first The first byte.
 * \param[in] count Number of bytes.
 *
 * \return The bytes.
 */
std::vector<uint8_t>
sequence(const uint8_t first, const size_t count)
{
  std::vector<uint8_t> bytes;

  for (size_t i = 0U; i < count; ++i)
  {
    bytes.push_back(static_cast<uint8_t>(first + i));
  }

  return bytes;
}

/**
 * Coordinates of every accepted length.
 */
const std::vector<Coordinate> ACCEPTED_COORDINATES = {
  { RFC_X, std::vector<uint8_t>(RFC_PUBLIC_KEY.begin(), RFC_PUBLIC_KEY.begin() + 32) },
  { RFC_Y, std::vector<uint8_t>(RFC_PUBLIC_KEY.begin() + 32, RFC_PUBLIC_KEY.end()) },
  { RFC_X_WITH_ZERO, std::vector<uint8_t>(RFC_PUBLIC_KEY.begin(), RFC_PUBLIC_KEY.begin() + 32) },
  { RFC_Y_WITH_ZERO, std::vector<uint8_t>(RFC_PUBLIC_KEY.begin() + 32, RFC_PUBLIC_KEY.end()) },
  { "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHw", left_padded(sequence(1U, 31U)) },
  { "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0e", left_padded(sequence(1U, 30U)) },
  { "BQ", left_padded({ 5U }) },
  { "AA", left_padded({}) },
  { "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", left_padded({}) },
  { "\\u0042Q", left_padded({ 5U }) }
};

/**
 * Coordinates that must be refused: no bytes, too many bytes, 33 bytes that do not start with
 * zero, text that is not unpadded base64url and values that are not strings.
 */
const std::vector<std::string> REJECTED_COORDINATES = {
  "\"\"",
  "\"AX_Nzidw9sRdQYPL7m_bS3tYBzM1e-nvE7rPbjx70VRF\"",
  "\"gH_Nzidw9sRdQYPL7m_bS3tYBzM1e-nvE7rPbjx70VRF\"",
  "\"AAB_zc4ncPbEXUGDy-5v20t7WAczNXvp7xO6z248e9FURQ\"",
  "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"",
  "\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU=\"",
  "\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEV\"",
  "\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVE\"",
  "\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRV+U\"",
  "\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRV/U\"",
  "\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVE U\"",
  "\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\\u0000\"",
  "\"A\"",
  "\"B\\u0000\"",
  "null",
  "true",
  "7",
  "[\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\"]",
  "{\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\"}"
};

/**
 * Keys that must be refused because of a member other than the value of a coordinate.
 */
const std::vector<RejectedKey> REJECTED_KEYS = {
  { "{\"kty\":\"RSA\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"OKP\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"oct\",\"k\":\"AA\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"ec\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC \",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":2,\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":[\"EC\"],\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"KTY\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"crv\":\"P-521\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"crv\":\"secp256k1\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"crv\":\"p-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"crv\":\"P-2567\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"crv\":256,\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"crv\":\"P-256\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"EC\",\"crv\":\"P-256\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"EC\",\"crv\":\"P-256\",\"X\":\"" + RFC_X + "\",\"Y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"EC\",\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"RSA\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\",\"kty\":\"EC\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"EC\",\"crv\":\"P-256\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\",\"y\":\"" + RFC_Y + "\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\",\"\\u0079\":\"" + RFC_Y + "\"}", TWDIW_ERROR_DECODING }
};

/**
 * \brief Parses a JSON text and reads the key at one of its tokens.
 *
 * \param[in] text The JSON text.
 * \param[in] object_index Index of the token to read as a key.
 * \param[out] key Receives the output buffer, which is filled with \ref FILLER before the
 *             call and holds one byte more than a key.
 *
 * \return The result of \ref twdiw_jwk_to_es256_public_key.
 */
twdiw_error_t
read_key_at(const std::string& text, const size_t object_index, std::vector<uint8_t>& key)
{
  std::vector<twdiw_json_token_t> tokens(text.size() + 1U);
  twdiw_json_t                    json = {};

  EXPECT_EQ(twdiw_json_parse(text.data(), text.size(), tokens.data(), tokens.size(), &json), TWDIW_SUCCESS) << text;

  key.assign(TWDIW_ES256_PUBLIC_KEY_SIZE + 1U, FILLER);

  return twdiw_jwk_to_es256_public_key(&json, object_index, key.data(), TWDIW_ES256_PUBLIC_KEY_SIZE);
}

/**
 * \brief Parses a JSON text and reads its root value as a key.
 *
 * \param[in] text The JSON text.
 * \param[out] key Receives the output buffer, see \ref read_key_at.
 *
 * \return The result of \ref twdiw_jwk_to_es256_public_key.
 */
twdiw_error_t
read_key(const std::string& text, std::vector<uint8_t>& key)
{
  return read_key_at(text, 0U, key);
}

/**
 * \brief Checks that a failed call left a key of zeros and did not write past it.
 *
 * \param[in] key The output buffer, as filled by \ref read_key_at.
 */
void
expect_zeroed(const std::vector<uint8_t>& key)
{
  std::vector<uint8_t> expected(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U);

  expected.push_back(FILLER);

  EXPECT_EQ(key, expected);
}

/**
 * \brief Checks that a call wrote a given key and did not write past it.
 *
 * \param[in] key The output buffer, as filled by \ref read_key_at.
 * \param[in] x The expected X coordinate.
 * \param[in] y The expected Y coordinate.
 */
void
expect_key(const std::vector<uint8_t>& key, const std::vector<uint8_t>& x, const std::vector<uint8_t>& y)
{
  std::vector<uint8_t> expected = x;

  expected.insert(expected.end(), y.begin(), y.end());
  expected.push_back(FILLER);

  EXPECT_EQ(key, expected);
}

/**
 * \brief Parses a JSON text for the lifetime of the object.
 */
class Document
{
  public:

    /**
     * \brief Parses a text.
     *
     * \param[in] text The JSON text.
     */
    explicit Document(std::string text)
    : m_text(std::move(text))
    , m_tokens(m_text.size() + 1U)
    {
      m_result = twdiw_json_parse(m_text.data(), m_text.size(), m_tokens.data(), m_tokens.size(), &m_json);
    }

    /**
     * \brief Gives the parsed document.
     *
     * \return The document.
     */
    const twdiw_json_t*
    get() const
    {
      EXPECT_EQ(m_result, TWDIW_SUCCESS);

      return &m_json;
    }

  private:

    std::string                     m_text;
    std::vector<twdiw_json_token_t> m_tokens;
    twdiw_json_t                    m_json {};
    twdiw_error_t                   m_result = TWDIW_ERROR_GENERIC;
};

/**
 * \brief Reads a key from a key set into a buffer filled with a marker.
 *
 * \param[in] text The JSON text of the key set.
 * \param[in] key_id The key id to look for.
 * \param[out] key Receives the 64 bytes of the buffer.
 *
 * \return The result of \ref twdiw_jwk_set_get_es256_public_key.
 */
twdiw_error_t
key_of(const std::string& text, const std::string& key_id, std::vector<uint8_t>& key)
{
  const Document document(text);

  key.assign(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xA5U);

  return twdiw_jwk_set_get_es256_public_key(document.get(), 0U, key_id.data(), key_id.size(), key.data(), key.size());
}

/**
 * A P-256 key as a JWK without its closing brace, so that a test can add members.
 */
const std::string OPEN_JWK = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"";

/**
 * Sixty-four bytes of zero, which is what a key holds after a failure.
 */
const std::vector<uint8_t> NO_KEY(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U);

#ifdef TWDIW_ML_DSA_ENABLED

/**
 * The \c pub member of the ML-DSA-65 key of RFC 9964 appendix A.1.
 */
const std::string ML_DSA_PUB = ML_DSA_65_KEY_PUB;

/**
 * The same key as a JWK without its closing brace, so that a test can add members.
 */
const std::string OPEN_ML_DSA_JWK = "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"";

/**
 * Values of \c pub that must be refused: keys of the wrong length, text that is not unpadded
 * base64url, text whose unused bits are not zero and values that are not strings.
 */
const std::vector<std::string> REJECTED_PUBS = {
  "\"\"",
  "\"AA\"",
  "\"" + ML_DSA_PUB.substr(0U, 1750U) + "\"",
  "\"" + ML_DSA_PUB.substr(0U, 2600U) + "\"",
  "\"" + ML_DSA_PUB.substr(0U, 2601U) + "\"",
  "\"" + ML_DSA_PUB.substr(0U, 2601U) + "A\"",
  "\"" + ML_DSA_PUB.substr(0U, 2602U) + "\"",
  "\"" + ML_DSA_PUB + "A\"",
  "\"" + ML_DSA_PUB + "AA\"",
  "\"AAAA" + ML_DSA_PUB + "\"",
  "\"" + ML_DSA_PUB + ML_DSA_PUB + "\"",
  "\"" + ML_DSA_PUB + "=\"",
  "\"" + ML_DSA_PUB.substr(0U, 2602U) + "=\"",
  "\"" + ML_DSA_PUB.substr(0U, 2602U) + "p\"",
  "\"" + ML_DSA_PUB.substr(0U, 2602U) + "r\"",
  "\"" + ML_DSA_PUB.substr(0U, 2602U) + "+\"",
  "\"+" + ML_DSA_PUB.substr(1U) + "\"",
  "\"" + ML_DSA_PUB.substr(0U, 1300U) + "/" + ML_DSA_PUB.substr(1301U) + "\"",
  "\"" + ML_DSA_PUB.substr(0U, 1300U) + " " + ML_DSA_PUB.substr(1301U) + "\"",
  "\"" + ML_DSA_PUB.substr(0U, 1300U) + "\\u0000" + ML_DSA_PUB.substr(1301U) + "\"",
  "\"" + ML_DSA_PUB + "\\u0000\"",
  "\"" + ML_DSA_PUB.substr(0U, 1300U) + "\\n" + ML_DSA_PUB.substr(1300U) + "\"",
  "null",
  "true",
  "7",
  "[\"" + ML_DSA_PUB + "\"]",
  "{\"pub\":\"" + ML_DSA_PUB + "\"}"
};

/**
 * ML-DSA-65 keys that must be refused because of a member other than the value of \c pub.
 */
const std::vector<RejectedKey> REJECTED_ML_DSA_KEYS = {
  { "{}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"alg\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"akp\",\"alg\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"OKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"EC\",\"alg\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"\",\"alg\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":[\"AKP\"],\"alg\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"KTY\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"crv\":\"ML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-87\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":\"ml-dsa-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-6\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65 \",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":\"HashML-DSA-65\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":\"ES256\",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":65,\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_UNSUPPORTED },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"PUB\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_DECODING },
  { "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"x\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"kty\":\"AKP\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"kty\":\"EC\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"alg\":\"ML-DSA-65\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"\\u0061lg\":\"ML-DSA-44\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"pub\":\"" + ML_DSA_PUB + "\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"p\\u0075b\":\"\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"priv\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"priv\":\"\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"priv\":null}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"\\u0070riv\":\"\"}", TWDIW_ERROR_DECODING },
  { OPEN_ML_DSA_JWK + ",\"priv\":\"\",\"priv\":\"\"}", TWDIW_ERROR_DECODING }
};

/**
 * \brief Gives the ML-DSA-65 key of RFC 9964 appendix A.1.
 *
 * \return The 1952 bytes of the key.
 */
std::vector<uint8_t>
ml_dsa_key()
{
  const std::string    hex = ML_DSA_65_KEY_HEX;
  std::vector<uint8_t> bytes;

  for (size_t i = 0U; i < hex.size(); i += 2U)
  {
    bytes.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2U), nullptr, 16)));
  }

  return bytes;
}

/**
 * \brief Parses a JSON text and reads the ML-DSA-65 key at one of its tokens.
 *
 * \param[in] text The JSON text.
 * \param[in] object_index Index of the token to read as a key.
 * \param[out] key Receives the output buffer, which is filled with \ref FILLER before the
 *             call.
 *
 * \return The result of \ref twdiw_jwk_to_ml_dsa_65_public_key.
 */
twdiw_error_t
read_ml_dsa_key_at(const std::string& text, const size_t object_index, std::vector<uint8_t>& key)
{
  const Document document(text);

  key.assign(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, FILLER);

  return twdiw_jwk_to_ml_dsa_65_public_key(document.get(), object_index, key.data(), key.size());
}

/**
 * \brief Checks that a key is refused with a given code and leaves a key of zeros.
 *
 * \param[in] text The JSON text of the key.
 * \param[in] expected The code reading it must give.
 */
void
expect_ml_dsa_key_rejected(const std::string& text, const twdiw_error_t expected)
{
  std::vector<uint8_t> key;

  EXPECT_EQ(read_ml_dsa_key_at(text, 0U, key), expected) << text;
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, 0U)) << text;
}

#endif /* TWDIW_ML_DSA_ENABLED */

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_jwk_to_es256_public_key, readsTheRfc7515Key)
{
  std::vector<uint8_t> key;

  ASSERT_EQ(read_key(RFC_JWK, key), TWDIW_SUCCESS);

  key.pop_back();

  EXPECT_EQ(key, RFC_PUBLIC_KEY);
}

TEST(twdiw_jwk_to_es256_public_key, readsMembersInAnyOrder)
{
  const std::string    text = "{\"y\":\"" + RFC_Y + "\",\"kid\":\"key-1\",\"x\":\"" + RFC_X + "\",\"crv\":\"P-256\",\"use\":\"sig\",\"kty\":\"EC\"}";
  std::vector<uint8_t> key;

  ASSERT_EQ(read_key(text, key), TWDIW_SUCCESS);

  key.pop_back();

  EXPECT_EQ(key, RFC_PUBLIC_KEY);
}

TEST(twdiw_jwk_to_es256_public_key, readsMembersWrittenWithEscapes)
{
  const std::string    text = "{\"\\u006bty\":\"\\u0045C\",\"c\\u0072v\":\"P\\u002d256\",\"\\u0078\":\"" + RFC_X + "\",\"\\u0079\":\"\\u0078_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\"}";
  std::vector<uint8_t> key;

  ASSERT_EQ(read_key(text, key), TWDIW_SUCCESS);

  key.pop_back();

  EXPECT_EQ(key, RFC_PUBLIC_KEY);
}

TEST(twdiw_jwk_to_es256_public_key, readsAKeyNestedInADocument)
{
  const std::string               text = "{\"sub\":\"did:key:zExample\",\"cnf\":{\"jwk\":" + make_key(RFC_X, RFC_Y) + "},\"x\":\"AA\"}";
  std::vector<twdiw_json_token_t> tokens(text.size());
  twdiw_json_t                    json = {};
  size_t                          cnf  = 0U;
  size_t                          jwk  = 0U;

  ASSERT_EQ(twdiw_json_parse(text.data(), text.size(), tokens.data(), tokens.size(), &json), TWDIW_SUCCESS);
  ASSERT_EQ(twdiw_json_object_get(&json, 0U, "cnf", 3U, &cnf), TWDIW_SUCCESS);
  ASSERT_EQ(twdiw_json_object_get(&json, cnf, "jwk", 3U, &jwk), TWDIW_SUCCESS);

  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, FILLER);

  ASSERT_EQ(twdiw_jwk_to_es256_public_key(&json, jwk, key.data(), key.size()), TWDIW_SUCCESS);
  EXPECT_EQ(key, RFC_PUBLIC_KEY);

  EXPECT_EQ(twdiw_jwk_to_es256_public_key(&json, cnf, key.data(), key.size()), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(twdiw_jwk_to_es256_public_key(&json, 0U, key.data(), key.size()), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_jwk_to_es256_public_key, bringsCoordinatesOfEveryAcceptedLengthTo32Bytes)
{
  for (const Coordinate& x: ACCEPTED_COORDINATES)
  {
    for (const Coordinate& y: ACCEPTED_COORDINATES)
    {
      std::vector<uint8_t> key;

      ASSERT_EQ(read_key(make_key(x.text, y.text), key), TWDIW_SUCCESS) << x.text << " " << y.text;
      expect_key(key, x.bytes, y.bytes);
    }
  }
}

TEST(twdiw_jwk_to_es256_public_key, readsTheSameKeyHoweverTheWalletWritesIt)
{
  std::vector<uint8_t> key;

  ASSERT_EQ(read_key(make_key(RFC_X, RFC_Y_WITH_ZERO), key), TWDIW_SUCCESS);

  key.pop_back();

  EXPECT_EQ(key, RFC_PUBLIC_KEY);
}

TEST(twdiw_jwk_to_es256_public_key, rejectsCoordinatesThatAreNotAccepted)
{
  for (const std::string& coordinate: REJECTED_COORDINATES)
  {
    const std::string    prefix = "{\"kty\":\"EC\",\"crv\":\"P-256\",";
    std::vector<uint8_t> key;

    EXPECT_EQ(read_key(prefix + "\"x\":" + coordinate + ",\"y\":\"" + RFC_Y + "\"}", key), TWDIW_ERROR_DECODING) << coordinate;
    expect_zeroed(key);

    EXPECT_EQ(read_key(prefix + "\"x\":\"" + RFC_X + "\",\"y\":" + coordinate + "}", key), TWDIW_ERROR_DECODING) << coordinate;
    expect_zeroed(key);
  }
}

TEST(twdiw_jwk_to_es256_public_key, rejectsOtherKeysAndMissingOrDuplicateMembers)
{
  for (const RejectedKey& rejected: REJECTED_KEYS)
  {
    std::vector<uint8_t> key;

    EXPECT_EQ(read_key(rejected.text, key), rejected.expected) << rejected.text;
    expect_zeroed(key);
  }
}

TEST(twdiw_jwk_to_es256_public_key, returnsErrorIfIndexIsNotAnObject)
{
  const std::string    text = "[" + make_key(RFC_X, RFC_Y) + ",\"EC\",7]";
  std::vector<uint8_t> key;

  ASSERT_EQ(read_key_at(text, 1U, key), TWDIW_SUCCESS);

  for (size_t index: { 0U, 2U, 3U, 10U, 11U, 12U, 1000U })
  {
    EXPECT_EQ(read_key_at(text, index, key), TWDIW_ERROR_INVALID_ARGUMENT) << index;
    expect_zeroed(key);
  }
}

TEST(twdiw_jwk_to_es256_public_key, returnsErrorIfDocumentHoldsNoTokens)
{
  const twdiw_json_t   json = {};
  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, FILLER);

  EXPECT_EQ(twdiw_jwk_to_es256_public_key(&json, 0U, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U));
}

TEST(twdiw_jwk_to_es256_public_key, acceptsALargerBufferAndWritesOnlyTheKey)
{
  const std::string               text = make_key(RFC_X, RFC_Y);
  std::vector<twdiw_json_token_t> tokens(text.size());
  twdiw_json_t                    json = {};
  std::vector<uint8_t>            key(TWDIW_ES256_PUBLIC_KEY_SIZE + 8U, FILLER);

  ASSERT_EQ(twdiw_json_parse(text.data(), text.size(), tokens.data(), tokens.size(), &json), TWDIW_SUCCESS);
  ASSERT_EQ(twdiw_jwk_to_es256_public_key(&json, 0U, key.data(), key.size()), TWDIW_SUCCESS);

  EXPECT_EQ(std::vector<uint8_t>(key.begin(), key.begin() + TWDIW_ES256_PUBLIC_KEY_SIZE), RFC_PUBLIC_KEY);
  EXPECT_EQ(std::vector<uint8_t>(key.begin() + TWDIW_ES256_PUBLIC_KEY_SIZE, key.end()), std::vector<uint8_t>(8U, FILLER));
}

TEST(twdiw_jwk_to_es256_public_key, returnsErrorIfBufferIsTooSmall)
{
  const std::string               text = make_key(RFC_X, RFC_Y);
  std::vector<twdiw_json_token_t> tokens(text.size());
  twdiw_json_t                    json = {};

  ASSERT_EQ(twdiw_json_parse(text.data(), text.size(), tokens.data(), tokens.size(), &json), TWDIW_SUCCESS);

  for (size_t size: { 0U, 1U, 32U, 63U })
  {
    std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, FILLER);

    EXPECT_EQ(twdiw_jwk_to_es256_public_key(&json, 0U, key.data(), size), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
    EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, FILLER));
  }
}

TEST(twdiw_jwk_to_es256_public_key, returnsErrorIfGivenNull)
{
  const std::string               text = make_key(RFC_X, RFC_Y);
  std::vector<twdiw_json_token_t> tokens(text.size());
  twdiw_json_t                    json = {};
  std::vector<uint8_t>            key(TWDIW_ES256_PUBLIC_KEY_SIZE, FILLER);

  ASSERT_EQ(twdiw_json_parse(text.data(), text.size(), tokens.data(), tokens.size(), &json), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_jwk_to_es256_public_key(nullptr, 0U, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_jwk_to_es256_public_key(&json, 0U, nullptr, key.size()), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_jwk_to_es256_public_key, clearsKeyIfOtherInputIsNull)
{
  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, FILLER);

  EXPECT_EQ(twdiw_jwk_to_es256_public_key(nullptr, 0U, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U));
}

TEST(twdiw_jwk_set_get_es256_public_key, readsEachKeyOfTheKeySetOfTheIssuer)
{
  std::vector<uint8_t> key;

  ASSERT_EQ(key_of(FIXTURE_KEY_SET, FIXTURE_STATUS_KEY_ID, key), TWDIW_SUCCESS);
  EXPECT_EQ(key, std::vector<uint8_t>(FIXTURE_STATUS_PUBLIC_KEY, FIXTURE_STATUS_PUBLIC_KEY + 64));

  ASSERT_EQ(key_of(FIXTURE_KEY_SET, FIXTURE_ISSUER_KEY_ID, key), TWDIW_SUCCESS);
  EXPECT_EQ(key, std::vector<uint8_t>(FIXTURE_STATUS_ISSUER_PUBLIC_KEY, FIXTURE_STATUS_ISSUER_PUBLIC_KEY + 64));
}

TEST(twdiw_jwk_set_get_es256_public_key, readsASetNestedInADocument)
{
  const std::string    text = std::string("[1,") + FIXTURE_KEY_SET + "]";
  const Document       document(text);
  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xA5U);

  ASSERT_EQ(twdiw_jwk_set_get_es256_public_key(document.get(), 2U, FIXTURE_STATUS_KEY_ID, std::strlen(FIXTURE_STATUS_KEY_ID), key.data(), key.size()), TWDIW_SUCCESS);
  EXPECT_EQ(key, std::vector<uint8_t>(FIXTURE_STATUS_PUBLIC_KEY, FIXTURE_STATUS_PUBLIC_KEY + 64));
}

TEST(twdiw_jwk_set_get_es256_public_key, matchesTheKeyIdAfterDecodingItsEscapeSequences)
{
  std::vector<uint8_t> key;

  EXPECT_EQ(key_of("{\"keys\":[" + OPEN_JWK + ",\"kid\":\"key\\u002d2\"}]}", "key-2", key), TWDIW_SUCCESS);
  EXPECT_NE(key, NO_KEY);
}

TEST(twdiw_jwk_set_get_es256_public_key, passesOverKeysWithoutAUsableKeyId)
{
  const std::string    set = "{\"keys\":[" + OPEN_JWK + "}," + OPEN_JWK + ",\"kid\":7},{\"kid\":\"other\"}," + OPEN_JWK + ",\"kid\":\"wanted\"}]}";
  std::vector<uint8_t> key;

  EXPECT_EQ(key_of(set, "wanted", key), TWDIW_SUCCESS);
  EXPECT_NE(key, NO_KEY);
}

TEST(twdiw_jwk_set_get_es256_public_key, returnsErrorIfNoKeyHasTheKeyId)
{
  std::vector<uint8_t> key;

  for (const char* key_id: { "key-3", "key-", "key-22", "KEY-2", "" })
  {
    EXPECT_EQ(key_of(FIXTURE_KEY_SET, key_id, key), TWDIW_ERROR_ELEMENT_NOT_FOUND) << key_id;
    EXPECT_EQ(key, NO_KEY);
  }

  EXPECT_EQ(key_of("{\"keys\":[]}", "key-2", key), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(key, NO_KEY);
}

TEST(twdiw_jwk_set_get_es256_public_key, returnsErrorIfTwoKeysHaveTheKeyId)
{
  const std::string    set = "{\"keys\":[" + OPEN_JWK + ",\"kid\":\"a\"}," + OPEN_JWK + ",\"kid\":\"a\"}]}";
  std::vector<uint8_t> key;

  EXPECT_EQ(key_of(set, "a", key), TWDIW_ERROR_DECODING);
  EXPECT_EQ(key, NO_KEY);
}

TEST(twdiw_jwk_set_get_es256_public_key, returnsErrorIfDocumentIsNotAKeySet)
{
  std::vector<uint8_t> key;

  const std::vector<std::string> sets = {
    "{}",
    OPEN_JWK + ",\"kid\":\"a\"}",
    "{\"keys\":{}}",
    "{\"keys\":\"a\"}",
    "{\"keys\":[],\"keys\":[]}",
    "{\"keys\":[\"a\"]}",
    "{\"keys\":[" + OPEN_JWK + ",\"kid\":\"a\"},7]}",
    "{\"keys\":[" + OPEN_JWK + ",\"kid\":\"a\",\"kid\":\"a\"}]}",
    "{\"keys\":[" + OPEN_JWK + ",\"kid\":\"b\",\"kid\":\"c\"}," + OPEN_JWK + ",\"kid\":\"a\"}]}"
  };

  for (const std::string& set: sets)
  {
    EXPECT_EQ(key_of(set, "a", key), TWDIW_ERROR_DECODING) << set;
    EXPECT_EQ(key, NO_KEY);
  }
}

TEST(twdiw_jwk_set_get_es256_public_key, returnsTheErrorOfTheKeyThatCannotBeRead)
{
  std::vector<uint8_t> key;

  EXPECT_EQ(key_of("{\"keys\":[{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AQAB\",\"kid\":\"a\"}]}", "a", key), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(key, NO_KEY);
  EXPECT_EQ(key_of("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AQAB\",\"kid\":\"a\"}]}", "a", key), TWDIW_ERROR_DECODING);
  EXPECT_EQ(key, NO_KEY);
}

TEST(twdiw_jwk_set_get_es256_public_key, returnsErrorIfIndexIsNotAnObject)
{
  const Document       document(std::string("[") + FIXTURE_KEY_SET + "]");
  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xA5U);

  EXPECT_EQ(twdiw_jwk_set_get_es256_public_key(document.get(), 0U, "a", 1U, key.data(), key.size()), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_EQ(key, NO_KEY);
  EXPECT_EQ(twdiw_jwk_set_get_es256_public_key(document.get(), 9999U, "a", 1U, key.data(), key.size()), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_jwk_set_get_es256_public_key, returnsErrorIfBufferIsTooSmall)
{
  const Document document(FIXTURE_KEY_SET);

  for (const size_t size: { static_cast<size_t>(0U), static_cast<size_t>(32U), static_cast<size_t>(63U) })
  {
    std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xA5U);

    EXPECT_EQ(twdiw_jwk_set_get_es256_public_key(document.get(), 0U, FIXTURE_STATUS_KEY_ID, 5U, key.data(), size), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
    EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xA5U));
  }
}

TEST(twdiw_jwk_set_get_es256_public_key, returnsErrorIfGivenNull)
{
  const Document       document(FIXTURE_KEY_SET);
  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xA5U);

  EXPECT_EQ(twdiw_jwk_set_get_es256_public_key(nullptr, 0U, "a", 1U, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_jwk_set_get_es256_public_key(document.get(), 0U, nullptr, 1U, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_jwk_set_get_es256_public_key(document.get(), 0U, "a", 1U, nullptr, key.size()), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_jwk_set_get_es256_public_key, clearsKeyIfOtherInputIsNull)
{
  const Document       document(FIXTURE_KEY_SET);
  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xA5U);

  EXPECT_EQ(twdiw_jwk_set_get_es256_public_key(nullptr, 0U, "a", 1U, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U));

  key.assign(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xA5U);

  EXPECT_EQ(twdiw_jwk_set_get_es256_public_key(document.get(), 0U, nullptr, 1U, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U));
}

#ifdef TWDIW_ML_DSA_ENABLED

TEST(twdiw_jwk_to_ml_dsa_65_public_key, readsTheRfc9964Key)
{
  std::vector<uint8_t> key;

  ASSERT_EQ(read_ml_dsa_key_at(OPEN_ML_DSA_JWK + "}", 0U, key), TWDIW_SUCCESS);
  EXPECT_EQ(key, ml_dsa_key());
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, readsTheSameKeyHoweverTheJwkIsWritten)
{
  const std::vector<std::string> texts = {
    "{\"pub\":\"" + ML_DSA_PUB + "\",\"alg\":\"ML-DSA-65\",\"kty\":\"AKP\"}",
    "{\"alg\":\"ML-DSA-65\",\"kty\":\"AKP\",\"pub\":\"" + ML_DSA_PUB + "\"}",
    " {\r\n\t\"kty\" : \"AKP\",\n  \"alg\" : \"ML-DSA-65\",\n  \"pub\" : \"" + ML_DSA_PUB + "\"\n}\n",
    "{\"kid\":\"key-1\",\"kty\":\"AKP\",\"use\":\"sig\",\"alg\":\"ML-DSA-65\",\"key_ops\":[\"verify\"],\"pub\":\"" + ML_DSA_PUB + "\",\"x\":{\"priv\":1}}",
    "{\"\\u006bty\":\"\\u0041KP\",\"a\\u006cg\":\"ML\\u002dDSA-65\",\"p\\u0075b\":\"\\u0051" + ML_DSA_PUB.substr(1U) + "\"}"
  };

  for (const std::string& text: texts)
  {
    std::vector<uint8_t> key;

    ASSERT_EQ(read_ml_dsa_key_at(text, 0U, key), TWDIW_SUCCESS) << text;
    EXPECT_EQ(key, ml_dsa_key()) << text;
  }
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, readsAKeyNestedInADocument)
{
  std::vector<uint8_t> key;

  ASSERT_EQ(read_ml_dsa_key_at("[" + OPEN_ML_DSA_JWK + "}]", 1U, key), TWDIW_SUCCESS);
  EXPECT_EQ(key, ml_dsa_key());
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, rejectsAPubThatIsNotAccepted)
{
  for (const std::string& pub: REJECTED_PUBS)
  {
    expect_ml_dsa_key_rejected("{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":" + pub + "}", TWDIW_ERROR_DECODING);
  }
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, rejectsOtherKeysPrivateKeysAndMissingOrDuplicateMembers)
{
  for (const RejectedKey& rejected: REJECTED_ML_DSA_KEYS)
  {
    expect_ml_dsa_key_rejected(rejected.text, rejected.expected);
  }
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, rejectsAP256KeyAndTheReverse)
{
  expect_ml_dsa_key_rejected(make_key(RFC_X, RFC_Y), TWDIW_ERROR_UNSUPPORTED);

  std::vector<uint8_t> key;

  EXPECT_EQ(read_key(OPEN_ML_DSA_JWK + "}", key), TWDIW_ERROR_UNSUPPORTED);
  expect_zeroed(key);
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, returnsErrorIfIndexIsNotAnObject)
{
  const std::string text = "[" + OPEN_ML_DSA_JWK + "},\"AKP\",7]";

  for (const size_t index: { 0U, 2U, 3U, 8U, 9U, 10U, 1000U })
  {
    std::vector<uint8_t> key;

    EXPECT_EQ(read_ml_dsa_key_at(text, index, key), TWDIW_ERROR_INVALID_ARGUMENT) << index;
    EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, 0U)) << index;
  }
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, returnsErrorIfDocumentHoldsNoTokens)
{
  const twdiw_json_t   json = {};
  std::vector<uint8_t> key(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, FILLER);

  EXPECT_EQ(twdiw_jwk_to_ml_dsa_65_public_key(&json, 0U, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, 0U));
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, acceptsALargerBufferAndWritesOnlyTheKey)
{
  const Document       document(OPEN_ML_DSA_JWK + "}");
  std::vector<uint8_t> key(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE + 8U, FILLER);
  std::vector<uint8_t> expected = ml_dsa_key();

  expected.insert(expected.end(), 8U, FILLER);

  ASSERT_EQ(twdiw_jwk_to_ml_dsa_65_public_key(document.get(), 0U, key.data(), key.size()), TWDIW_SUCCESS);
  EXPECT_EQ(key, expected);
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, returnsErrorIfBufferIsTooSmall)
{
  const Document document(OPEN_ML_DSA_JWK + "}");

  for (const size_t size: { 0U, 1U, 64U, 1951U })
  {
    std::vector<uint8_t> key(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, FILLER);

    EXPECT_EQ(twdiw_jwk_to_ml_dsa_65_public_key(document.get(), 0U, key.data(), size), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << size;
    EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, FILLER)) << size;
  }
}

TEST(twdiw_jwk_to_ml_dsa_65_public_key, returnsErrorIfGivenNull)
{
  const Document       document(OPEN_ML_DSA_JWK + "}");
  std::vector<uint8_t> key(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, FILLER);

  EXPECT_EQ(twdiw_jwk_to_ml_dsa_65_public_key(document.get(), 0U, nullptr, key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_jwk_to_ml_dsa_65_public_key(nullptr, 0U, key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ML_DSA_65_PUBLIC_KEY_SIZE, 0U));
}

#endif /* TWDIW_ML_DSA_ENABLED */
