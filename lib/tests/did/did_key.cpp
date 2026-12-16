/**
 * \file did_key.cpp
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

#include <twdiw/did/did_key.h>

#include <twdiw/encoding/base58.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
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
 * \ref RFC_Y with a zero byte in front: 33 bytes. Its top bit is set, so this is how the wallet
 * writes it on Android.
 */
const std::string RFC_Y_WITH_ZERO = "AMfxRM0bvZt-hyzf7bnuufSzaV1uqQskrYpGIyiFiOWt";

/**
 * The public key of RFC 7515 appendix A.3 as JWK text without spacing.
 */
const std::string RFC_JWK = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}";

/**
 * The identifier of \ref RFC_JWK, computed apart from this file.
 */
const std::string RFC_DID =
  "did:key:z2dmzD81cofDbrjLsXScDFqT6iCfQHgtRVeAGhFH5fwZcg6q3uNUnzEW5eTyNc8SAputUfQtePBgoMa82s8cmWjaPVH4te6knKRk1KdnemW3KYsi"
  "TSRdVaXhwWy6yVKTWinZ3Z7X4nACWzoDLxdCKeQymg1hT6wfRNT4K7tkdjdJ6eVapc";

/**
 * The multicodec code 0xeb51 as an unsigned varint.
 */
const std::vector<uint8_t> JWK_KEY_TYPE = { 0xd1, 0xd6, 0x03 };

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
 * \brief Encodes bytes in base58 with the Bitcoin alphabet.
 */
std::string
base58_encode(const std::vector<uint8_t>& data)
{
  static const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

  size_t zeros = 0U;

  while ((zeros < data.size()) && (data[zeros] == 0U))
  {
    ++zeros;
  }

  std::vector<uint8_t> digits;

  for (size_t i = zeros; i < data.size(); ++i)
  {
    unsigned int carry = data[i];

    for (uint8_t& digit: digits)
    {
      carry += static_cast<unsigned int>(digit) * 256U;
      digit = static_cast<uint8_t>(carry % 58U);
      carry /= 58U;
    }

    while (carry != 0U)
    {
      digits.push_back(static_cast<uint8_t>(carry % 58U));
      carry /= 58U;
    }
  }

  std::string text(zeros, '1');

  for (auto digit = digits.rbegin(); digit != digits.rend(); ++digit)
  {
    text.push_back(alphabet[*digit]);
  }

  return text;
}

/**
 * \brief Builds an identifier from the bytes it encodes.
 */
std::string
did_from_bytes(const std::vector<uint8_t>& bytes)
{
  return "did:key:z" + base58_encode(bytes);
}

/**
 * \brief Builds an identifier the way the wallet does: the key type and then the JWK text.
 */
std::string
did_from_jwk(const std::string& jwk)
{
  std::vector<uint8_t> bytes = JWK_KEY_TYPE;

  bytes.insert(bytes.end(), jwk.begin(), jwk.end());

  return did_from_bytes(bytes);
}

/**
 * \brief Builds JWK text for a P-256 key with the given coordinates.
 */
std::string
jwk_with(const std::string& x, const std::string& y)
{
  return "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}";
}

/**
 * \brief Reads the key of an identifier into a buffer filled with a marker first.
 */
twdiw_error_t
read_key(const std::string& did, std::vector<uint8_t>& key)
{
  key.assign(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xa5U);

  return twdiw_did_key_to_es256_public_key(did.data(), did.size(), key.data(), key.size());
}

/**
 * \brief Checks that an identifier is refused with the given code and leaves a key of zeros.
 */
void
expect_rejected(const std::string& did, const twdiw_error_t expected)
{
  std::vector<uint8_t> key;

  EXPECT_EQ(read_key(did, key), expected) << did;
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U)) << did;
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_did_key_to_es256_public_key, readsAKnownIdentifier)
{
  std::vector<uint8_t> key;

  ASSERT_EQ(read_key(RFC_DID, key), TWDIW_SUCCESS);
  EXPECT_EQ(key, RFC_PUBLIC_KEY);
}

TEST(twdiw_did_key_to_es256_public_key, readsBackTheKeyOfAnIdentifierBuiltFromAJwk)
{
  EXPECT_EQ(did_from_jwk(RFC_JWK), RFC_DID);

  std::vector<uint8_t> key;

  ASSERT_EQ(read_key(did_from_jwk(RFC_JWK), key), TWDIW_SUCCESS);
  EXPECT_EQ(key, RFC_PUBLIC_KEY);
}

TEST(twdiw_did_key_to_es256_public_key, readsTheSameKeyHoweverTheJwkIsWritten)
{
  const std::vector<std::string> texts = {
    "{\"crv\":\"P-256\",\"kty\":\"EC\",\"y\":\"" + RFC_Y + "\",\"x\":\"" + RFC_X + "\"}",
    "{ \"kty\": \"EC\", \"crv\": \"P-256\", \"x\": \"" + RFC_X + "\", \"y\": \"" + RFC_Y + "\" }",
    "{\n  \"kty\" : \"EC\",\n  \"crv\" : \"P-256\",\n  \"x\" : \"" + RFC_X + "\",\n  \"y\" : \"" + RFC_Y + "\"\n}\n",
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"key-1\",\"use\":\"sig\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}",
    jwk_with(RFC_X, RFC_Y_WITH_ZERO)
  };

  for (const std::string& text: texts)
  {
    std::vector<uint8_t> key;

    ASSERT_EQ(read_key(did_from_jwk(text), key), TWDIW_SUCCESS) << text;
    EXPECT_EQ(key, RFC_PUBLIC_KEY) << text;
  }
}

TEST(twdiw_did_key_to_es256_public_key, doesNotReadPastTheGivenLength)
{
  const std::string did                              = RFC_DID + "#key-1";
  uint8_t           key[TWDIW_ES256_PUBLIC_KEY_SIZE] = { 0 };

  ASSERT_EQ(twdiw_did_key_to_es256_public_key(did.data(), RFC_DID.size(), key, sizeof(key)), TWDIW_SUCCESS);
  EXPECT_EQ(std::vector<uint8_t>(key, key + sizeof(key)), RFC_PUBLIC_KEY);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsTextThatIsNotADid)
{
  const std::string encoded = RFC_DID.substr(9U);

  expect_rejected("", TWDIW_ERROR_DECODING);
  expect_rejected("did", TWDIW_ERROR_DECODING);
  expect_rejected("DID:key:z" + encoded, TWDIW_ERROR_DECODING);
  expect_rejected("Did:key:z" + encoded, TWDIW_ERROR_DECODING);
  expect_rejected(" did:key:z" + encoded, TWDIW_ERROR_DECODING);
  expect_rejected("urn:key:z" + encoded, TWDIW_ERROR_DECODING);
  expect_rejected("did;key:z" + encoded, TWDIW_ERROR_DECODING);
  expect_rejected("z" + encoded, TWDIW_ERROR_DECODING);
  expect_rejected(RFC_JWK, TWDIW_ERROR_DECODING);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAnotherMethod)
{
  const std::string encoded = RFC_DID.substr(9U);

  expect_rejected("did:", TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key", TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key:", TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:web:z" + encoded, TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:jwk:z" + encoded, TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:KEY:z" + encoded, TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:keys:z" + encoded, TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key::z" + encoded, TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key z" + encoded, TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAnotherMultibaseLetter)
{
  const std::string encoded = RFC_DID.substr(9U);

  expect_rejected("did:key:Z" + encoded, TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key:u" + encoded, TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key:m" + encoded, TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key:f" + encoded, TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key:" + encoded, TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAnotherKeyType)
{
  expect_rejected("did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169", TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", TWDIW_ERROR_UNSUPPORTED);

  const std::vector<std::vector<uint8_t>> key_types = { { 0x80, 0x24, 0x00 }, { 0xd0, 0xd6, 0x03 }, { 0xd1, 0xd7, 0x03 }, { 0xd1, 0xd6, 0x02 }, { 0xd1, 0xd6, 0x83 }, { 0x00, 0xd1, 0xd6 }, { 0x51, 0xeb, 0x00 }, { 0xeb, 0x51, 0x7b } };

  for (const std::vector<uint8_t>& key_type: key_types)
  {
    std::vector<uint8_t> bytes = key_type;

    bytes.insert(bytes.end(), RFC_JWK.begin(), RFC_JWK.end());

    expect_rejected(did_from_bytes(bytes), TWDIW_ERROR_UNSUPPORTED);
  }
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAJwkWithoutTheKeyTypeInFront)
{
  const std::vector<uint8_t> bytes(RFC_JWK.begin(), RFC_JWK.end());

  expect_rejected(did_from_bytes(bytes), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsTheKeyTypeWrittenAsHexadecimalText)
{
  expect_rejected("did:key:z" + base58_encode(std::vector<uint8_t>({ 'd', '1', 'd', '6', '0', '3' })), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsInvalidBase58)
{
  const std::string encoded = RFC_DID.substr(9U);

  for (const char character: std::string("0OIl+/-_= .:#?"))
  {
    std::string did = RFC_DID;

    did[40] = character;

    expect_rejected(did, TWDIW_ERROR_DECODING);
  }

  expect_rejected(std::string("did:key:z2dm\0D81c", 17U), TWDIW_ERROR_DECODING);
  expect_rejected("did:key:zz" + encoded.substr(1U) + "\n", TWDIW_ERROR_DECODING);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAnythingAfterTheKey)
{
  expect_rejected(RFC_DID + "#" + RFC_DID.substr(8U), TWDIW_ERROR_DECODING);
  expect_rejected(RFC_DID + "#key-1", TWDIW_ERROR_DECODING);
  expect_rejected(RFC_DID + "/path", TWDIW_ERROR_DECODING);
  expect_rejected(RFC_DID + "?service=x", TWDIW_ERROR_DECODING);
  expect_rejected(RFC_DID + ":", TWDIW_ERROR_DECODING);
  expect_rejected(RFC_DID + " ", TWDIW_ERROR_DECODING);
  expect_rejected(RFC_DID + std::string(1U, '\0'), TWDIW_ERROR_DECODING);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsBytesTooFewToHoldAKeyType)
{
  expect_rejected("did:key:z", TWDIW_ERROR_DECODING);
  expect_rejected(did_from_bytes({ 0xd1 }), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_bytes({ 0xd1, 0xd6 }), TWDIW_ERROR_DECODING);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAKeyTypeWithoutAJwk)
{
  expect_rejected(did_from_bytes(JWK_KEY_TYPE), TWDIW_ERROR_DECODING);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsATruncatedJwk)
{
  for (size_t length = 0U; length < RFC_JWK.size(); ++length)
  {
    expect_rejected(did_from_jwk(RFC_JWK.substr(0U, length)), TWDIW_ERROR_DECODING);
  }
}

TEST(twdiw_did_key_to_es256_public_key, rejectsATruncatedIdentifier)
{
  for (size_t length = 0U; length < RFC_DID.size(); ++length)
  {
    std::vector<uint8_t> key;

    EXPECT_NE(read_key(RFC_DID.substr(0U, length), key), TWDIW_SUCCESS) << length;
    EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U)) << length;
  }
}

TEST(twdiw_did_key_to_es256_public_key, rejectsBytesAroundTheJwk)
{
  expect_rejected(did_from_jwk(RFC_JWK + "}"), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk(RFC_JWK + "x"), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk(RFC_JWK + RFC_JWK), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk(RFC_JWK + ",{}"), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk(RFC_JWK + std::string(1U, '\0')), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk(RFC_JWK + "\xd1\xd6\x03"), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk("x" + RFC_JWK), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk(std::string(1U, '\0') + RFC_JWK), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk("\xef\xbb\xbf" + RFC_JWK), TWDIW_ERROR_DECODING);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAJwkThatIsNotAnObject)
{
  expect_rejected(did_from_jwk("[" + RFC_JWK + "]"), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk("\"" + RFC_X + "\""), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk("null"), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk("65537"), TWDIW_ERROR_DECODING);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAJwkThatIsNotAValidP256Key)
{
  expect_rejected(did_from_jwk("{}"), TWDIW_ERROR_UNSUPPORTED);
  expect_rejected(did_from_jwk("{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AQAB\"}"), TWDIW_ERROR_UNSUPPORTED);
  expect_rejected(
    did_from_jwk("{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\"}"),
    TWDIW_ERROR_UNSUPPORTED);
  expect_rejected(did_from_jwk("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\"}"), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk(jwk_with(RFC_X, RFC_Y + "=")), TWDIW_ERROR_DECODING);
  expect_rejected(did_from_jwk(jwk_with(RFC_X, "")), TWDIW_ERROR_DECODING);
  expect_rejected(
    did_from_jwk("{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\",\"x\":\"" + RFC_X + "\"}"),
    TWDIW_ERROR_DECODING);
}

TEST(twdiw_did_key_to_es256_public_key, acceptsAJwkOfTheLargestSize)
{
  const std::string text = RFC_JWK + std::string(TWDIW_DID_KEY_MAX_JWK_SIZE - RFC_JWK.size(), ' ');

  std::vector<uint8_t> key;

  ASSERT_EQ(read_key(did_from_jwk(text), key), TWDIW_SUCCESS);
  EXPECT_EQ(key, RFC_PUBLIC_KEY);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAJwkThatIsTooLarge)
{
  const std::string text = RFC_JWK + std::string((TWDIW_DID_KEY_MAX_JWK_SIZE - RFC_JWK.size()) + 1U, ' ');

  expect_rejected(did_from_jwk(text), TWDIW_ERROR_UNSUPPORTED);
  expect_rejected(did_from_jwk(RFC_JWK + std::string(4096U, ' ')), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAnIdentifierThatIsTooLong)
{
  expect_rejected("did:key:z" + std::string(TWDIW_BASE58_MAX_INPUT_LENGTH, '1'), TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key:z" + std::string(TWDIW_BASE58_MAX_INPUT_LENGTH + 1U, '1'), TWDIW_ERROR_UNSUPPORTED);
  expect_rejected("did:key:z" + std::string(TWDIW_BASE58_MAX_INPUT_LENGTH + 1U, '0'), TWDIW_ERROR_UNSUPPORTED);
  expect_rejected(RFC_DID + std::string(TWDIW_BASE58_MAX_INPUT_LENGTH, 'z'), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_did_key_to_es256_public_key, acceptsAJwkWithTheLargestNumberOfValues)
{
  std::string text = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\",\"a\":[";

  for (size_t i = 0U; i < (TWDIW_DID_KEY_MAX_JWK_VALUES - 11U); ++i)
  {
    text += (i == 0U) ? "0" : ",0";
  }

  text += "]}";

  std::vector<uint8_t> key;

  ASSERT_EQ(read_key(did_from_jwk(text), key), TWDIW_SUCCESS);
  EXPECT_EQ(key, RFC_PUBLIC_KEY);
}

TEST(twdiw_did_key_to_es256_public_key, rejectsAJwkWithTooManyValues)
{
  std::string text = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + RFC_X + "\",\"y\":\"" + RFC_Y + "\",\"a\":[";

  for (size_t i = 0U; i < (TWDIW_DID_KEY_MAX_JWK_VALUES - 10U); ++i)
  {
    text += (i == 0U) ? "0" : ",0";
  }

  text += "]}";

  expect_rejected(did_from_jwk(text), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_did_key_to_es256_public_key, acceptsALargerBufferAndWritesOnlyTheKey)
{
  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE + 8U, 0xa5U);

  ASSERT_EQ(twdiw_did_key_to_es256_public_key(RFC_DID.data(), RFC_DID.size(), key.data(), key.size()), TWDIW_SUCCESS);
  EXPECT_TRUE(std::equal(RFC_PUBLIC_KEY.begin(), RFC_PUBLIC_KEY.end(), key.begin()));
  EXPECT_EQ(std::vector<uint8_t>(key.begin() + TWDIW_ES256_PUBLIC_KEY_SIZE, key.end()), std::vector<uint8_t>(8U, 0xa5U));
}

TEST(twdiw_did_key_to_es256_public_key, returnsErrorIfBufferIsTooSmall)
{
  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xa5U);

  EXPECT_EQ(
    twdiw_did_key_to_es256_public_key(RFC_DID.data(), RFC_DID.size(), key.data(), TWDIW_ES256_PUBLIC_KEY_SIZE - 1U),
    TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xa5U));
  EXPECT_EQ(
    twdiw_did_key_to_es256_public_key(RFC_DID.data(), RFC_DID.size(), key.data(), 0U),
    TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
}

TEST(twdiw_did_key_to_es256_public_key, returnsErrorIfGivenNull)
{
  uint8_t key[TWDIW_ES256_PUBLIC_KEY_SIZE] = { 0 };

  EXPECT_EQ(twdiw_did_key_to_es256_public_key(nullptr, RFC_DID.size(), key, sizeof(key)), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(
    twdiw_did_key_to_es256_public_key(RFC_DID.data(), RFC_DID.size(), nullptr, sizeof(key)),
    TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_did_key_to_es256_public_key, clearsKeyIfDidIsNull)
{
  std::vector<uint8_t> key(TWDIW_ES256_PUBLIC_KEY_SIZE, 0xa5U);

  EXPECT_EQ(twdiw_did_key_to_es256_public_key(nullptr, RFC_DID.size(), key.data(), key.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(key, std::vector<uint8_t>(TWDIW_ES256_PUBLIC_KEY_SIZE, 0U));
}
