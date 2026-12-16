/**
 * \file sd_jwt.cpp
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

#include <twdiw/sdjwt/sd_jwt.h>

#include <twdiw/crypto/sha256.h>
#include <twdiw/encoding/base64url.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

/**
 * The issuer's JWT of the illustrative credential of docs/credential-format.md.
 */
const std::string EXAMPLE_JWT = "eyJqa3UiOiJodHRwczovL2lzc3Vlci5leGFtcGxlL2FwaS9rZXlzIiwia2lkIjoia2V5LTEiLCJ0eXAiOiJ2YytzZC1qd3QiLCJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJkaWQ6a2V5OnoyZG16RDgxY29mRGJyakxzWFNjREZxVDZpQ2ZRSGd0UlZlQUdoRkg1ZndaY2c2cTQ5c2VvYVJhNUw5QW9oOUtUbmtDUFFkRWhpUlZQNnhTeHVVcmI1NDFYUDNncDhTQVJiVDhQM3hwaDV1ekx3ZHFWb2I2bmtyU1RRWGlCeWNSd1lKbUd1bmNZQ1JwbVdjZlRtMjJNeWJxQkxpeUpjYmlhOWVtUGZUOHZkTERMM0thM04iLCJuYmYiOjE3NjcyMjU2MDAsImlzcyI6ImRpZDprZXk6ejJkbXpEODFjb2ZEYnJqTHNYU2NERnFUNmlDZlFIZ3RSVmVBR2hGSDVmd1pjZzZwejY3bkV3OW5rcmphNWJmMTFTWFdNVnVMVmo5WW9pV0JaMVJVb2didkxMTUR5endHN0VoNTNhdDNXd3FpUkFjUXBUc01ZVWp4cGlFWE1tU1hNazlua2JVSnhZVkdVVWhuYVRQZzVXeTZKYVQ4YVBMRERNUXpKTU03anpkcHdHbWtVNCIsImNuZiI6eyJqd2siOnsia3R5IjoiRUMiLCJjcnYiOiJQLTI1NiIsIngiOiJpbGhTUmxabDJ0MldCZlozYXZtUVJpTEh2bERlQ3ltbVRSUUlZN2d4bWM4IiwieSI6Ikw1aGJ3OFRXRlpINUh2VU81anhzb0lRZ3ZNSWxMc0V6NWR1Y0NEckJQbFUifX0sImV4cCI6MTc5ODc2MTU5OSwidmMiOnsiQGNvbnRleHQiOlsiaHR0cHM6Ly93d3cudzMub3JnLzIwMTgvY3JlZGVudGlhbHMvdjEiXSwidHlwZSI6WyJWZXJpZmlhYmxlQ3JlZGVudGlhbCIsIkV4YW1wbGVNZW1iZXJDcmVkZW50aWFsIl0sImNyZWRlbnRpYWxTdGF0dXMiOlt7InR5cGUiOiJTdGF0dXNMaXN0MjAyMUVudHJ5IiwiaWQiOiJodHRwczovL2lzc3Vlci5leGFtcGxlL2FwaS9zdGF0dXMtbGlzdC9FeGFtcGxlTWVtYmVyQ3JlZGVudGlhbC9yMCM3Iiwic3RhdHVzTGlzdEluZGV4IjoiNyIsInN0YXR1c0xpc3RDcmVkZW50aWFsIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbXBsZS9hcGkvc3RhdHVzLWxpc3QvRXhhbXBsZU1lbWJlckNyZWRlbnRpYWwvcjAiLCJzdGF0dXNQdXJwb3NlIjoicmV2b2NhdGlvbiJ9LHsidHlwZSI6IlN0YXR1c0xpc3QyMDIxRW50cnkiLCJpZCI6Imh0dHBzOi8vaXNzdWVyLmV4YW1wbGUvYXBpL3N0YXR1cy1saXN0L0V4YW1wbGVNZW1iZXJDcmVkZW50aWFsL3MwIzciLCJzdGF0dXNMaXN0SW5kZXgiOiI3Iiwic3RhdHVzTGlzdENyZWRlbnRpYWwiOiJodHRwczovL2lzc3Vlci5leGFtcGxlL2FwaS9zdGF0dXMtbGlzdC9FeGFtcGxlTWVtYmVyQ3JlZGVudGlhbC9zMCIsInN0YXR1c1B1cnBvc2UiOiJzdXNwZW5zaW9uIn1dLCJjcmVkZW50aWFsU2NoZW1hIjp7ImlkIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbXBsZS9hcGkvc2NoZW1hL0V4YW1wbGVNZW1iZXJDcmVkZW50aWFsIiwidHlwZSI6Ikpzb25TY2hlbWEifSwiY3JlZGVudGlhbFN1YmplY3QiOnsiX3NkIjpbIjR3cUVFT2w5X1dSN1ZrME81Y1RUMEdQNV8ydmQ2aWEwQ25RY0xZUjc0MFkiLCI4bkdqSURwcWx6MWR0UWk5Mlc3bXA3T2NnT245U0RsUng3aVpfVXR0SUhNIl0sIl9zZF9hbGciOiJzaGEtMjU2In19LCJub25jZSI6IkExQjJDM0Q0IiwianRpIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbXBsZS9hcGkvY3JlZGVudGlhbC8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEifQ.ZEGYYkqx8nPIc5MHPQdEUkMRWK-ZDT-1fJdFwjZjFv0WdurDPVGvgvogTX3w_W_bdbaYLc76EGouq5nuzR5oCA";

/**
 * The disclosure of the \c name claim of the illustrative credential, as transmitted.
 */
const std::string EXAMPLE_NAME_DISCLOSURE = "WyJPWE8zSVBYTnFpdUVqTUp2T3YxWHl3IiwibmFtZSIsIkV4YW1wbGUgSG9sZGVyIl0";

/**
 * The disclosure of the \c memberId claim of the illustrative credential, as transmitted.
 */
const std::string EXAMPLE_MEMBER_ID_DISCLOSURE = "WyJNbUcwcVB2bFMwZkFFSnNjeHhxY3RRIiwibWVtYmVySWQiLCJBMDAwMDAwMDAxIl0";

/**
 * The digest of \ref EXAMPLE_NAME_DISCLOSURE in the payload of the illustrative credential.
 */
const std::string EXAMPLE_NAME_DIGEST = "4wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y";

/**
 * The illustrative credential as issued, with both disclosures and no final tilde.
 */
const std::string EXAMPLE_CREDENTIAL = EXAMPLE_JWT + "~" + EXAMPLE_NAME_DISCLOSURE + "~" + EXAMPLE_MEMBER_ID_DISCLOSURE;

/**
 * Number of JSON values in the payload of the illustrative credential.
 */
const size_t EXAMPLE_PAYLOAD_VALUES = 72U;

/**
 * Number of JSON values in a disclosure whose value is not an object or an array.
 */
const size_t DISCLOSURE_VALUES = 4U;

/**
 * An encoded JOSE header for the credentials the tests build: \c {"alg":"ES256"}.
 */
const std::string HEADER = "eyJhbGciOiJFUzI1NiJ9";

/**
 * A stand-in for the signature of the credentials the tests build. Signatures are not
 * verified by this module.
 */
const std::string SIGNATURE = "c2lnbmF0dXJl";

/**
 * Number of disclosures the views of the tests can hold.
 */
const size_t CAPACITY = 8U;

/**
 * Number of JSON tokens the tests give to the check unless they say otherwise.
 */
const size_t TOKEN_COUNT = 256U;

/**
 * \brief Encodes a text as unpadded base64url.
 *
 * \param[in] text The text to encode.
 *
 * \return The encoded text.
 */
std::string
encode(const std::string& text)
{
  std::string output(twdiw_base64url_get_encoded_length(text.size()) + 1U, '\0');
  size_t      length = 0U;

  EXPECT_EQ(
    twdiw_base64url_encode(reinterpret_cast<const byte_t*>(text.data()), text.size(), &output[0], output.size(), &length),
    TWDIW_SUCCESS);

  output.resize(length);

  return output;
}

/**
 * \brief Computes the digest that stands for a disclosure in the \c _sd array.
 *
 * \param[in] disclosure The disclosure as transmitted.
 *
 * \return The unpadded base64url text of the SHA-256 hash of \p disclosure.
 */
std::string
digest_of(const std::string& disclosure)
{
  std::string hash(TWDIW_SHA256_HASH_SIZE, '\0');

  EXPECT_EQ(
    twdiw_sha256(reinterpret_cast<const byte_t*>(disclosure.data()), disclosure.size(), reinterpret_cast<byte_t*>(&hash[0]), hash.size()),
    TWDIW_SUCCESS);

  return encode(hash);
}

/**
 * \brief Writes the \c _sd member of a credential subject.
 *
 * \param[in] disclosures The disclosures as transmitted. Their digests become the elements.
 *
 * \return The member as JSON text, without a separator around it.
 */
std::string
digests_member(const std::vector<std::string>& disclosures)
{
  std::string member = "\"_sd\":[";

  for (size_t i = 0U; i < disclosures.size(); ++i)
  {
    member += (i == 0U) ? "\"" : ",\"";
    member += digest_of(disclosures[i]) + "\"";
  }

  return member + "]";
}

/**
 * \brief Writes a credential payload with the layout of the wallet around a subject.
 *
 * \param[in] subject The \c credentialSubject value as JSON text.
 *
 * \return The payload as JSON text.
 */
std::string
payload_around(const std::string& subject)
{
  return "{\"iss\":\"did:key:z2dmzD81\",\"vc\":{\"type\":[\"VerifiableCredential\",\"Example\"],\"credentialSubject\":" + subject + "},\"nonce\":\"A1B2C3D4\"}";
}

/**
 * \brief Builds a credential in compact form from a payload and encoded disclosures.
 *
 * \param[in] payload The payload as JSON text.
 * \param[in] disclosures The disclosures as transmitted.
 * \param[in] ending What follows the last disclosure: nothing or a tilde.
 *
 * \return The credential.
 */
std::string
serialize(const std::string& payload, const std::vector<std::string>& disclosures, const std::string& ending = "~")
{
  std::string credential = HEADER + "." + encode(payload) + "." + SIGNATURE;

  for (const std::string& disclosure: disclosures)
  {
    credential += "~" + disclosure;
  }

  return credential + ending;
}

/**
 * \brief Builds a well formed credential that discloses the given claims.
 *
 * The subject holds the digest of every disclosure, the algorithm name and, optionally, more
 * members.
 *
 * \param[in] disclosures The disclosures as JSON text, not yet encoded.
 * \param[in] other_members More members for the subject, each one starting with a comma.
 *
 * \return The credential.
 */
std::string
build(const std::vector<std::string>& disclosures, const std::string& other_members = "")
{
  std::vector<std::string> encoded;

  for (const std::string& disclosure: disclosures)
  {
    encoded.push_back(encode(disclosure));
  }

  return serialize(payload_around("{" + digests_member(encoded) + ",\"_sd_alg\":\"sha-256\"" + other_members + "}"), encoded);
}

/**
 * \brief Builds a credential without disclosures around a payload.
 *
 * \param[in] payload The payload as JSON text.
 *
 * \return The credential.
 */
std::string
build_from_payload(const std::string& payload)
{
  return serialize(payload, {});
}

/**
 * \brief A credential together with the storage its view refers to.
 */
struct Credential
{
    /**
     * \brief Keeps a copy of a credential and makes room for its view.
     *
     * \param[in] credential The credential in compact form.
     */
    explicit Credential(const std::string& credential)
    : text(credential)
    , disclosures(CAPACITY)
    , sd_jwt()
    , work()
    , tokens(TOKEN_COUNT)
    {
    }

    /**
     * \brief Splits the credential.
     *
     * \return The result of \ref twdiw_sd_jwt_parse.
     */
    twdiw_error_t
    parse()
    {
      return twdiw_sd_jwt_parse(text.data(), text.size(), disclosures.data(), disclosures.size(), &sd_jwt);
    }

    /**
     * \brief Checks the disclosures with a work buffer of exactly the size the credential needs.
     *
     * \return The result of \ref twdiw_sd_jwt_check_disclosures.
     */
    twdiw_error_t
    check()
    {
      work.assign(twdiw_sd_jwt_get_work_size(&sd_jwt), 'x');

      return twdiw_sd_jwt_check_disclosures(&sd_jwt, work.data(), work.size(), tokens.data(), tokens.size());
    }

    /**
     * \brief Splits the credential and checks its disclosures.
     *
     * \return The result of \ref twdiw_sd_jwt_parse if it fails, otherwise the result of
     *         \ref twdiw_sd_jwt_check_disclosures.
     */
    twdiw_error_t
    parse_and_check()
    {
      const twdiw_error_t result = parse();

      return (result != TWDIW_SUCCESS) ? result : check();
    }

    std::string                            text;
    std::vector<twdiw_sd_jwt_disclosure_t> disclosures;
    twdiw_sd_jwt_t                         sd_jwt;
    std::vector<char>                      work;
    std::vector<twdiw_json_token_t>        tokens;
};

/**
 * \brief Splits a credential and checks its disclosures.
 *
 * \param[in] credential The credential in compact form.
 *
 * \return The result of \ref twdiw_sd_jwt_parse if it fails, otherwise the result of
 *         \ref twdiw_sd_jwt_check_disclosures.
 */
twdiw_error_t
parse_and_check(const std::string& credential)
{
  Credential holder(credential);

  return holder.parse_and_check();
}

/**
 * \brief Splits a text with room for \ref CAPACITY disclosures.
 *
 * \param[in] text The text to split.
 *
 * \return The result of \ref twdiw_sd_jwt_parse.
 */
twdiw_error_t
parse(const std::string& text)
{
  Credential holder(text);

  return holder.parse();
}

/**
 * \brief Gives the name of a claim as a string.
 *
 * \param[in] claim The claim.
 *
 * \return The decoded name.
 */
std::string
name_of(const twdiw_sd_jwt_claim_t& claim)
{
  return std::string(claim.name, claim.name_length);
}

/**
 * \brief Gives the name of a claim, as written in its disclosure, as a string.
 *
 * \param[in] claim The claim.
 *
 * \return The name with its escape sequences.
 */
std::string
raw_name_of(const twdiw_sd_jwt_claim_t& claim)
{
  return std::string(claim.raw_name, claim.raw_name_length);
}

/**
 * \brief Gives the value of a claim as a string.
 *
 * \param[in] claim The claim.
 *
 * \return The value as JSON text.
 */
std::string
value_of(const twdiw_sd_jwt_claim_t& claim)
{
  return std::string(claim.value, claim.value_length);
}

/**
 * \brief Checks that a claim holds nothing.
 *
 * \param[in] claim The claim to check.
 */
void
expect_empty(const twdiw_sd_jwt_claim_t& claim)
{
  EXPECT_EQ(claim.name, nullptr);
  EXPECT_EQ(claim.name_length, 0U);
  EXPECT_EQ(claim.raw_name, nullptr);
  EXPECT_EQ(claim.raw_name_length, 0U);
  EXPECT_EQ(claim.value, nullptr);
  EXPECT_EQ(claim.value_length, 0U);
}

/**
 * \brief Checks that a disclosure holds nothing.
 *
 * \param[in] disclosure The disclosure to check.
 */
void
expect_empty(const twdiw_sd_jwt_disclosure_t& disclosure)
{
  EXPECT_EQ(disclosure.text, nullptr);
  EXPECT_EQ(disclosure.text_length, 0U);
  expect_empty(disclosure.claim);
}

/**
 * \brief Checks that a view holds no credential.
 *
 * \param[in] sd_jwt The view to check.
 */
void
expect_empty(const twdiw_sd_jwt_t& sd_jwt)
{
  EXPECT_EQ(sd_jwt.jws.header, nullptr);
  EXPECT_EQ(sd_jwt.jws.header_length, 0U);
  EXPECT_EQ(sd_jwt.jws.payload, nullptr);
  EXPECT_EQ(sd_jwt.jws.payload_length, 0U);
  EXPECT_EQ(sd_jwt.jws.signature, nullptr);
  EXPECT_EQ(sd_jwt.jws.signature_length, 0U);
  EXPECT_EQ(sd_jwt.jws.signing_input_length, 0U);
  EXPECT_EQ(sd_jwt.disclosures, nullptr);
  EXPECT_EQ(sd_jwt.disclosure_count, 0U);
  EXPECT_EQ(sd_jwt.payload.text, nullptr);
  EXPECT_EQ(sd_jwt.payload.length, 0U);
  EXPECT_EQ(sd_jwt.payload.tokens, nullptr);
  EXPECT_EQ(sd_jwt.payload.count, 0U);
  EXPECT_FALSE(sd_jwt.is_checked);
}

/**
 * \brief Checks that a view holds a parsed credential that was not accepted by the check: no
 *        payload and no claims.
 *
 * \param[in] sd_jwt The view to check.
 */
void
expect_not_checked(const twdiw_sd_jwt_t& sd_jwt)
{
  EXPECT_FALSE(sd_jwt.is_checked);
  EXPECT_EQ(sd_jwt.payload.text, nullptr);
  EXPECT_EQ(sd_jwt.payload.length, 0U);
  EXPECT_EQ(sd_jwt.payload.tokens, nullptr);
  EXPECT_EQ(sd_jwt.payload.count, 0U);

  for (size_t i = 0U; i < sd_jwt.disclosure_count; ++i)
  {
    expect_empty(sd_jwt.disclosures[i].claim);
  }
}

/**
 * \brief Fills a view and its disclosures with values, to tell whether a function resets them.
 *
 * \param[out] holder The credential whose view is filled.
 */
void
fill(Credential& holder)
{
  static const char          text[] = "x";
  static twdiw_json_token_t  token  = {};
  const twdiw_sd_jwt_claim_t claim  = { text, 9U, text, 9U, text, 9U };

  for (twdiw_sd_jwt_disclosure_t& disclosure: holder.disclosures)
  {
    disclosure = { text, 9U, claim };
  }

  holder.sd_jwt = { { text, 9U, text, 9U, text, 9U, 9U }, holder.disclosures.data(), 9U, { text, 9U, &token, 9U }, true };
}

/**
 * Texts that are not a credential because a piece between two tildes, or the JWT, is empty.
 */
const std::vector<std::string> EMPTY_PIECES = { "", "~", "~~", "~a.b.c", "~a.b.c~d", "a.b.c~~", "a.b.c~~d", "a.b.c~~d~", "a.b.c~d~~", "a.b.c~d~~e", "a.b.c~d~~e~", "a.b.c~~~" };

/**
 * Texts whose part before the first tilde is not a JWS in compact serialization.
 */
const std::vector<std::string> WRONG_TOKENS = { "a", "a~d", "a.b~d", "a.b", "a.b.~d", "a..c~d", ".b.c~d", "a.b.c.d~e", "a.b.c.d", "a.b.c =~d", "a.b.c ~d", " a.b.c~d", "a.b.c\n" };

/**
 * Credentials that end with a JWS in compact serialization, which is a key binding JWT.
 */
const std::vector<std::string> KEY_BINDINGS = { "a.b.c~e.f.g", "a.b.c~d~e.f.g", "a.b.c~d~dd~e.f.g", "a.b.c~d~eyJhbGciOiJFUzI1NiJ9.e30.c2ln" };

/**
 * Credentials with a piece that has periods but is not a key binding JWT at the end.
 */
const std::vector<std::string> WRONG_PERIODS = { "a.b.c~.", "a.b.c~d.", "a.b.c~d~e.f", "a.b.c~d~e.f.", "a.b.c~d~e..g", "a.b.c~d~e.f.g.h", "a.b.c~e.f.g~", "a.b.c~e.f.g~d", "a.b.c~e.f.g~h.i.j", "a.b.c~d~e.f.g~", "a.b.c~d~e.f .g" };

/**
 * Payloads that are not laid out like a wallet credential.
 */
const std::vector<std::string> WRONG_LAYOUTS = {
  "[]",
  "\"vc\"",
  "1",
  "null",
  "{}",
  "{\"iss\":\"a\"}",
  "{\"vc\":1}",
  "{\"vc\":[]}",
  "{\"vc\":\"x\"}",
  "{\"vc\":null}",
  "{\"vc\":{}}",
  "{\"vc\":{\"type\":[]}}",
  "{\"vc\":{\"credentialSubject\":1}}",
  "{\"vc\":{\"credentialSubject\":[]}}",
  "{\"vc\":{\"credentialSubject\":\"x\"}}",
  "{\"vc\":{\"credentialSubject\":null}}",
  "{\"credentialSubject\":{}}",
  "{\"vc\":{\"credentialSubject\":{}},\"vc\":{\"credentialSubject\":{}}}",
  "{\"vc\":{\"credentialSubject\":{},\"credentialSubject\":{}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":{}}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":\"x\"}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":1}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":null}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[1]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"a\",null]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"a\",[\"b\"],\"c\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[{\"...\":\"a\"}]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"a\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"4wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"4wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740YY\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"4wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y\",\"a\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"4wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y\",\"4wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"4wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y\",\"\\u0034wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[\"\\u0034wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y\",\"4wqEEOl9\\u005fWR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[],\"_sd\":[]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":\"sha-256\",\"_sd_alg\":\"sha-256\"}}}",
  "{\"_sd\":[],\"_sd\":[],\"vc\":{\"credentialSubject\":{}}}",
  "{\"_sd_alg\":\"sha-256\",\"_sd_alg\":\"sha-256\",\"vc\":{\"credentialSubject\":{}}}"
};

/**
 * Payloads that are not JSON.
 */
const std::vector<std::string> WRONG_PAYLOADS = { "", " ", "{", "{\"vc\":{\"credentialSubject\":{}}", "{\"vc\":{\"credentialSubject\":{}}}}", "{'vc':1}", "{\"vc\":{\"credentialSubject\":{}}}\n{}", std::string("{\"vc\":{\"credentialSubject\":{\"a\":\"\0\"}}}", 37U), "\xff\xfe" };

/**
 * Payloads that put selective disclosure members where the wallet format never does, or that
 * name another hash algorithm.
 */
const std::vector<std::string> UNSUPPORTED_PAYLOADS = {
  "{\"_sd\":[],\"vc\":{\"credentialSubject\":{}}}",
  "{\"_sd_alg\":\"sha-256\",\"vc\":{\"credentialSubject\":{}}}",
  "{\"vc\":{\"credentialSubject\":{}},\"_sd\":[],\"_sd_alg\":\"sha-256\"}",
  "{\"_sd\":1}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":\"sha-384\"}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":\"sha-512\"}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":\"SHA-256\"}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":\"sha256\"}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":\"sha-256 \"}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":\"\"}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":256}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":null}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd_alg\":[\"sha-256\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[1],\"_sd_alg\":\"md5\"}}}"
};

/**
 * Payloads with selective disclosure members in a place other than the \c _sd array of the
 * subject: in a claim the subject holds in clear, in the rest of \c vc or outside it.
 */
const std::vector<std::string> NESTED_PAYLOADS = {
  "{\"vc\":{\"credentialSubject\":{\"address\":{\"_sd\":[]}}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[],\"address\":{\"city\":\"Taipei\",\"_sd\":[\"abc\"]}}}}",
  "{\"vc\":{\"credentialSubject\":{\"a\":{\"b\":[1,{\"c\":{\"\\u005fsd\":null}}]}}}}",
  "{\"vc\":{\"credentialSubject\":{\"...\":\"abc\"}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[],\"...\":\"abc\"}}}",
  "{\"vc\":{\"credentialSubject\":{\"roles\":[\"a\",{\"...\":\"abc\"}]}}}",
  "{\"vc\":{\"credentialSubject\":{\"roles\":[[{\"a\":1,\"\\u002e..\":2}]]}}}",
  "{\"vc\":{\"credentialSubject\":{},\"_sd\":[]}}",
  "{\"vc\":{\"credentialSubject\":{},\"...\":\"abc\"}}",
  "{\"vc\":{\"credentialSubject\":{},\"type\":[\"a\",{\"...\":\"abc\"}]}}",
  "{\"vc\":{\"credentialSubject\":{},\"credentialSchema\":{\"id\":\"a\",\"_sd\":[]}}}",
  "{\"vc\":{\"credentialStatus\":[{\"_sd\":[]}],\"credentialSubject\":{}}}",
  "{\"vc\":{\"credentialSubject\":{}},\"cnf\":{\"_sd\":[]}}",
  "{\"cnf\":{\"jwk\":{\"...\":\"abc\"}},\"vc\":{\"credentialSubject\":{}}}",
  "{\"vc\":{\"credentialSubject\":{}},\"...\":\"abc\"}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[]}},\"credentialSubject\":{\"_sd\":[]}}"
};

/**
 * Payloads that mention the reserved names without having selective disclosure members
 * outside the subject.
 */
const std::vector<std::string> HARMLESS_PAYLOADS = {
  "{\"vc\":{\"credentialSubject\":{\"a\":\"_sd\",\"b\":\"...\",\"c\":[\"_sd\",\"...\"]}}}",
  "{\"vc\":{\"credentialSubject\":{\"a\":{\"_sd_alg\":\"sha-256\",\"sd\":[],\"_sd_\":1,\"..\":2,\"....\":3}}}}",
  "{\"vc\":{\"credentialSubject\":{\"_sd\":[]},\"type\":[\"_sd\"],\"..\":{\"_SD\":[]}},\"nonce\":\"...\"}"
};

/**
 * Disclosures that are not a JSON array of a salt string, a name string and a value.
 */
const std::vector<std::string> WRONG_DISCLOSURES = {
  "",
  " ",
  "[",
  "[\"salt\",\"name\",\"value\"",
  "[\"salt\",\"name\",\"value\"]]",
  "[\"salt\",\"name\",]",
  "['salt','name','value']",
  "{}",
  "{\"salt\":\"name\"}",
  "\"salt\"",
  "1",
  "null",
  "true",
  "[]",
  "[\"salt\"]",
  "[\"salt\",\"name\",\"value\",\"more\"]",
  "[\"salt\",\"name\",\"value\",1,2]",
  "[1,\"name\",\"value\"]",
  "[null,\"name\",\"value\"]",
  "[[\"salt\"],\"name\",\"value\"]",
  "[{},\"name\",\"value\"]",
  "[\"salt\",1,\"value\"]",
  "[\"salt\",null,\"value\"]",
  "[\"salt\",true,\"value\"]",
  "[\"salt\",[\"name\"],\"value\"]",
  "[\"salt\",{\"name\":1},\"value\"]",
  "[[],[],[]]",
  "\xff\xfe\xfd"
};

/**
 * Disclosures of an array element, which have a salt and a value but no name.
 */
const std::vector<std::string> ELEMENT_DISCLOSURES = { "[\"salt\",\"value\"]", "[\"salt\",1]", "[\"salt\",{\"a\":1}]", "[1,2]", "[[],{}]", "[null,null]" };

/**
 * Disclosures whose claim name is reserved by selective disclosure, written with and without
 * escape sequences.
 */
const std::vector<std::string> RESERVED_NAMES = {
  "[\"salt\",\"_sd\",\"value\"]",
  "[\"salt\",\"_sd\",[]]",
  "[\"salt\",\"_sd_alg\",\"sha-256\"]",
  "[\"salt\",\"...\",\"value\"]",
  "[\"salt\",\"\\u005fsd\",\"value\"]",
  "[\"salt\",\"_s\\u0064_alg\",\"value\"]",
  "[\"salt\",\"\\u002e\\u002E.\",\"value\"]"
};

/**
 * Disclosures whose value has disclosures of its own.
 */
const std::vector<std::string> NESTED_DISCLOSURES = {
  "[\"salt\",\"name\",{\"_sd\":[]}]",
  "[\"salt\",\"name\",{\"_sd\":[\"abc\"],\"a\":1}]",
  "[\"salt\",\"name\",{\"a\":1,\"_sd\":null}]",
  "[\"salt\",\"name\",{\"...\":\"abc\"}]",
  "[\"salt\",\"name\",[{\"...\":\"abc\"}]]",
  "[\"salt\",\"name\",[1,[2,{\"...\":\"abc\"}],3]]",
  "[\"salt\",\"name\",{\"a\":{\"b\":{\"_sd\":[]}}}]",
  "[\"salt\",\"name\",{\"a\":[{\"b\":1},{\"\\u005fsd\":[]}]}]",
  "[\"salt\",\"name\",[{},{},{\"a\":1,\"b\":2,\"\\u002e..\":3}]]"
};

/**
 * Disclosures whose value mentions the reserved names without having disclosures of its own.
 */
const std::vector<std::string> HARMLESS_VALUES = {
  "[\"salt\",\"name\",\"_sd\"]",
  "[\"salt\",\"name\",\"...\"]",
  "[\"salt\",\"name\",[\"_sd\",\"...\"]]",
  "[\"salt\",\"name\",{\"a\":\"_sd\",\"b\":\"...\"}]",
  "[\"salt\",\"name\",{\"_sd_alg\":\"sha-256\"}]",
  "[\"salt\",\"name\",{\"sd\":[],\"_sd_\":1,\"..\":2,\"....\":3}]",
  "[\"_sd\",\"name\",1]",
  "[\"...\",\"name\",1]"
};

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_sd_jwt_parse, splitsTheExampleOfTheFormatDocument)
{
  Credential holder(EXAMPLE_CREDENTIAL);

  fill(holder);

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);

  const twdiw_sd_jwt_t& sd_jwt = holder.sd_jwt;

  EXPECT_EQ(sd_jwt.jws.header, holder.text.data());
  EXPECT_EQ(std::string(sd_jwt.jws.header, sd_jwt.jws.signing_input_length + 1U + sd_jwt.jws.signature_length), EXAMPLE_JWT);
  EXPECT_EQ(sd_jwt.jws.signature_length, 86U);
  EXPECT_EQ(sd_jwt.disclosures, holder.disclosures.data());
  ASSERT_EQ(sd_jwt.disclosure_count, 2U);
  EXPECT_EQ(sd_jwt.disclosures[0].text, holder.text.data() + EXAMPLE_JWT.size() + 1U);
  EXPECT_EQ(std::string(sd_jwt.disclosures[0].text, sd_jwt.disclosures[0].text_length), EXAMPLE_NAME_DISCLOSURE);
  EXPECT_EQ(std::string(sd_jwt.disclosures[1].text, sd_jwt.disclosures[1].text_length), EXAMPLE_MEMBER_ID_DISCLOSURE);
  expect_not_checked(sd_jwt);

  for (size_t i = 2U; i < CAPACITY; ++i)
  {
    expect_empty(holder.disclosures[i]);
  }
}

TEST(twdiw_sd_jwt_parse, acceptsAFinalTildeAfterTheDisclosures)
{
  Credential holder(EXAMPLE_CREDENTIAL + "~");

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);

  ASSERT_EQ(holder.sd_jwt.disclosure_count, 2U);
  EXPECT_EQ(std::string(holder.sd_jwt.disclosures[0].text, holder.sd_jwt.disclosures[0].text_length), EXAMPLE_NAME_DISCLOSURE);
  EXPECT_EQ(std::string(holder.sd_jwt.disclosures[1].text, holder.sd_jwt.disclosures[1].text_length), EXAMPLE_MEMBER_ID_DISCLOSURE);
}

TEST(twdiw_sd_jwt_parse, splitsACredentialWithoutDisclosures)
{
  for (const std::string& ending: { "", "~" })
  {
    Credential holder(EXAMPLE_JWT + ending);

    fill(holder);

    ASSERT_EQ(holder.parse(), TWDIW_SUCCESS) << ending;

    EXPECT_EQ(std::string(holder.sd_jwt.jws.signature, holder.sd_jwt.jws.signature_length), EXAMPLE_JWT.substr(EXAMPLE_JWT.size() - 86U));
    EXPECT_EQ(holder.sd_jwt.disclosures, holder.disclosures.data());
    EXPECT_EQ(holder.sd_jwt.disclosure_count, 0U);
    expect_not_checked(holder.sd_jwt);

    for (const twdiw_sd_jwt_disclosure_t& disclosure: holder.disclosures)
    {
      expect_empty(disclosure);
    }
  }
}

TEST(twdiw_sd_jwt_parse, splitsTheShortestCredentials)
{
  Credential bare("a.b.c");
  Credential one("a.b.c~d");
  Credential two("a.b.c~d~ef~");

  ASSERT_EQ(bare.parse(), TWDIW_SUCCESS);
  ASSERT_EQ(one.parse(), TWDIW_SUCCESS);
  ASSERT_EQ(two.parse(), TWDIW_SUCCESS);

  EXPECT_EQ(bare.sd_jwt.disclosure_count, 0U);
  EXPECT_EQ(bare.sd_jwt.jws.signature_length, 1U);
  ASSERT_EQ(one.sd_jwt.disclosure_count, 1U);
  EXPECT_EQ(one.sd_jwt.jws.signature_length, 1U);
  EXPECT_EQ(one.sd_jwt.disclosures[0].text, one.text.data() + 6U);
  EXPECT_EQ(one.sd_jwt.disclosures[0].text_length, 1U);
  ASSERT_EQ(two.sd_jwt.disclosure_count, 2U);
  EXPECT_EQ(two.sd_jwt.disclosures[0].text, two.text.data() + 6U);
  EXPECT_EQ(two.sd_jwt.disclosures[0].text_length, 1U);
  EXPECT_EQ(two.sd_jwt.disclosures[1].text, two.text.data() + 8U);
  EXPECT_EQ(two.sd_jwt.disclosures[1].text_length, 2U);
}

TEST(twdiw_sd_jwt_parse, acceptsOnlyTheBase64urlAlphabetInADisclosure)
{
  const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  for (size_t position: { 6U, 7U, 8U, 10U, 12U })
  {
    for (int value = 0; value < 256; ++value)
    {
      Credential holder("a.b.c~ddd~eee");

      holder.text[position] = static_cast<char>(value);

      fill(holder);

      if (value == '~')
      {
        continue;
      }

      if (alphabet.find(holder.text[position]) != std::string::npos)
      {
        EXPECT_EQ(holder.parse(), TWDIW_SUCCESS) << "value " << value << " at " << position;
        EXPECT_EQ(holder.sd_jwt.disclosure_count, 2U);
      }
      else
      {
        EXPECT_EQ(holder.parse(), TWDIW_ERROR_DECODING) << "value " << value << " at " << position;
        expect_empty(holder.sd_jwt);
      }
    }
  }
}

TEST(twdiw_sd_jwt_parse, rejectsAnEmptyPiece)
{
  for (const std::string& text: EMPTY_PIECES)
  {
    Credential holder(text);

    fill(holder);

    EXPECT_EQ(holder.parse(), TWDIW_ERROR_DECODING) << text;
    expect_empty(holder.sd_jwt);
  }
}

TEST(twdiw_sd_jwt_parse, rejectsATokenThatIsNotACompactJws)
{
  for (const std::string& text: WRONG_TOKENS)
  {
    Credential holder(text);

    fill(holder);

    EXPECT_EQ(holder.parse(), TWDIW_ERROR_DECODING) << text;
    expect_empty(holder.sd_jwt);
  }
}

TEST(twdiw_sd_jwt_parse, refusesAKeyBindingJwt)
{
  for (const std::string& text: KEY_BINDINGS)
  {
    Credential holder(text);

    fill(holder);

    EXPECT_EQ(holder.parse(), TWDIW_ERROR_UNSUPPORTED) << text;
    expect_empty(holder.sd_jwt);

    for (const twdiw_sd_jwt_disclosure_t& disclosure: holder.disclosures)
    {
      expect_empty(disclosure);
    }
  }
}

TEST(twdiw_sd_jwt_parse, refusesTheExampleFollowedByAKeyBindingJwt)
{
  EXPECT_EQ(parse(EXAMPLE_CREDENTIAL + "~" + EXAMPLE_JWT), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse(EXAMPLE_JWT + "~" + EXAMPLE_JWT), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_sd_jwt_parse, rejectsPeriodsThatDoNotMakeAKeyBindingJwtAtTheEnd)
{
  for (const std::string& text: WRONG_PERIODS)
  {
    Credential holder(text);

    fill(holder);

    EXPECT_EQ(holder.parse(), TWDIW_ERROR_DECODING) << text;
    expect_empty(holder.sd_jwt);
  }
}

TEST(twdiw_sd_jwt_parse, returnsErrorIfThereAreMoreDisclosuresThanCapacity)
{
  const std::string text = "a.b.c~d~e~f~";

  for (size_t capacity = 0U; capacity <= 4U; ++capacity)
  {
    Credential holder(text);

    fill(holder);

    const twdiw_error_t result = twdiw_sd_jwt_parse(text.data(), text.size(), holder.disclosures.data(), capacity, &holder.sd_jwt);

    if (capacity < 3U)
    {
      EXPECT_EQ(result, TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << capacity;
      expect_empty(holder.sd_jwt);

      for (size_t i = 0U; i < capacity; ++i)
      {
        expect_empty(holder.disclosures[i]);
      }
    }
    else
    {
      EXPECT_EQ(result, TWDIW_SUCCESS) << capacity;
      EXPECT_EQ(holder.sd_jwt.disclosure_count, 3U);
    }

    EXPECT_NE(holder.disclosures[capacity].text, nullptr);
  }
}

TEST(twdiw_sd_jwt_parse, doesNotNeedAnArrayForACredentialWithoutDisclosures)
{
  const std::string bare = "a.b.c~";
  const std::string one  = "a.b.c~d";
  twdiw_sd_jwt_t    sd_jwt;

  ASSERT_EQ(twdiw_sd_jwt_parse(bare.data(), bare.size(), nullptr, 0U, &sd_jwt), TWDIW_SUCCESS);
  EXPECT_EQ(sd_jwt.disclosures, nullptr);
  EXPECT_EQ(sd_jwt.disclosure_count, 0U);
  EXPECT_EQ(sd_jwt.jws.header, bare.data());

  EXPECT_EQ(twdiw_sd_jwt_parse(one.data(), one.size(), nullptr, 0U, &sd_jwt), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  expect_empty(sd_jwt);
}

TEST(twdiw_sd_jwt_parse, refusesAKeyBindingJwtBeforeCountingDisclosures)
{
  const std::string text = "a.b.c~d~e.f.g";
  Credential        holder(text);

  EXPECT_EQ(twdiw_sd_jwt_parse(text.data(), text.size(), holder.disclosures.data(), 1U, &holder.sd_jwt), TWDIW_ERROR_UNSUPPORTED);
}

TEST(twdiw_sd_jwt_parse, rejectsANullCharacterInsideTheCredential)
{
  EXPECT_EQ(parse(std::string("a.b.c~d\0", 8U)), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse(std::string("a.b.c~\0d", 8U)), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse(std::string("a.b.c\0~d", 8U)), TWDIW_ERROR_DECODING);
}

TEST(twdiw_sd_jwt_parse, doesNotReadPastTheGivenLength)
{
  const std::string text = "a.b.c~d~e~f.g.h";
  Credential        holder(text);

  ASSERT_EQ(twdiw_sd_jwt_parse(text.data(), 9U, holder.disclosures.data(), CAPACITY, &holder.sd_jwt), TWDIW_SUCCESS);
  EXPECT_EQ(holder.sd_jwt.disclosure_count, 2U);

  ASSERT_EQ(twdiw_sd_jwt_parse(text.data(), 8U, holder.disclosures.data(), CAPACITY, &holder.sd_jwt), TWDIW_SUCCESS);
  EXPECT_EQ(holder.sd_jwt.disclosure_count, 1U);

  ASSERT_EQ(twdiw_sd_jwt_parse(text.data(), 5U, holder.disclosures.data(), CAPACITY, &holder.sd_jwt), TWDIW_SUCCESS);
  EXPECT_EQ(holder.sd_jwt.disclosure_count, 0U);

  EXPECT_EQ(twdiw_sd_jwt_parse(text.data(), 4U, holder.disclosures.data(), CAPACITY, &holder.sd_jwt), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_sd_jwt_parse(text.data(), 0U, holder.disclosures.data(), CAPACITY, &holder.sd_jwt), TWDIW_ERROR_DECODING);
}

TEST(twdiw_sd_jwt_parse, returnsErrorIfGivenNull)
{
  const std::string text = "a.b.c~d";
  Credential        holder(text);

  EXPECT_EQ(twdiw_sd_jwt_parse(nullptr, text.size(), holder.disclosures.data(), CAPACITY, &holder.sd_jwt), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_sd_jwt_parse(text.data(), text.size(), nullptr, CAPACITY, &holder.sd_jwt), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_sd_jwt_parse(text.data(), text.size(), holder.disclosures.data(), CAPACITY, nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_sd_jwt_parse, clearsOutputsIfOtherInputIsNull)
{
  const std::string text = "a.b.c~d";
  Credential        holder(text);

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);
  ASSERT_EQ(holder.sd_jwt.disclosure_count, 1U);

  EXPECT_EQ(twdiw_sd_jwt_parse(nullptr, text.size(), holder.disclosures.data(), CAPACITY, &holder.sd_jwt), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(holder.sd_jwt.jws.header, nullptr);
  EXPECT_EQ(holder.sd_jwt.disclosures, nullptr);
  EXPECT_EQ(holder.sd_jwt.disclosure_count, 0U);
  EXPECT_EQ(holder.disclosures[0].text, nullptr);
  EXPECT_EQ(holder.disclosures[0].text_length, 0U);

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_sd_jwt_parse(nullptr, text.size(), holder.disclosures.data(), CAPACITY, nullptr), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(holder.disclosures[0].text, nullptr);
  EXPECT_EQ(holder.disclosures[0].text_length, 0U);
}

TEST(twdiw_sd_jwt_get_work_size, givesTheSizeTheExampleNeeds)
{
  Credential holder(EXAMPLE_CREDENTIAL);

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);

  const size_t payload_size = twdiw_base64url_get_decoded_length(holder.sd_jwt.jws.payload_length) + 1U;

  EXPECT_EQ(twdiw_sd_jwt_get_work_size(&holder.sd_jwt), payload_size + (2U * 51U) + (2U * 51U));
  EXPECT_LE(twdiw_sd_jwt_get_work_size(&holder.sd_jwt), TWDIW_SD_JWT_MAX_WORK_SIZE(holder.text.size()));
}

TEST(twdiw_sd_jwt_get_work_size, countsThePayloadAndTwiceEveryDisclosure)
{
  Credential bare("a.bbbb.c");
  Credential one("a.bbbb.c~dddd");
  Credential two("a.bbbb.c~dddd~ee~");

  ASSERT_EQ(bare.parse(), TWDIW_SUCCESS);
  ASSERT_EQ(one.parse(), TWDIW_SUCCESS);
  ASSERT_EQ(two.parse(), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_sd_jwt_get_work_size(&bare.sd_jwt), 4U);
  EXPECT_EQ(twdiw_sd_jwt_get_work_size(&one.sd_jwt), 4U + 8U);
  EXPECT_EQ(twdiw_sd_jwt_get_work_size(&two.sd_jwt), 4U + 8U + 4U);
}

TEST(twdiw_sd_jwt_get_work_size, staysUnderTheBoundForShortCredentials)
{
  for (const std::string& text: { "a.b.c", "a.b.c~", "a.b.c~d", "a.b.c~d~", "a.b.c~dd~ee~ff", "a.bb.c~dd", "a.bbb.c~ddd~", "a.bbbb.c~dddd~eeee", "a.b.c~d~d~d~d~d~d~d~d" })
  {
    Credential holder(text);

    ASSERT_EQ(holder.parse(), TWDIW_SUCCESS) << text;

    EXPECT_GT(twdiw_sd_jwt_get_work_size(&holder.sd_jwt), 0U) << text;
    EXPECT_LE(twdiw_sd_jwt_get_work_size(&holder.sd_jwt), TWDIW_SD_JWT_MAX_WORK_SIZE(holder.text.size())) << text;
  }
}

TEST(twdiw_sd_jwt_get_work_size, stopsAtTheLargestSizeInsteadOfWrappingAround)
{
  Credential holder("a.b.c~d~e");

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);

  holder.disclosures[0].text_length = SIZE_MAX;
  holder.disclosures[1].text_length = SIZE_MAX;

  EXPECT_EQ(twdiw_sd_jwt_get_work_size(&holder.sd_jwt), SIZE_MAX);

  holder.work.resize(64U);

  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, holder.work.data(), holder.work.size(), holder.tokens.data(), holder.tokens.size()), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
}

TEST(twdiw_sd_jwt_get_work_size, returnsZeroIfViewWasNotParsed)
{
  Credential     holder("a.b.c~d~e");
  twdiw_sd_jwt_t empty = {};

  EXPECT_EQ(twdiw_sd_jwt_get_work_size(&empty), 0U);
  EXPECT_EQ(twdiw_sd_jwt_get_work_size(&holder.sd_jwt), 0U);
  EXPECT_EQ(twdiw_sd_jwt_get_work_size(nullptr), 0U);

  EXPECT_EQ(parse("a.b~d"), TWDIW_ERROR_DECODING);
  EXPECT_EQ(holder.parse(), TWDIW_SUCCESS);
  EXPECT_NE(twdiw_sd_jwt_get_work_size(&holder.sd_jwt), 0U);
}

TEST(twdiw_sd_jwt_check_disclosures, acceptsTheExampleOfTheFormatDocument)
{
  Credential holder(EXAMPLE_CREDENTIAL);

  ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS);

  const twdiw_sd_jwt_t& sd_jwt = holder.sd_jwt;

  EXPECT_TRUE(sd_jwt.is_checked);
  ASSERT_EQ(sd_jwt.disclosure_count, 2U);

  EXPECT_EQ(name_of(sd_jwt.disclosures[0].claim), "name");
  EXPECT_EQ(sd_jwt.disclosures[0].claim.name[4], '\0');
  EXPECT_EQ(raw_name_of(sd_jwt.disclosures[0].claim), "name");
  EXPECT_EQ(value_of(sd_jwt.disclosures[0].claim), "\"Example Holder\"");
  EXPECT_EQ(std::string(sd_jwt.disclosures[0].text, sd_jwt.disclosures[0].text_length), EXAMPLE_NAME_DISCLOSURE);

  EXPECT_EQ(name_of(sd_jwt.disclosures[1].claim), "memberId");
  EXPECT_EQ(sd_jwt.disclosures[1].claim.name[8], '\0');
  EXPECT_EQ(raw_name_of(sd_jwt.disclosures[1].claim), "memberId");
  EXPECT_EQ(value_of(sd_jwt.disclosures[1].claim), "\"A000000001\"");

  EXPECT_EQ(sd_jwt.payload.text, holder.work.data());
  EXPECT_EQ(sd_jwt.payload.length, twdiw_base64url_get_decoded_length(sd_jwt.jws.payload_length));
  EXPECT_EQ(sd_jwt.payload.tokens, holder.tokens.data());
  EXPECT_EQ(sd_jwt.payload.count, EXAMPLE_PAYLOAD_VALUES);

  size_t nonce = 0U;

  ASSERT_EQ(twdiw_json_object_get(&sd_jwt.payload, 0U, "nonce", 5U, &nonce), TWDIW_SUCCESS);
  EXPECT_TRUE(twdiw_json_string_equals(&sd_jwt.payload, nonce, "A1B2C3D4", 8U));
}

TEST(twdiw_sd_jwt_check_disclosures, acceptsTheExampleAsPresentedWithOneDisclosure)
{
  Credential name(EXAMPLE_JWT + "~" + EXAMPLE_NAME_DISCLOSURE + "~");
  Credential member_id(EXAMPLE_JWT + "~" + EXAMPLE_MEMBER_ID_DISCLOSURE + "~");

  ASSERT_EQ(name.parse_and_check(), TWDIW_SUCCESS);
  ASSERT_EQ(member_id.parse_and_check(), TWDIW_SUCCESS);

  ASSERT_EQ(name.sd_jwt.disclosure_count, 1U);
  EXPECT_EQ(name_of(name.sd_jwt.disclosures[0].claim), "name");
  EXPECT_EQ(value_of(name.sd_jwt.disclosures[0].claim), "\"Example Holder\"");
  ASSERT_EQ(member_id.sd_jwt.disclosure_count, 1U);
  EXPECT_EQ(name_of(member_id.sd_jwt.disclosures[0].claim), "memberId");
  EXPECT_EQ(value_of(member_id.sd_jwt.disclosures[0].claim), "\"A000000001\"");
}

TEST(twdiw_sd_jwt_check_disclosures, acceptsTheExampleWithItsDisclosuresInAnyOrder)
{
  EXPECT_EQ(parse_and_check(EXAMPLE_JWT + "~" + EXAMPLE_MEMBER_ID_DISCLOSURE + "~" + EXAMPLE_NAME_DISCLOSURE + "~"), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(EXAMPLE_JWT + "~" + EXAMPLE_NAME_DISCLOSURE + "~" + EXAMPLE_MEMBER_ID_DISCLOSURE + "~"), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, acceptsTheExampleWithoutDisclosures)
{
  for (const std::string& ending: { "", "~" })
  {
    Credential holder(EXAMPLE_JWT + ending);

    ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS) << ending;

    EXPECT_TRUE(holder.sd_jwt.is_checked);
    EXPECT_EQ(holder.sd_jwt.disclosure_count, 0U);
    EXPECT_EQ(holder.sd_jwt.payload.count, EXAMPLE_PAYLOAD_VALUES);
  }
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsTheExampleIfAnyCharacterOfADisclosureChanges)
{
  const size_t first = EXAMPLE_JWT.size() + 1U;

  for (size_t position = first; position < EXAMPLE_CREDENTIAL.size(); ++position)
  {
    if (EXAMPLE_CREDENTIAL[position] == '~')
    {
      continue;
    }

    for (const char replacement: { 'A', 'B', '_' })
    {
      Credential holder(EXAMPLE_CREDENTIAL);

      if (holder.text[position] == replacement)
      {
        continue;
      }

      holder.text[position] = replacement;

      const twdiw_error_t result = holder.parse_and_check();

      EXPECT_TRUE((result == TWDIW_ERROR_ELEMENT_NOT_FOUND) || (result == TWDIW_ERROR_DECODING)) << position << " " << replacement << " " << result;
      expect_not_checked(holder.sd_jwt);
    }
  }
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsADisclosureThatDiffersFromTheSignedOneByOneCharacter)
{
  const std::string signed_disclosure = encode("[\"c2FsdA\",\"name\",\"Example Holder\"]");
  const std::string other_disclosure  = encode("[\"c2FsdA\",\"name\",\"Example Holden\"]");
  const std::string payload           = payload_around("{" + digests_member({ signed_disclosure }) + "}");

  EXPECT_EQ(parse_and_check(serialize(payload, { signed_disclosure })), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload, { other_disclosure })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsADisclosureWhoseSignedDigestDiffersByOneCharacter)
{
  const std::string disclosure = encode("[\"c2FsdA\",\"name\",\"Example Holder\"]");
  const std::string digest     = digest_of(disclosure);

  for (size_t position = 0U; position < digest.size(); ++position)
  {
    std::string other = digest;

    other[position] = (other[position] == 'A') ? 'B' : 'A';

    EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + other + "\"]}"), { disclosure })), TWDIW_ERROR_ELEMENT_NOT_FOUND) << position;
  }

  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + digest + "\"]}"), { disclosure })), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + digest + "A\"]}"), { disclosure })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + digest.substr(1U) + "\"]}"), { disclosure })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + digest + "=\"]}"), { disclosure })), TWDIW_ERROR_DECODING);
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsADigestOutsideTheBase64urlAlphabet)
{
  const std::string disclosure = encode("[\"c2FsdA\",\"name\",\"Example Holder\"]");
  const std::string digest     = digest_of(disclosure);
  const std::string others[]   = { "+", "/", "=", ".", " ", "~", "\\u0000" };

  ASSERT_EQ(digest.size(), 43U);

  for (const std::string& other: others)
  {
    for (const size_t position: { static_cast<size_t>(0U), static_cast<size_t>(21U), static_cast<size_t>(42U) })
    {
      const std::string wrong = digest.substr(0U, position) + other + digest.substr(position + 1U);

      EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + wrong + "\"]}"), {})), TWDIW_ERROR_DECODING) << other << " at " << position;
      EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + digest + "\",\"" + wrong + "\"]}"), { disclosure })), TWDIW_ERROR_DECODING) << other << " at " << position;
    }
  }

  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + digest + "\"]}"), { disclosure })), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, usesTheDigestOfTheExampleInTheFormatDocument)
{
  EXPECT_EQ(digest_of(EXAMPLE_NAME_DISCLOSURE), EXAMPLE_NAME_DIGEST);

  const std::string payload = payload_around("{\"_sd\":[\"" + EXAMPLE_NAME_DIGEST + "\"]}");

  EXPECT_EQ(parse_and_check(serialize(payload, { EXAMPLE_NAME_DISCLOSURE })), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload, { EXAMPLE_MEMBER_ID_DISCLOSURE })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
}

TEST(twdiw_sd_jwt_check_disclosures, givesTheClaimsOfSeveralDisclosures)
{
  const std::vector<std::string> disclosures = {
    "[\"c2FsdDE\",\"name\",\"\\u738b\\u5c0f\\u660e\"]",
    "[\"c2FsdDI\",\"age\",42]",
    "[\"c2FsdDM\",\"adult\",true]",
    "[\"c2FsdDQ\",\"nickname\",null]",
    "[ \"c2FsdDU\" , \"address\" , { \"city\" : \"Taipei\", \"zip\" : [ 1, 0, 0 ] } ]",
    "[\"c2FsdDY\",\"roles\",[\"a\",{\"b\":[]},-1.5e3]]",
    "[\"\",\"\",\"\"]"
  };

  const std::vector<std::string> names  = { "name", "age", "adult", "nickname", "address", "roles", "" };
  const std::vector<std::string> values = { "\"\\u738b\\u5c0f\\u660e\"", "42", "true", "null", "{ \"city\" : \"Taipei\", \"zip\" : [ 1, 0, 0 ] }", "[\"a\",{\"b\":[]},-1.5e3]", "\"\"" };

  Credential holder(build(disclosures));

  ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS);
  ASSERT_EQ(holder.sd_jwt.disclosure_count, disclosures.size());

  for (size_t i = 0U; i < disclosures.size(); ++i)
  {
    const twdiw_sd_jwt_claim_t& claim = holder.sd_jwt.disclosures[i].claim;

    EXPECT_EQ(name_of(claim), names[i]);
    EXPECT_EQ(claim.name[claim.name_length], '\0');
    EXPECT_EQ(raw_name_of(claim), names[i]);
    EXPECT_EQ(value_of(claim), values[i]);
    EXPECT_GE(claim.name, holder.work.data());
    EXPECT_LE(claim.name + claim.name_length + 1U, holder.work.data() + holder.work.size());
    EXPECT_GE(claim.value, holder.work.data());
    EXPECT_LE(claim.value + claim.value_length, holder.work.data() + holder.work.size());
  }
}

TEST(twdiw_sd_jwt_check_disclosures, decodesTheEscapeSequencesOfAClaimName)
{
  Credential holder(build({ "[\"salt\",\"na\\u006de\",1]", "[\"salt\",\"a\\\"\\\\\\n\\u0000b\",2]", "[\"salt\",\"\\u59d3\\u540d\",3]", "[\"salt\",\"\xe5\xa7\x93\",4]" }));

  ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS);

  EXPECT_EQ(name_of(holder.sd_jwt.disclosures[0].claim), "name");
  EXPECT_EQ(raw_name_of(holder.sd_jwt.disclosures[0].claim), "na\\u006de");
  EXPECT_EQ(name_of(holder.sd_jwt.disclosures[1].claim), std::string("a\"\\\n\0b", 6U));
  EXPECT_EQ(holder.sd_jwt.disclosures[1].claim.name[6], '\0');
  EXPECT_EQ(raw_name_of(holder.sd_jwt.disclosures[1].claim), "a\\\"\\\\\\n\\u0000b");
  EXPECT_EQ(name_of(holder.sd_jwt.disclosures[2].claim), "\xe5\xa7\x93\xe5\x90\x8d");
  EXPECT_EQ(name_of(holder.sd_jwt.disclosures[3].claim), "\xe5\xa7\x93");
  EXPECT_EQ(raw_name_of(holder.sd_jwt.disclosures[3].claim), "\xe5\xa7\x93");
}

TEST(twdiw_sd_jwt_check_disclosures, acceptsDigestsThatNoDisclosureMatches)
{
  const std::string first   = encode("[\"salt\",\"first\",1]");
  const std::string second  = encode("[\"salt\",\"second\",2]");
  const std::string third   = encode("[\"salt\",\"third\",3]");
  const std::string payload = payload_around("{" + digests_member({ first, second, third }) + "}");

  EXPECT_EQ(parse_and_check(serialize(payload, {})), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload, { second })), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload, { third, first })), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload, { third, second, first }, "")), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, acceptsASubjectWithoutAlgorithmOrDigests)
{
  const std::string disclosure = encode("[\"salt\",\"name\",1]");

  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ disclosure }) + "}"), { disclosure })), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd_alg\":\"sha-256\"}"), {})), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[]}"), {})), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{}"), {})), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"id\":\"did:key:z\"}"), {}, "")), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(build_from_payload("{\"vc\":{\"credentialSubject\":{}}}")), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(build_from_payload(" { \"vc\" : { \"credentialSubject\" : { \"_sd\" : [ ] , \"_sd_alg\" : \"sha-\\u0032\\u0035\\u0036\" } } } ")), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, acceptsClaimsInClearNextToDisclosedOnes)
{
  Credential holder(build({ "[\"salt\",\"name\",\"A\"]" }, ",\"id\":\"did:key:z\",\"Name\":1,\"nam\":2,\"names\":3"));

  ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS);
  EXPECT_EQ(name_of(holder.sd_jwt.disclosures[0].claim), "name");
}

TEST(twdiw_sd_jwt_check_disclosures, readsTheDigestsOfTheSubjectOnly)
{
  const std::string disclosure = encode("[\"salt\",\"name\",1]");
  const std::string digests    = digests_member({ disclosure });

  EXPECT_EQ(parse_and_check(serialize("{\"vc\":{\"credentialSubject\":{}," + digests + "}}", { disclosure })), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_check(serialize("{\"vc\":{\"credentialSubject\":{\"a\":{" + digests + "}}}}", { disclosure })), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_check(serialize("{\"vc\":{\"credentialSubject\":{}},\"cnf\":{" + digests + "}}", { disclosure })), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_check(serialize("{\"vc\":{\"credentialSubject\":{\"_sd\":[]}},\"credentialSubject\":{" + digests + "}}", { disclosure })), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_check(serialize("{\"vc\":{\"credentialSubject\":{\"_sd\":[]},\"digests\":[\"" + digest_of(disclosure) + "\"]}}", { disclosure })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(parse_and_check(serialize("{\"vc\":{\"credentialSubject\":{" + digests + "}}}", { disclosure })), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, refusesSelectiveDisclosureAnywhereButInTheDigestsOfTheSubject)
{
  for (const std::string& payload: NESTED_PAYLOADS)
  {
    Credential holder(build_from_payload(payload));

    EXPECT_EQ(holder.parse_and_check(), TWDIW_ERROR_UNSUPPORTED) << payload;
    expect_not_checked(holder.sd_jwt);
  }

  EXPECT_EQ(parse_and_check(build_from_payload("{\"vc\":{\"credentialSubject\":{\"a\":{\"_sd\":[],\"_sd\":[]}}}}")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build_from_payload("{\"vc\":{\"credentialSubject\":{}},\"cnf\":{\"...\":1,\"a\":2,\"...\":3}}")), TWDIW_ERROR_DECODING);
}

TEST(twdiw_sd_jwt_check_disclosures, refusesAClearClaimWithDisclosuresOfItsOwnEvenIfTheDigestsMatch)
{
  const std::string disclosure = encode("[\"salt\",\"name\",1]");
  const std::string nested     = encode("[\"salt\",\"city\",\"Taipei\"]");
  const std::string digests    = digests_member({ disclosure });

  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests + ",\"address\":{" + digests_member({ nested }) + "}}"), { disclosure })), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests + ",\"roles\":[{\"...\":\"" + digest_of(nested) + "\"}]}"), { disclosure })), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests + ",\"address\":{\"city\":\"Taipei\"},\"roles\":[{\"name\":\"a\"}]}"), { disclosure })), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, acceptsAPayloadThatOnlyMentionsReservedNames)
{
  for (const std::string& payload: HARMLESS_PAYLOADS)
  {
    EXPECT_EQ(parse_and_check(build_from_payload(payload)), TWDIW_SUCCESS) << payload;
  }
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsADisclosureThePayloadDoesNotReference)
{
  const std::string signed_disclosure = encode("[\"salt\",\"name\",1]");
  const std::string other_disclosure  = encode("[\"salt\",\"other\",1]");
  const std::string payload           = payload_around("{" + digests_member({ signed_disclosure }) + "}");

  EXPECT_EQ(parse_and_check(serialize(payload, { other_disclosure })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(parse_and_check(serialize(payload, { signed_disclosure, other_disclosure })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(parse_and_check(serialize(payload, { other_disclosure, signed_disclosure })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[]}"), { signed_disclosure })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{}"), { signed_disclosure })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd_alg\":\"sha-256\"}"), { signed_disclosure })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsADisclosureThatIsRepeated)
{
  const std::string first   = encode("[\"salt\",\"first\",1]");
  const std::string second  = encode("[\"salt\",\"second\",2]");
  const std::string payload = payload_around("{" + digests_member({ first, second }) + "}");

  EXPECT_EQ(parse_and_check(serialize(payload, { first, first })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload, { first, second, first })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload, { second, first, first }, "")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload, { first, second })), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsADigestThatAppearsMoreThanOnce)
{
  const std::string first  = encode("[\"salt\",\"first\",1]");
  const std::string second = encode("[\"salt\",\"second\",2]");
  const std::string third  = encode("[\"salt\",\"third\",3]");

  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ first, first }) + "}"), { first })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ first, second, first }) + "}"), { second, first })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ first, first, first }) + "}"), { first })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ first, second, third }) + "}"), { second, first })), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsADigestThatAppearsMoreThanOnceEvenIfItIsNotDisclosed)
{
  const std::string first  = encode("[\"salt\",\"first\",1]");
  const std::string second = encode("[\"salt\",\"second\",2]");
  const std::string third  = encode("[\"salt\",\"third\",3]");

  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ first, first }) + "}"), {})), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ first, second, first }) + "}"), { second })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ second, first, first }) + "}"), { second })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ first, second, third, second }) + "}"), { first, third })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests_member({ first, second, third }) + "}"), { second })), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, comparesDigestsAfterDecodingTheirEscapeSequences)
{
  const std::string disclosure = encode("[\"salt\",\"name\",1]");
  const std::string digest     = digest_of(disclosure);
  const std::string escaped    = "\\u00" + std::string(1U, "0123456789abcdef"[static_cast<unsigned char>(digest[0]) >> 4U]) + std::string(1U, "0123456789abcdef"[static_cast<unsigned char>(digest[0]) & 15U]) + digest.substr(1U);

  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + escaped + "\"]}"), { disclosure })), TWDIW_SUCCESS);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + escaped + "\",\"" + digest + "\"]}"), { disclosure })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd\":[\"" + escaped + "\",\"" + escaped + "\"]}"), {})), TWDIW_ERROR_DECODING);
}

TEST(twdiw_sd_jwt_check_disclosures, refusesSelectiveDisclosureOutsideTheSubjectAndOtherAlgorithms)
{
  for (const std::string& payload: UNSUPPORTED_PAYLOADS)
  {
    Credential holder(build_from_payload(payload));

    EXPECT_EQ(holder.parse_and_check(), TWDIW_ERROR_UNSUPPORTED) << payload;
    expect_not_checked(holder.sd_jwt);
  }
}

TEST(twdiw_sd_jwt_check_disclosures, refusesAnotherAlgorithmEvenIfTheDigestsMatch)
{
  const std::string disclosure = encode("[\"salt\",\"name\",1]");
  const std::string digests    = digests_member({ disclosure });

  EXPECT_EQ(parse_and_check(serialize(payload_around("{" + digests + ",\"_sd_alg\":\"sha-384\"}"), { disclosure })), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd_alg\":\"sha3-256\"," + digests + "}"), { disclosure })), TWDIW_ERROR_UNSUPPORTED);
  EXPECT_EQ(parse_and_check(serialize(payload_around("{\"_sd_alg\":\"sha-256\"," + digests + "}"), { disclosure })), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsAPayloadThatIsNotLaidOutLikeAWalletCredential)
{
  for (const std::string& payload: WRONG_LAYOUTS)
  {
    Credential holder(build_from_payload(payload));

    EXPECT_EQ(holder.parse_and_check(), TWDIW_ERROR_DECODING) << payload;
    expect_not_checked(holder.sd_jwt);
  }
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsAPayloadThatIsNotJson)
{
  for (const std::string& payload: WRONG_PAYLOADS)
  {
    if (payload.empty())
    {
      continue;
    }

    Credential holder(build_from_payload(payload));

    EXPECT_EQ(holder.parse_and_check(), TWDIW_ERROR_DECODING) << payload;
    expect_not_checked(holder.sd_jwt);
  }
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsAPayloadThatIsNotBase64url)
{
  EXPECT_EQ(parse_and_check(HEADER + ".e." + SIGNATURE), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(HEADER + ".e30ab." + SIGNATURE + "~"), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(HEADER + ".e31." + SIGNATURE + "~"), TWDIW_ERROR_DECODING);
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsADisclosureThatIsNotBase64url)
{
  const std::string payload = payload_around("{\"_sd\":[]}");

  EXPECT_EQ(parse_and_check(serialize(payload, { "W" })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload, { "WyJhI" })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload, { "WyJhIiwiYiIsMV1" })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(serialize(payload, { "WyJhIiwiYiIsMV0" })), TWDIW_ERROR_ELEMENT_NOT_FOUND);
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsADisclosureThatIsNotASaltANameAndAValue)
{
  for (const std::string& disclosure: WRONG_DISCLOSURES)
  {
    if (disclosure.empty())
    {
      continue;
    }

    Credential holder(build({ disclosure }));

    EXPECT_EQ(holder.parse_and_check(), TWDIW_ERROR_DECODING) << disclosure;
    expect_not_checked(holder.sd_jwt);
  }
}

TEST(twdiw_sd_jwt_check_disclosures, refusesTheDisclosureOfAnArrayElement)
{
  for (const std::string& disclosure: ELEMENT_DISCLOSURES)
  {
    Credential holder(build({ disclosure }));

    EXPECT_EQ(holder.parse_and_check(), TWDIW_ERROR_UNSUPPORTED) << disclosure;
    expect_not_checked(holder.sd_jwt);
  }
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsAReservedClaimName)
{
  for (const std::string& disclosure: RESERVED_NAMES)
  {
    Credential holder(build({ disclosure }));

    EXPECT_EQ(holder.parse_and_check(), TWDIW_ERROR_DECODING) << disclosure;
    expect_not_checked(holder.sd_jwt);
  }

  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"_sd_\",1]", "[\"salt\",\"sd\",1]", "[\"salt\",\"..\",1]", "[\"salt\",\"....\",1]", "[\"salt\",\"_SD\",1]", "[\"salt\",\"_sd_al\",1]" })), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, refusesAValueWithDisclosuresOfItsOwn)
{
  for (const std::string& disclosure: NESTED_DISCLOSURES)
  {
    Credential holder(build({ disclosure }));

    EXPECT_EQ(holder.parse_and_check(), TWDIW_ERROR_UNSUPPORTED) << disclosure;
    expect_not_checked(holder.sd_jwt);
  }

  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"name\",{\"_sd\":[],\"_sd\":[]}]" })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"name\",[{\"...\":1,\"a\":2,\"...\":3}]]" })), TWDIW_ERROR_DECODING);
}

TEST(twdiw_sd_jwt_check_disclosures, acceptsAValueThatOnlyMentionsReservedNames)
{
  for (const std::string& disclosure: HARMLESS_VALUES)
  {
    EXPECT_EQ(parse_and_check(build({ disclosure })), TWDIW_SUCCESS) << disclosure;
  }
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsAClaimNameTheSubjectAlreadyHolds)
{
  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"name\",\"A\"]" }, ",\"name\":\"B\"")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"name\",\"A\"]" }, ",\"id\":1,\"n\\u0061me\":\"B\"")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"n\\u0061me\",\"A\"]" }, ",\"name\":null")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"name\",\"A\"]" }, ",\"name\":1,\"name\":2")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"id\",\"A\"]", "[\"salt\",\"name\",\"A\"]" }, ",\"name\":\"B\"")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"\",\"A\"]" }, ",\"\":\"B\"")), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt\",\"name\",\"A\"]" }, ",\"other\":{\"name\":\"B\"}")), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, rejectsTwoDisclosuresWithTheSameClaimName)
{
  EXPECT_EQ(parse_and_check(build({ "[\"salt1\",\"name\",\"A\"]", "[\"salt2\",\"name\",\"B\"]" })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt1\",\"name\",\"A\"]", "[\"salt2\",\"name\",\"A\"]" })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt1\",\"name\",\"A\"]", "[\"salt2\",\"id\",1]", "[\"salt3\",\"na\\u006de\",\"B\"]" })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt1\",\"\",\"A\"]", "[\"salt2\",\"\",\"B\"]" })), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse_and_check(build({ "[\"salt1\",\"name\",\"A\"]", "[\"salt2\",\"Name\",\"A\"]", "[\"salt3\",\"nam\",\"A\"]", "[\"salt4\",\"names\",\"A\"]" })), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, leavesNoClaimsBehindWhenALaterDisclosureFails)
{
  Credential holder(build({ "[\"salt\",\"first\",1]", "[\"salt\",\"second\",2]", "[\"salt\",\"third\",3,4]" }));

  EXPECT_EQ(holder.parse_and_check(), TWDIW_ERROR_DECODING);
  expect_not_checked(holder.sd_jwt);
  EXPECT_EQ(holder.sd_jwt.disclosure_count, 3U);
  EXPECT_NE(holder.sd_jwt.disclosures[0].text, nullptr);
  EXPECT_NE(holder.sd_jwt.jws.header, nullptr);
}

TEST(twdiw_sd_jwt_check_disclosures, takesBackAnEarlierResultWhenItFails)
{
  Credential holder(build({ "[\"salt\",\"first\",1]", "[\"salt\",\"second\",2]" }));

  ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS);
  EXPECT_TRUE(holder.sd_jwt.is_checked);

  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, holder.work.data(), holder.work.size() - 1U, holder.tokens.data(), holder.tokens.size()), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  expect_not_checked(holder.sd_jwt);

  ASSERT_EQ(holder.check(), TWDIW_SUCCESS);
  EXPECT_TRUE(holder.sd_jwt.is_checked);
  EXPECT_EQ(name_of(holder.sd_jwt.disclosures[1].claim), "second");
}

TEST(twdiw_sd_jwt_check_disclosures, returnsErrorIfWorkBufferIsTooSmall)
{
  Credential holder(EXAMPLE_CREDENTIAL);

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);

  const size_t needed = twdiw_sd_jwt_get_work_size(&holder.sd_jwt);

  for (const size_t size: { static_cast<size_t>(0U), static_cast<size_t>(1U), needed / 2U, needed - 1U })
  {
    std::vector<char> work(size + 1U, 'x');

    EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, work.data(), size, holder.tokens.data(), holder.tokens.size()), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << size;
    EXPECT_EQ(work[size], 'x');
    expect_not_checked(holder.sd_jwt);
  }

  std::vector<char> work(needed, 'x');

  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, work.data(), needed, holder.tokens.data(), holder.tokens.size()), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, returnsErrorIfThereAreTooFewTokens)
{
  Credential holder(EXAMPLE_CREDENTIAL);

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);

  const size_t needed = EXAMPLE_PAYLOAD_VALUES + DISCLOSURE_VALUES;

  holder.work.resize(twdiw_sd_jwt_get_work_size(&holder.sd_jwt));

  for (size_t count = 0U; count < needed; ++count)
  {
    std::vector<twdiw_json_token_t> tokens(count + 1U);

    EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, holder.work.data(), holder.work.size(), tokens.data(), count), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << count;
    expect_not_checked(holder.sd_jwt);
  }

  std::vector<twdiw_json_token_t> tokens(needed);

  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, holder.work.data(), holder.work.size(), tokens.data(), needed), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, needsOnlyThePayloadTokensWithoutDisclosures)
{
  Credential holder(EXAMPLE_JWT + "~");

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);

  holder.work.resize(twdiw_sd_jwt_get_work_size(&holder.sd_jwt));

  std::vector<twdiw_json_token_t> tokens(EXAMPLE_PAYLOAD_VALUES);

  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, holder.work.data(), holder.work.size(), tokens.data(), EXAMPLE_PAYLOAD_VALUES - 1U), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, holder.work.data(), holder.work.size(), tokens.data(), EXAMPLE_PAYLOAD_VALUES), TWDIW_SUCCESS);
}

TEST(twdiw_sd_jwt_check_disclosures, fitsACredentialOfThirtyClaimsInTheSizesTheHeaderSuggests)
{
  std::vector<std::string> disclosures;

  for (size_t i = 0U; i < 30U; ++i)
  {
    disclosures.push_back("[\"OXO3IPXNqiuEjMJvOv1Xyw\",\"claim" + std::to_string(i) + "\",\"value " + std::to_string(i) + "\"]");
  }

  const std::string                      text = build(disclosures);
  std::vector<twdiw_sd_jwt_disclosure_t> views(30U);
  std::vector<twdiw_json_token_t>        tokens(128U);
  std::vector<char>                      work(TWDIW_SD_JWT_MAX_WORK_SIZE(text.size()));
  twdiw_sd_jwt_t                         sd_jwt;

  ASSERT_EQ(twdiw_sd_jwt_parse(text.data(), text.size(), views.data(), views.size(), &sd_jwt), TWDIW_SUCCESS);
  ASSERT_LE(twdiw_sd_jwt_get_work_size(&sd_jwt), work.size());
  ASSERT_EQ(twdiw_sd_jwt_check_disclosures(&sd_jwt, work.data(), work.size(), tokens.data(), tokens.size()), TWDIW_SUCCESS);

  EXPECT_EQ(sd_jwt.disclosure_count, 30U);
  EXPECT_EQ(name_of(sd_jwt.disclosures[29].claim), "claim29");
  EXPECT_EQ(value_of(sd_jwt.disclosures[29].claim), "\"value 29\"");
}

TEST(twdiw_sd_jwt_check_disclosures, returnsErrorIfViewWasNotParsed)
{
  Credential valid(EXAMPLE_CREDENTIAL);

  ASSERT_EQ(valid.parse(), TWDIW_SUCCESS);

  valid.work.resize(twdiw_sd_jwt_get_work_size(&valid.sd_jwt));

  std::vector<twdiw_sd_jwt_t> views(9U, valid.sd_jwt);

  std::vector<twdiw_sd_jwt_disclosure_t> no_text(valid.disclosures);
  std::vector<twdiw_sd_jwt_disclosure_t> no_length(valid.disclosures);

  no_text[1].text          = nullptr;
  no_length[0].text_length = 0U;

  views[0]                          = twdiw_sd_jwt_t {};
  views[1].jws.header               = nullptr;
  views[2].jws.payload              = nullptr;
  views[3].jws.signature            = nullptr;
  views[4].disclosures              = nullptr;
  views[5].disclosures              = no_text.data();
  views[6].disclosures              = no_length.data();
  views[7].jws.payload_length       = 0U;
  views[8].jws.signing_input_length += 1U;

  for (size_t i = 0U; i < views.size(); ++i)
  {
    views[i].is_checked = true;

    EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&views[i], valid.work.data(), valid.work.size(), valid.tokens.data(), valid.tokens.size()), TWDIW_ERROR_INVALID_ARGUMENT) << i;
    EXPECT_FALSE(views[i].is_checked) << i;
    EXPECT_EQ(views[i].payload.tokens, nullptr) << i;
  }

  for (size_t i = 0U; i < 7U; ++i)
  {
    EXPECT_EQ(twdiw_sd_jwt_get_work_size(&views[i]), 0U) << i;
  }
}

TEST(twdiw_sd_jwt_check_disclosures, returnsErrorIfGivenNull)
{
  Credential holder(EXAMPLE_CREDENTIAL);

  ASSERT_EQ(holder.parse(), TWDIW_SUCCESS);

  holder.work.resize(twdiw_sd_jwt_get_work_size(&holder.sd_jwt));

  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(nullptr, holder.work.data(), holder.work.size(), holder.tokens.data(), holder.tokens.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, nullptr, holder.work.size(), holder.tokens.data(), holder.tokens.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, holder.work.data(), holder.work.size(), nullptr, holder.tokens.size()), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_sd_jwt_check_disclosures, leavesTheViewUncheckedIfWorkOrTokensIsNull)
{
  Credential           holder(EXAMPLE_CREDENTIAL);
  twdiw_sd_jwt_claim_t claim = {};

  ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS);
  ASSERT_TRUE(holder.sd_jwt.is_checked);

  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, nullptr, holder.work.size(), holder.tokens.data(), holder.tokens.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_FALSE(holder.sd_jwt.is_checked);
  EXPECT_EQ(holder.sd_jwt.payload.count, 0U);
  EXPECT_EQ(twdiw_sd_jwt_get_claim(&holder.sd_jwt, 0U, &claim), TWDIW_ERROR_INVALID_ARGUMENT);

  ASSERT_EQ(holder.check(), TWDIW_SUCCESS);
  ASSERT_TRUE(holder.sd_jwt.is_checked);

  EXPECT_EQ(twdiw_sd_jwt_check_disclosures(&holder.sd_jwt, holder.work.data(), holder.work.size(), nullptr, holder.tokens.size()), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_FALSE(holder.sd_jwt.is_checked);
  EXPECT_EQ(holder.sd_jwt.payload.count, 0U);
  EXPECT_EQ(twdiw_sd_jwt_get_claim(&holder.sd_jwt, 0U, &claim), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_sd_jwt_get_claim, givesEveryClaimOfTheExample)
{
  Credential holder(EXAMPLE_CREDENTIAL);

  ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS);

  const std::vector<std::string> names  = { "name", "memberId" };
  const std::vector<std::string> values = { "\"Example Holder\"", "\"A000000001\"" };

  for (size_t i = 0U; i < holder.sd_jwt.disclosure_count; ++i)
  {
    twdiw_sd_jwt_claim_t claim = {};

    ASSERT_EQ(twdiw_sd_jwt_get_claim(&holder.sd_jwt, i, &claim), TWDIW_SUCCESS);

    EXPECT_EQ(name_of(claim), names[i]);
    EXPECT_EQ(raw_name_of(claim), names[i]);
    EXPECT_EQ(value_of(claim), values[i]);
    EXPECT_EQ(claim.name, holder.sd_jwt.disclosures[i].claim.name);
    EXPECT_EQ(claim.value, holder.sd_jwt.disclosures[i].claim.value);
  }
}

TEST(twdiw_sd_jwt_get_claim, returnsErrorIfThereIsNoDisclosureAtThePosition)
{
  static const char    text[] = "x";
  Credential           holder(EXAMPLE_CREDENTIAL);
  Credential           bare(EXAMPLE_JWT);
  twdiw_sd_jwt_claim_t claim = { text, 9U, text, 9U, text, 9U };

  ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS);
  ASSERT_EQ(bare.parse_and_check(), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_sd_jwt_get_claim(&holder.sd_jwt, 2U, &claim), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  expect_empty(claim);
  EXPECT_EQ(twdiw_sd_jwt_get_claim(&holder.sd_jwt, SIZE_MAX, &claim), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(twdiw_sd_jwt_get_claim(&bare.sd_jwt, 0U, &claim), TWDIW_ERROR_ELEMENT_NOT_FOUND);
}

TEST(twdiw_sd_jwt_get_claim, returnsErrorIfCredentialWasNotChecked)
{
  static const char    text[] = "x";
  Credential           parsed(EXAMPLE_CREDENTIAL);
  Credential           rejected(EXAMPLE_CREDENTIAL + "~" + EXAMPLE_NAME_DISCLOSURE);
  twdiw_sd_jwt_t       empty = {};
  twdiw_sd_jwt_claim_t claim = { text, 9U, text, 9U, text, 9U };

  ASSERT_EQ(parsed.parse(), TWDIW_SUCCESS);
  EXPECT_EQ(rejected.parse_and_check(), TWDIW_ERROR_DECODING);

  EXPECT_EQ(twdiw_sd_jwt_get_claim(&parsed.sd_jwt, 0U, &claim), TWDIW_ERROR_INVALID_ARGUMENT);
  expect_empty(claim);
  EXPECT_EQ(twdiw_sd_jwt_get_claim(&rejected.sd_jwt, 0U, &claim), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_EQ(twdiw_sd_jwt_get_claim(&empty, 0U, &claim), TWDIW_ERROR_INVALID_ARGUMENT);

  empty.is_checked       = true;
  empty.disclosure_count = 1U;

  EXPECT_EQ(twdiw_sd_jwt_get_claim(&empty, 0U, &claim), TWDIW_ERROR_INVALID_ARGUMENT);
}

TEST(twdiw_sd_jwt_get_claim, returnsErrorIfGivenNull)
{
  Credential           holder(EXAMPLE_CREDENTIAL);
  twdiw_sd_jwt_claim_t claim = {};

  ASSERT_EQ(holder.parse_and_check(), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_sd_jwt_get_claim(nullptr, 0U, &claim), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_sd_jwt_get_claim(&holder.sd_jwt, 0U, nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_sd_jwt_get_claim, clearsClaimIfViewIsNull)
{
  static const char    text[] = "x";
  twdiw_sd_jwt_claim_t claim  = { text, 1U, text, 1U, text, 1U };

  EXPECT_EQ(twdiw_sd_jwt_get_claim(nullptr, 0U, &claim), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(claim.name, nullptr);
  EXPECT_EQ(claim.name_length, 0U);
  EXPECT_EQ(claim.raw_name, nullptr);
  EXPECT_EQ(claim.raw_name_length, 0U);
  EXPECT_EQ(claim.value, nullptr);
  EXPECT_EQ(claim.value_length, 0U);
}
