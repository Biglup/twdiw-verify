/**
 * \file json.cpp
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

#include <twdiw/json/json.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

/* STATIC DECLARATIONS *******************************************************/

namespace
{

const twdiw_json_type_t OBJECT  = TWDIW_JSON_TYPE_OBJECT;
const twdiw_json_type_t ARRAY   = TWDIW_JSON_TYPE_ARRAY;
const twdiw_json_type_t STRING  = TWDIW_JSON_TYPE_STRING;
const twdiw_json_type_t NUMBER  = TWDIW_JSON_TYPE_NUMBER;
const twdiw_json_type_t BOOLEAN = TWDIW_JSON_TYPE_BOOLEAN;
const twdiw_json_type_t NIL     = TWDIW_JSON_TYPE_NULL;

/**
 * \brief What a token is expected to hold. The value is given as the slice of the text the
 *        token refers to.
 */
struct ExpectedToken
{
    twdiw_json_type_t type;
    std::string       value;
    size_t            size;
    size_t            next;
    size_t            parent;
    bool              has_escapes;
};

/**
 * \brief A JSON text and the tokens it must parse to.
 */
struct ValidDocument
{
    std::string                text;
    std::vector<ExpectedToken> tokens;
};

/**
 * \brief A string token written in JSON and the value it decodes to.
 */
struct DecodedString
{
    std::string json;
    std::string value;
};

/**
 * Texts RFC 8259 allows, with every kind of value, whitespace in every place it may appear
 * and nested containers.
 */
const std::vector<ValidDocument> VALID_DOCUMENTS = {
  { "null", { { NIL, "null", 0U, 1U, 0U, false } } },
  { "true", { { BOOLEAN, "true", 0U, 1U, 0U, false } } },
  { "false", { { BOOLEAN, "false", 0U, 1U, 0U, false } } },
  { "0", { { NUMBER, "0", 0U, 1U, 0U, false } } },
  { "-0", { { NUMBER, "-0", 0U, 1U, 0U, false } } },
  { "7", { { NUMBER, "7", 0U, 1U, 0U, false } } },
  { "-12", { { NUMBER, "-12", 0U, 1U, 0U, false } } },
  { "1234567890", { { NUMBER, "1234567890", 0U, 1U, 0U, false } } },
  { "0.5", { { NUMBER, "0.5", 0U, 1U, 0U, false } } },
  { "-0.0", { { NUMBER, "-0.0", 0U, 1U, 0U, false } } },
  { "3.14159", { { NUMBER, "3.14159", 0U, 1U, 0U, false } } },
  { "1e5", { { NUMBER, "1e5", 0U, 1U, 0U, false } } },
  { "1E5", { { NUMBER, "1E5", 0U, 1U, 0U, false } } },
  { "1e+5", { { NUMBER, "1e+5", 0U, 1U, 0U, false } } },
  { "1e-5", { { NUMBER, "1e-5", 0U, 1U, 0U, false } } },
  { "0e0", { { NUMBER, "0e0", 0U, 1U, 0U, false } } },
  { "-1.5E+10", { { NUMBER, "-1.5E+10", 0U, 1U, 0U, false } } },
  { "1e007", { { NUMBER, "1e007", 0U, 1U, 0U, false } } },
  { "\"\"", { { STRING, "", 0U, 1U, 0U, false } } },
  { "\"abc\"", { { STRING, "abc", 0U, 1U, 0U, false } } },
  { "\" a b \"", { { STRING, " a b ", 0U, 1U, 0U, false } } },
  { "\"\x7f\"", { { STRING, "\x7f", 0U, 1U, 0U, false } } },
  { "\"a\\nb\"", { { STRING, "a\\nb", 0U, 1U, 0U, true } } },
  { "\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"", { { STRING, "\\\"\\\\\\/\\b\\f\\n\\r\\t", 0U, 1U, 0U, true } } },
  { "\"\\u0041\\u00e9\\u00E9\\uabcd\\uABCD\"", { { STRING, "\\u0041\\u00e9\\u00E9\\uabcd\\uABCD", 0U, 1U, 0U, true } } },
  { "\"\\u0000\"", { { STRING, "\\u0000", 0U, 1U, 0U, true } } },
  { "\"\\uD83D\\uDE00\"", { { STRING, "\\uD83D\\uDE00", 0U, 1U, 0U, true } } },
  { "\"\\ud800\\udc00\\udbff\\udfff\"", { { STRING, "\\ud800\\udc00\\udbff\\udfff", 0U, 1U, 0U, true } } },
  { " \t\r\n1 \t\r\n", { { NUMBER, "1", 0U, 1U, 0U, false } } },
  { "[]", { { ARRAY, "[]", 0U, 1U, 0U, false } } },
  { "{}", { { OBJECT, "{}", 0U, 1U, 0U, false } } },
  { " [ ] ", { { ARRAY, "[ ]", 0U, 1U, 0U, false } } },
  { " { } ", { { OBJECT, "{ }", 0U, 1U, 0U, false } } },
  { "[1]", { { ARRAY, "[1]", 1U, 2U, 0U, false }, { NUMBER, "1", 0U, 2U, 0U, false } } },
  { "[1,\"a\",true,false,null]",
    { { ARRAY, "[1,\"a\",true,false,null]", 5U, 6U, 0U, false },
      { NUMBER, "1", 0U, 2U, 0U, false },
      { STRING, "a", 0U, 3U, 0U, false },
      { BOOLEAN, "true", 0U, 4U, 0U, false },
      { BOOLEAN, "false", 0U, 5U, 0U, false },
      { NIL, "null", 0U, 6U, 0U, false } } },
  { " [ 1 , 2 ] ",
    { { ARRAY, "[ 1 , 2 ]", 2U, 3U, 0U, false },
      { NUMBER, "1", 0U, 2U, 0U, false },
      { NUMBER, "2", 0U, 3U, 0U, false } } },
  { "[[]]", { { ARRAY, "[[]]", 1U, 2U, 0U, false }, { ARRAY, "[]", 0U, 2U, 0U, false } } },
  { "[{}]", { { ARRAY, "[{}]", 1U, 2U, 0U, false }, { OBJECT, "{}", 0U, 2U, 0U, false } } },
  { "[[1,2],[3]]",
    { { ARRAY, "[[1,2],[3]]", 2U, 6U, 0U, false },
      { ARRAY, "[1,2]", 2U, 4U, 0U, false },
      { NUMBER, "1", 0U, 3U, 1U, false },
      { NUMBER, "2", 0U, 4U, 1U, false },
      { ARRAY, "[3]", 1U, 6U, 0U, false },
      { NUMBER, "3", 0U, 6U, 4U, false } } },
  { "{\"a\":1}",
    { { OBJECT, "{\"a\":1}", 1U, 3U, 0U, false },
      { STRING, "a", 0U, 2U, 0U, false },
      { NUMBER, "1", 0U, 3U, 0U, false } } },
  { " { \"a\" : 1 , \"b\" : \"c\" } ",
    { { OBJECT, "{ \"a\" : 1 , \"b\" : \"c\" }", 2U, 5U, 0U, false },
      { STRING, "a", 0U, 2U, 0U, false },
      { NUMBER, "1", 0U, 3U, 0U, false },
      { STRING, "b", 0U, 4U, 0U, false },
      { STRING, "c", 0U, 5U, 0U, false } } },
  { "{ \" a \" : \" b \" }",
    { { OBJECT, "{ \" a \" : \" b \" }", 1U, 3U, 0U, false },
      { STRING, " a ", 0U, 2U, 0U, false },
      { STRING, " b ", 0U, 3U, 0U, false } } },
  { "[\"\\\"\",\"]\",\"}\",\",\",\":\"]",
    { { ARRAY, "[\"\\\"\",\"]\",\"}\",\",\",\":\"]", 5U, 6U, 0U, false },
      { STRING, "\\\"", 0U, 2U, 0U, true },
      { STRING, "]", 0U, 3U, 0U, false },
      { STRING, "}", 0U, 4U, 0U, false },
      { STRING, ",", 0U, 5U, 0U, false },
      { STRING, ":", 0U, 6U, 0U, false } } },
  { "{\"\":null}",
    { { OBJECT, "{\"\":null}", 1U, 3U, 0U, false },
      { STRING, "", 0U, 2U, 0U, false },
      { NIL, "null", 0U, 3U, 0U, false } } },
  { "{\"a\":1,\"a\":2}",
    { { OBJECT, "{\"a\":1,\"a\":2}", 2U, 5U, 0U, false },
      { STRING, "a", 0U, 2U, 0U, false },
      { NUMBER, "1", 0U, 3U, 0U, false },
      { STRING, "a", 0U, 4U, 0U, false },
      { NUMBER, "2", 0U, 5U, 0U, false } } },
  { "{\"a\":[1,{\"b\":null}],\"c\\n\":\"d\"}",
    { { OBJECT, "{\"a\":[1,{\"b\":null}],\"c\\n\":\"d\"}", 2U, 9U, 0U, false },
      { STRING, "a", 0U, 2U, 0U, false },
      { ARRAY, "[1,{\"b\":null}]", 2U, 7U, 0U, false },
      { NUMBER, "1", 0U, 4U, 2U, false },
      { OBJECT, "{\"b\":null}", 1U, 7U, 2U, false },
      { STRING, "b", 0U, 6U, 4U, false },
      { NIL, "null", 0U, 7U, 4U, false },
      { STRING, "c\\n", 0U, 8U, 0U, true },
      { STRING, "d", 0U, 9U, 0U, false } } }
};

/**
 * Texts RFC 8259 does not allow. They follow the categories of the rejection cases of
 * JSONTestSuite: structure, numbers, literals, strings and escape sequences.
 */
const std::vector<std::string> INVALID_DOCUMENTS = {
  "",
  " ",
  "\n",
  "x",
  "?",
  "1 2",
  "1,",
  "null null",
  "[] []",
  "{} 1",
  "[1]]",
  "{}}",
  "]",
  "}",
  ",",
  ":",
  "[",
  "{",
  "[[",
  "[1",
  "[1,",
  "[1,]",
  "[,]",
  "[,1]",
  "[1,,2]",
  "[1 2]",
  "[1:2]",
  "[1}",
  "[\"a\"",
  "[\"a\",",
  "{]",
  "{\"a\"",
  "{\"a\"}",
  "{\"a\":",
  "{\"a\":}",
  "{\"a\":1",
  "{\"a\":1,",
  "{\"a\":1,}",
  "{\"a\":1]",
  "{\"a\":1 \"b\":2}",
  "{\"a\":1,,\"b\":2}",
  "{\"a\" 1}",
  "{\"a\",1}",
  "{\"a\"::1}",
  "{,}",
  "{:1}",
  "{1:1}",
  "{a:1}",
  "{null:1}",
  "{[]:1}",
  "{'a':1}",
  "{\"a\":1,2}",
  "[{]}",
  "{\"a\":[}",
  "//",
  "/**/1",
  "1//",
  "[1]#",
  std::string("1\0", 2U),
  std::string("\0", 1U),
  "\f1",
  "\v1",
  "\xEF\xBB\xBF"
  "1",
  "\xC2\xA0"
  "1",
  "-",
  "+1",
  "- 1",
  "--1",
  "-a",
  "01",
  "-01",
  "00",
  "1.",
  "-1.",
  "1.e5",
  ".5",
  "-.5",
  "1..5",
  "1.5.5",
  "1e",
  "1E",
  "1e+",
  "1e-",
  "1ee5",
  "1e+-5",
  "1e5.5",
  "1.e",
  "0x1",
  "0x",
  "1a",
  "1_000",
  "Infinity",
  "-Infinity",
  "NaN",
  "[-]",
  "[1.]",
  "[1e]",
  "[01]",
  "t",
  "tru",
  "truE",
  "True",
  "TRUE",
  "truex",
  "f",
  "fals",
  "falsy",
  "False",
  "n",
  "nul",
  "nulL",
  "Null",
  "nil",
  "undefined",
  "\"",
  "\"abc",
  "abc\"",
  "'abc'",
  "\"a\"b\"",
  "\"\\",
  "\"\\\"",
  "\"a\\",
  "\"\\x41\"",
  "\"\\a\"",
  "\"\\0\"",
  "\"\\'\"",
  "\"\\U0041\"",
  "\"\\ \"",
  "\"\\u",
  "\"\\u\"",
  "\"\\u0",
  "\"\\u00",
  "\"\\u004",
  "\"\\u0041",
  "\"\\u004\"",
  "\"\\u00G1\"",
  "\"\\ug041\"",
  "\"\\u 041\"",
  "\"\\u-041\"",
  "\"\\u00:1\"",
  "\"\\u00@1\"",
  "\"\\u00`1\"",
  "\"\\u00/1\"",
  "\"\\uD800\"",
  "\"\\uDBFF\"",
  "\"\\uDC00\"",
  "\"\\uDFFF\"",
  "\"\\uD800",
  "\"\\uD800\\",
  "\"\\uD800\\u",
  "\"\\uD800\\uDC0",
  "\"\\uD800a\"",
  "\"\\uD800\\n\"",
  "\"\\uD800\\\\uDC00\"",
  "\"\\uD800\\xDC00\"",
  "\"\\uD800\\u0041\"",
  "\"\\uD800\\uD800\"",
  "\"\\uD800\\uDBFF\"",
  "\"\\uD800\\uE000\"",
  "\"\\uD800\\uDC0G\"",
  "\"\\uDC00\\uD800\"",
  std::string("\"a\0b\"", 5U),
  "\"a\tb\"",
  "\"a\nb\"",
  "\"a\rb\"",
  "\"\x01\"",
  "\"\x1f\"",
  "[\"a",
  "{\"a",
  "{\"a\":\"b",
  "[\"a\\\"]",
  "[\"a\nb\"]",
  "{\"a\tb\":1}"
};

/**
 * Strings whose contents are well formed UTF-8, at the edges of every sequence length.
 */
const std::vector<std::string> WELL_FORMED_UTF8 = {
  "\xC2\x80",
  "\xC3\xA9",
  "\xDF\xBF",
  "\xE0\xA0\x80",
  "\xE0\xBF\xBF",
  "\xE1\x80\x80",
  "\xE6\x95\xB8\xE4\xBD\x8D\xE6\x86\x91\xE8\xAD\x89",
  "\xEC\xBF\xBF",
  "\xED\x80\x80",
  "\xED\x9F\xBF",
  "\xEE\x80\x80",
  "\xEF\xBF\xBF",
  "\xF0\x90\x80\x80",
  "\xF0\x9F\x98\x80",
  "\xF0\xBF\xBF\xBF",
  "\xF1\x80\x80\x80",
  "\xF3\xBF\xBF\xBF",
  "\xF4\x80\x80\x80",
  "\xF4\x8F\xBF\xBF",
  "a\xC3\xA9z\xE2\x82\xACz\xF0\x9F\x98\x80z"
};

/**
 * Strings whose contents are not well formed UTF-8: stray continuation bytes, overlong forms,
 * surrogates, values above U+10FFFF, bytes that never appear and truncated sequences.
 */
const std::vector<std::string> MALFORMED_UTF8 = {
  "\x80",
  "\xBF",
  "a\x80",
  "\xC0\x80",
  "\xC0\xAF",
  "\xC1\xBF",
  "\xC2",
  "\xC2\x7F",
  "\xC2\xC0",
  "\xC3\x28",
  "\xDF",
  "\xE0\x80\x80",
  "\xE0\x9F\xBF",
  "\xE0\xA0",
  "\xE0\xA0\x7F",
  "\xE0\xA0\xC0",
  "\xE0\xC0\x80",
  "\xE1\x80",
  "\xE1\x7F\x80",
  "\xE2\x28\xA1",
  "\xE2\x82\x28",
  "\xED\xA0\x80",
  "\xED\xAF\xBF",
  "\xED\xB0\x80",
  "\xED\xBF\xBF",
  "\xEF\xBF",
  "\xF0\x80\x80\x80",
  "\xF0\x8F\xBF\xBF",
  "\xF0\x90",
  "\xF0\x90\x80",
  "\xF0\x9F\x98\x28",
  "\xF0\x9F\x28\x80",
  "\xF0\x28\x98\x80",
  "\xF1\x80\x80\xC0",
  "\xF4\x90\x80\x80",
  "\xF4\xBF\xBF\xBF",
  "\xF5\x80\x80\x80",
  "\xF7\xBF\xBF\xBF",
  "\xF8\x88\x80\x80\x80",
  "\xFC\x84\x80\x80\x80\x80",
  "\xFE",
  "\xFF"
};

/**
 * Strings written with escape sequences and the UTF-8 text they stand for.
 */
const std::vector<DecodedString> DECODED_STRINGS = {
  { "\"\"", "" },
  { "\"abc\"", "abc" },
  { "\"\\\"\"", "\"" },
  { "\"\\\\\"", "\\" },
  { "\"\\/\"", "/" },
  { "\"\\b\"", "\b" },
  { "\"\\f\"", "\f" },
  { "\"\\n\"", "\n" },
  { "\"\\r\"", "\r" },
  { "\"\\t\"", "\t" },
  { "\"a\\\"b\\\\c\\/d\\be\\ff\\ng\\rh\\ti\"", "a\"b\\c/d\be\ff\ng\rh\ti" },
  { "\"\\u0041\"", "A" },
  { "\"\\u007F\"", "\x7F" },
  { "\"\\u007f\"", "\x7F" },
  { "\"\\u0080\"", "\xC2\x80" },
  { "\"\\u00e9\"", "\xC3\xA9" },
  { "\"\\u00E9\"", "\xC3\xA9" },
  { "\"\\u07FF\"", "\xDF\xBF" },
  { "\"\\u0800\"", "\xE0\xA0\x80" },
  { "\"\\u20AC\"", "\xE2\x82\xAC" },
  { "\"\\uD7FF\"", "\xED\x9F\xBF" },
  { "\"\\uE000\"", "\xEE\x80\x80" },
  { "\"\\uFFFF\"", "\xEF\xBF\xBF" },
  { "\"\\uD800\\uDC00\"", "\xF0\x90\x80\x80" },
  { "\"\\uD83D\\uDE00\"", "\xF0\x9F\x98\x80" },
  { "\"\\ud83d\\ude00\"", "\xF0\x9F\x98\x80" },
  { "\"\\uDBFF\\uDFFF\"", "\xF4\x8F\xBF\xBF" },
  { "\"\\u0000\"", std::string("\0", 1U) },
  { "\"a\\u0000b\"", std::string("a\0b", 3U) },
  { "\"\xE6\x95\xB8\\u4F4D\"", "\xE6\x95\xB8\xE4\xBD\x8D" },
  { "\"x\\u0041\xC3\xA9\\uD83D\\uDE00y\"", "xA\xC3\xA9\xF0\x9F\x98\x80y" }
};

/**
 * Contents of string tokens with escape sequences the parser never lets through. They can
 * only reach the string functions in a document that was not produced by the parser.
 */
const std::vector<std::string> MALFORMED_ESCAPES = {
  "\\",
  "a\\",
  "\\x",
  "\\u",
  "\\u0",
  "\\u00",
  "\\u004",
  "\\u00G1",
  "\\uD800",
  "\\uDC00",
  "\\uD800\\",
  "\\uD800\\u",
  "\\uD800\\uDC0",
  "\\uD800\\n",
  "\\uD800ab",
  "\\uD800\\u0041",
  "\\uD800\\uDC0G"
};

/**
 * \brief Parses a text into a token array as long as the text, which is always enough.
 */
twdiw_error_t
parse(const std::string& text, std::vector<twdiw_json_token_t>& tokens, twdiw_json_t& json)
{
  tokens.assign(text.size() + 1U, twdiw_json_token_t {});

  return twdiw_json_parse(text.data(), text.size(), tokens.data(), tokens.size(), &json);
}

/**
 * \brief Builds a token by hand, to describe documents the parser would never produce.
 */
twdiw_json_token_t
make_token(const twdiw_json_type_t type, const size_t start, const size_t length, const size_t size, const size_t next)
{
  twdiw_json_token_t token = {};

  token.type   = type;
  token.start  = start;
  token.length = length;
  token.size   = size;
  token.next   = next;

  return token;
}

/**
 * \brief Builds a document from a text and tokens made by hand.
 */
twdiw_json_t
make_document(const std::string& text, const std::vector<twdiw_json_token_t>& tokens)
{
  twdiw_json_t json = {};

  json.text   = text.data();
  json.length = text.size();
  json.tokens = tokens.data();
  json.count  = tokens.size();

  return json;
}

/**
 * \brief Looks up an object member by name.
 */
twdiw_error_t
get(const twdiw_json_t& json, const size_t object_index, const std::string& name, size_t& value_index)
{
  return twdiw_json_object_get(&json, object_index, name.data(), name.size(), &value_index);
}

/**
 * \brief Compares a string token with a text.
 */
bool
equals(const twdiw_json_t& json, const size_t index, const std::string& text)
{
  return twdiw_json_string_equals(&json, index, text.data(), text.size());
}

/**
 * \brief Tells whether a string token begins with a text.
 */
bool
starts_with(const twdiw_json_t& json, const size_t index, const std::string& text)
{
  return twdiw_json_string_starts_with(&json, index, text.data(), text.size());
}

/**
 * \brief Copies a string token into a buffer that is always large enough.
 */
twdiw_error_t
copy(const twdiw_json_t& json, const size_t index, std::string& out)
{
  std::vector<char> buffer(json.length + 1U, 'x');
  size_t            length = 0U;

  const twdiw_error_t result = twdiw_json_string_copy(&json, index, buffer.data(), buffer.size(), &length);

  out.assign(buffer.data(), length);

  if (buffer[length] != '\0')
  {
    ADD_FAILURE() << "the copy has no terminator";
  }

  return result;
}

} // namespace

/* UNIT TESTS ****************************************************************/

TEST(twdiw_json_parse, parsesValidDocuments)
{
  for (const ValidDocument& document: VALID_DOCUMENTS)
  {
    std::vector<twdiw_json_token_t> tokens;
    twdiw_json_t                    json = {};

    ASSERT_EQ(parse(document.text, tokens, json), TWDIW_SUCCESS) << document.text;
    ASSERT_EQ(json.count, document.tokens.size()) << document.text;
    EXPECT_EQ(json.text, document.text.data());
    EXPECT_EQ(json.length, document.text.size());
    EXPECT_EQ(json.tokens, tokens.data());

    for (size_t i = 0U; i < json.count; ++i)
    {
      const twdiw_json_token_t& token    = json.tokens[i];
      const ExpectedToken&      expected = document.tokens[i];

      EXPECT_EQ(token.type, expected.type) << document.text << " token " << i;
      EXPECT_EQ(document.text.substr(token.start, token.length), expected.value) << document.text << " token " << i;
      EXPECT_EQ(token.size, expected.size) << document.text << " token " << i;
      EXPECT_EQ(token.next, expected.next) << document.text << " token " << i;
      EXPECT_EQ(token.parent, expected.parent) << document.text << " token " << i;
      EXPECT_EQ(token.has_escapes, expected.has_escapes) << document.text << " token " << i;
    }
  }
}

TEST(twdiw_json_parse, rejectsInvalidDocuments)
{
  for (const std::string& text: INVALID_DOCUMENTS)
  {
    std::vector<twdiw_json_token_t> tokens;
    twdiw_json_t                    json = {};

    json.count = 99U;

    EXPECT_EQ(parse(text, tokens, json), TWDIW_ERROR_DECODING) << text;
    EXPECT_EQ(json.count, 0U) << text;
  }
}

TEST(twdiw_json_parse, acceptsWellFormedUtf8InStrings)
{
  for (const std::string& contents: WELL_FORMED_UTF8)
  {
    const std::string               text = "\"" + contents + "\"";
    std::vector<twdiw_json_token_t> tokens;
    twdiw_json_t                    json = {};

    ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS) << text;
    ASSERT_EQ(json.count, 1U);
    EXPECT_EQ(json.tokens[0].type, TWDIW_JSON_TYPE_STRING);
    EXPECT_EQ(json.tokens[0].start, 1U);
    EXPECT_EQ(json.tokens[0].length, contents.size());
    EXPECT_FALSE(json.tokens[0].has_escapes);
  }
}

TEST(twdiw_json_parse, rejectsMalformedUtf8InStrings)
{
  for (const std::string& contents: MALFORMED_UTF8)
  {
    std::vector<twdiw_json_token_t> tokens;
    twdiw_json_t                    json = {};

    EXPECT_EQ(parse("\"" + contents + "\"", tokens, json), TWDIW_ERROR_DECODING) << contents;
    EXPECT_EQ(parse("\"" + contents, tokens, json), TWDIW_ERROR_DECODING) << contents;
    EXPECT_EQ(parse("{\"" + contents + "\":1}", tokens, json), TWDIW_ERROR_DECODING) << contents;
  }
}

TEST(twdiw_json_parse, rejectsUtf8OutsideStrings)
{
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  EXPECT_EQ(parse("\xC3\xA9", tokens, json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse("[\xC3\xA9]", tokens, json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(parse("1\xFF", tokens, json), TWDIW_ERROR_DECODING);
}

TEST(twdiw_json_parse, returnsErrorIfTokenArrayIsTooSmall)
{
  const std::string  text      = "[1,{\"a\":2}]";
  twdiw_json_token_t tokens[5] = {};

  for (size_t size = 0U; size < 5U; ++size)
  {
    twdiw_json_t json = {};

    json.count = 99U;

    EXPECT_EQ(twdiw_json_parse(text.data(), text.size(), tokens, size, &json), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << size;
    EXPECT_EQ(json.count, 0U);
  }

  twdiw_json_t json = {};

  EXPECT_EQ(twdiw_json_parse(text.data(), text.size(), tokens, 5U, &json), TWDIW_SUCCESS);
  EXPECT_EQ(json.count, 5U);
}

TEST(twdiw_json_parse, returnsErrorIfTokenArrayIsEmpty)
{
  for (const std::string text: { "null", "true", "false", "1", "\"a\"", "[]", "{}" })
  {
    twdiw_json_token_t tokens[1] = {};
    twdiw_json_t       json      = {};

    EXPECT_EQ(twdiw_json_parse(text.data(), text.size(), tokens, 0U, &json), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << text;
    EXPECT_EQ(twdiw_json_parse(text.data(), text.size(), tokens, 1U, &json), TWDIW_SUCCESS) << text;
  }
}

TEST(twdiw_json_parse, returnsErrorIfNestingIsDeeperThanTheTokenArray)
{
  const std::string  text      = std::string(1000U, '[') + std::string(1000U, ']');
  twdiw_json_token_t tokens[8] = {};
  twdiw_json_t       json      = {};

  EXPECT_EQ(twdiw_json_parse(text.data(), text.size(), tokens, 8U, &json), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE);
  EXPECT_EQ(json.count, 0U);
}

TEST(twdiw_json_parse, parsesDeeplyNestedContainers)
{
  const size_t                    depth = 10000U;
  std::string                     text;
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  for (size_t i = 0U; i < depth; ++i)
  {
    text += ((i % 2U) == 0U) ? "[" : "{\"a\":";
  }

  text += "null";

  for (size_t i = depth; i > 0U; --i)
  {
    text += (((i - 1U) % 2U) == 0U) ? "]" : "}";
  }

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);
  ASSERT_EQ(json.count, depth + (depth / 2U) + 1U);

  size_t index = 0U;

  for (size_t i = 0U; i < depth; ++i)
  {
    const bool   is_array = ((i % 2U) == 0U);
    const size_t child    = is_array ? (index + 1U) : (index + 2U);

    ASSERT_EQ(json.tokens[index].type, is_array ? TWDIW_JSON_TYPE_ARRAY : TWDIW_JSON_TYPE_OBJECT);
    ASSERT_EQ(json.tokens[index].size, 1U);
    ASSERT_EQ(json.tokens[index].next, json.count);
    ASSERT_EQ(json.tokens[child].parent, index);

    index = child;
  }

  EXPECT_EQ(json.tokens[index].type, TWDIW_JSON_TYPE_NULL);
}

TEST(twdiw_json_parse, linksSiblingsThroughNext)
{
  const std::string               text = "{\"a\":[1,[2,3],{\"b\":[]}],\"c\":{\"d\":4,\"e\":[5]},\"f\":6}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  for (size_t i = 0U; i < json.count; ++i)
  {
    const twdiw_json_token_t& token    = json.tokens[i];
    size_t                    children = 0U;

    EXPECT_GT(token.next, i);
    EXPECT_LE(token.next, json.count);
    EXPECT_LE(token.parent, i);

    if ((token.type != TWDIW_JSON_TYPE_OBJECT) && (token.type != TWDIW_JSON_TYPE_ARRAY))
    {
      EXPECT_EQ(token.next, i + 1U);
      EXPECT_EQ(token.size, 0U);
      continue;
    }

    for (size_t child = i + 1U; child < token.next; child = json.tokens[child].next)
    {
      EXPECT_EQ(json.tokens[child].parent, i);
      ++children;
    }

    EXPECT_EQ(children, (token.type == TWDIW_JSON_TYPE_OBJECT) ? (token.size * 2U) : token.size);
  }
}

TEST(twdiw_json_parse, doesNotReadPastTheGivenLength)
{
  twdiw_json_token_t tokens[4] = {};
  twdiw_json_t       json      = {};

  EXPECT_EQ(twdiw_json_parse("[1,2]]", 5U, tokens, 4U, &json), TWDIW_SUCCESS);
  EXPECT_EQ(json.count, 3U);

  EXPECT_EQ(twdiw_json_parse("123", 2U, tokens, 4U, &json), TWDIW_SUCCESS);
  EXPECT_EQ(json.tokens[0].length, 2U);

  EXPECT_EQ(twdiw_json_parse("1.5", 2U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_json_parse("1e5", 2U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_json_parse("-1", 1U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_json_parse("true", 3U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_json_parse("\"ab\"", 3U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_json_parse("\"\\n\"", 2U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_json_parse("\"\\u0041\"", 6U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_json_parse("\"\\uD83D\\uDE00\"", 12U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_json_parse("\"\xC3\xA9\"", 2U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
  EXPECT_EQ(twdiw_json_parse("1", 0U, tokens, 4U, &json), TWDIW_ERROR_DECODING);
}

TEST(twdiw_json_parse, returnsErrorIfGivenNull)
{
  twdiw_json_token_t tokens[2] = {};
  twdiw_json_t       json      = {};

  EXPECT_EQ(twdiw_json_parse(nullptr, 1U, tokens, 2U, &json), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_json_parse("1", 1U, nullptr, 2U, &json), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_json_parse("1", 1U, tokens, 2U, nullptr), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_json_parse, clearsDocumentIfOtherInputIsNull)
{
  twdiw_json_token_t tokens[2] = {};
  twdiw_json_t       json      = {};

  json.count = 99U;

  EXPECT_EQ(twdiw_json_parse(nullptr, 1U, tokens, 2U, &json), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(json.count, 0U);

  json.count = 99U;

  EXPECT_EQ(twdiw_json_parse("1", 1U, nullptr, 2U, &json), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(json.count, 0U);
}

TEST(twdiw_json_object_get, findsMembers)
{
  const std::string               text = "{\"a\":1,\"bc\":[2,3],\"\":{\"a\":4},\"abc\":null}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 0U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  ASSERT_EQ(get(json, 0U, "a", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 2U);

  ASSERT_EQ(get(json, 0U, "bc", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 4U);

  ASSERT_EQ(get(json, 0U, "", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 8U);

  ASSERT_EQ(get(json, 0U, "abc", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 12U);
  EXPECT_EQ(json.tokens[index].type, TWDIW_JSON_TYPE_NULL);

  ASSERT_EQ(get(json, 8U, "a", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 10U);
}

TEST(twdiw_json_object_get, returnsNotFoundIfNoMemberHasTheName)
{
  const std::string               text = "{\"a\":1,\"bc\":{\"d\":2},\"e\":\"f\"}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  for (const std::string name: { "", "b", "bcd", "A", "d", "f", "1", "\"a\"" })
  {
    size_t index = 99U;

    EXPECT_EQ(get(json, 0U, name, index), TWDIW_ERROR_ELEMENT_NOT_FOUND) << name;
    EXPECT_EQ(index, 0U);
  }

  size_t index = 99U;

  const std::string empty = "{}";

  ASSERT_EQ(parse(empty, tokens, json), TWDIW_SUCCESS);
  EXPECT_EQ(get(json, 0U, "a", index), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(index, 0U);
}

TEST(twdiw_json_object_get, doesNotReadPastTheGivenNameLength)
{
  const std::string               text = "{\"a\":1,\"ab\":2}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 0U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  ASSERT_EQ(twdiw_json_object_get(&json, 0U, "abc", 1U, &index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 2U);

  ASSERT_EQ(twdiw_json_object_get(&json, 0U, "abc", 2U, &index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 4U);
}

TEST(twdiw_json_object_get, rejectsDuplicateNames)
{
  const std::string               text = "{\"a\":1,\"b\":2,\"a\":3}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 99U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_EQ(get(json, 0U, "a", index), TWDIW_ERROR_DECODING);
  EXPECT_EQ(index, 0U);

  ASSERT_EQ(get(json, 0U, "b", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 4U);
}

TEST(twdiw_json_object_get, rejectsDuplicateNamesWrittenWithEscapes)
{
  const std::string               text = "{\"alg\":\"ES256\",\"\\u0061lg\":\"none\"}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 99U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_EQ(get(json, 0U, "alg", index), TWDIW_ERROR_DECODING);
  EXPECT_EQ(index, 0U);
}

TEST(twdiw_json_object_get, matchesNamesWrittenWithEscapes)
{
  const std::string               text = "{\"\\u0061\\u006Cg\":1,\"a\\/b\":2,\"\\uD83D\\uDE00\":3,\"\\u6578\xE4\xBD\x8D\":4}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 0U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  ASSERT_EQ(get(json, 0U, "alg", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 2U);

  ASSERT_EQ(get(json, 0U, "a/b", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 4U);

  ASSERT_EQ(get(json, 0U, "\xF0\x9F\x98\x80", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 6U);

  ASSERT_EQ(get(json, 0U, "\xE6\x95\xB8\xE4\xBD\x8D", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 8U);

  EXPECT_EQ(get(json, 0U, "\\u0061\\u006Cg", index), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(get(json, 0U, "a\\/b", index), TWDIW_ERROR_ELEMENT_NOT_FOUND);
}

TEST(twdiw_json_object_get, returnsErrorIfIndexIsNotAnObject)
{
  const std::string               text = "[{\"a\":1},\"a\",2]";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  for (const size_t object_index: { size_t { 0U }, size_t { 2U }, size_t { 3U }, size_t { 4U }, size_t { 5U }, size_t { 6U }, SIZE_MAX })
  {
    size_t index = 99U;

    EXPECT_EQ(get(json, object_index, "a", index), TWDIW_ERROR_INVALID_ARGUMENT) << object_index;
    EXPECT_EQ(index, 0U);
  }
}

TEST(twdiw_json_object_get, returnsErrorIfTokensWereNotProducedByTheParser)
{
  const std::string text  = "{\"a\":1}";
  size_t            index = 99U;

  const std::vector<std::vector<twdiw_json_token_t>> documents = {
    { make_token(OBJECT, 0U, 7U, 1U, 4U), make_token(STRING, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, 1U, 0U), make_token(STRING, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, 2U, 3U), make_token(STRING, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, 1U, 2U), make_token(STRING, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, SIZE_MAX, 3U), make_token(STRING, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, 1U, 3U), make_token(NUMBER, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, 1U, 3U), make_token(STRING, 8U, 0U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, 1U, 3U), make_token(STRING, 2U, 6U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, 1U, 3U), make_token(STRING, SIZE_MAX, 2U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, 1U, 3U), make_token(STRING, 2U, SIZE_MAX, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 3U) },
    { make_token(OBJECT, 0U, 7U, 1U, 3U), make_token(STRING, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 2U) },
    { make_token(OBJECT, 0U, 7U, 1U, 3U), make_token(STRING, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 0U) },
    { make_token(OBJECT, 0U, 7U, 1U, 3U), make_token(STRING, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, 4U) },
    { make_token(OBJECT, 0U, 7U, 1U, 3U), make_token(STRING, 2U, 1U, 0U, 2U), make_token(NUMBER, 5U, 1U, 0U, SIZE_MAX) }
  };

  for (size_t i = 0U; i < documents.size(); ++i)
  {
    const twdiw_json_t json = make_document(text, documents[i]);

    index = 99U;

    EXPECT_EQ(get(json, 0U, "a", index), TWDIW_ERROR_INVALID_ARGUMENT) << i;
    EXPECT_EQ(index, 0U);
  }

  const std::vector<twdiw_json_token_t> valid = {
    make_token(OBJECT, 0U, 7U, 1U, 3U),
    make_token(STRING, 2U, 1U, 0U, 2U),
    make_token(NUMBER, 5U, 1U, 0U, 3U)
  };

  EXPECT_EQ(get(make_document(text, valid), 0U, "a", index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 2U);
}

TEST(twdiw_json_object_get, returnsErrorIfGivenNull)
{
  const std::string               text = "{\"a\":1}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 99U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_json_object_get(nullptr, 0U, "a", 1U, &index), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_json_object_get(&json, 0U, nullptr, 1U, &index), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_json_object_get(&json, 0U, "a", 1U, nullptr), TWDIW_ERROR_POINTER_IS_NULL);

  twdiw_json_t without_text   = json;
  twdiw_json_t without_tokens = json;

  without_text.text     = nullptr;
  without_tokens.tokens = nullptr;

  EXPECT_EQ(get(without_text, 0U, "a", index), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(index, 0U);
  EXPECT_EQ(get(without_tokens, 0U, "a", index), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_json_object_get, clearsValueIndexIfOtherInputIsNull)
{
  const std::string               text = "{\"a\":1}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 99U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_json_object_get(nullptr, 0U, "a", 1U, &index), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(index, 0U);

  index = 99U;

  EXPECT_EQ(twdiw_json_object_get(&json, 0U, nullptr, 1U, &index), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(index, 0U);
}

TEST(twdiw_json_array_get, findsElements)
{
  const std::string               text = "[1,[2,[3]],{\"a\":[4]},\"b\",[]]";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 0U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  const size_t expected[] = { 1U, 2U, 6U, 10U, 11U };

  for (size_t element = 0U; element < 5U; ++element)
  {
    ASSERT_EQ(twdiw_json_array_get(&json, 0U, element, &index), TWDIW_SUCCESS) << element;
    EXPECT_EQ(index, expected[element]) << element;
    EXPECT_EQ(json.tokens[index].parent, 0U);
  }

  ASSERT_EQ(twdiw_json_array_get(&json, 2U, 1U, &index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 4U);

  ASSERT_EQ(twdiw_json_array_get(&json, 4U, 0U, &index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 5U);

  ASSERT_EQ(twdiw_json_array_get(&json, 8U, 0U, &index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 9U);
}

TEST(twdiw_json_array_get, returnsNotFoundIfPositionIsPastTheLastElement)
{
  const std::string               text = "[[1,2],[]]";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 99U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_json_array_get(&json, 0U, 2U, &index), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(index, 0U);
  EXPECT_EQ(twdiw_json_array_get(&json, 0U, SIZE_MAX, &index), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(twdiw_json_array_get(&json, 1U, 2U, &index), TWDIW_ERROR_ELEMENT_NOT_FOUND);
  EXPECT_EQ(twdiw_json_array_get(&json, 4U, 0U, &index), TWDIW_ERROR_ELEMENT_NOT_FOUND);
}

TEST(twdiw_json_array_get, returnsErrorIfIndexIsNotAnArray)
{
  const std::string               text = "{\"a\":[1],\"b\":2}";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  for (const size_t array_index: { size_t { 0U }, size_t { 1U }, size_t { 3U }, size_t { 5U }, size_t { 6U }, SIZE_MAX })
  {
    size_t index = 99U;

    EXPECT_EQ(twdiw_json_array_get(&json, array_index, 0U, &index), TWDIW_ERROR_INVALID_ARGUMENT) << array_index;
    EXPECT_EQ(index, 0U);
  }
}

TEST(twdiw_json_array_get, returnsErrorIfTokensWereNotProducedByTheParser)
{
  const std::string text  = "[1,2]";
  size_t            index = 99U;

  const std::vector<std::vector<twdiw_json_token_t>> documents = {
    { make_token(ARRAY, 0U, 5U, 2U, 4U), make_token(NUMBER, 1U, 1U, 0U, 2U), make_token(NUMBER, 3U, 1U, 0U, 3U) },
    { make_token(ARRAY, 0U, 5U, 2U, 0U), make_token(NUMBER, 1U, 1U, 0U, 2U), make_token(NUMBER, 3U, 1U, 0U, 3U) },
    { make_token(ARRAY, 0U, 5U, 2U, 3U), make_token(NUMBER, 1U, 1U, 0U, 1U), make_token(NUMBER, 3U, 1U, 0U, 3U) },
    { make_token(ARRAY, 0U, 5U, 2U, 3U), make_token(NUMBER, 1U, 1U, 0U, 0U), make_token(NUMBER, 3U, 1U, 0U, 3U) },
    { make_token(ARRAY, 0U, 5U, 2U, 3U), make_token(NUMBER, 1U, 1U, 0U, 4U), make_token(NUMBER, 3U, 1U, 0U, 3U) },
    { make_token(ARRAY, 0U, 5U, 2U, 3U), make_token(NUMBER, 1U, 1U, 0U, 3U), make_token(NUMBER, 3U, 1U, 0U, 3U) },
    { make_token(ARRAY, 0U, 5U, 2U, 2U), make_token(NUMBER, 1U, 1U, 0U, 2U), make_token(NUMBER, 3U, 1U, 0U, 3U) },
    { make_token(ARRAY, 0U, 5U, 2U, 1U), make_token(NUMBER, 1U, 1U, 0U, 2U), make_token(NUMBER, 3U, 1U, 0U, 3U) }
  };

  for (size_t i = 0U; i < documents.size(); ++i)
  {
    const twdiw_json_t json = make_document(text, documents[i]);

    index = 99U;

    EXPECT_EQ(twdiw_json_array_get(&json, 0U, 1U, &index), TWDIW_ERROR_INVALID_ARGUMENT) << i;
    EXPECT_EQ(index, 0U);
  }

  const std::vector<twdiw_json_token_t> empty = { make_token(ARRAY, 0U, 5U, 1U, 1U) };

  const twdiw_json_t empty_json = make_document(text, empty);

  EXPECT_EQ(twdiw_json_array_get(&empty_json, 0U, 0U, &index), TWDIW_ERROR_INVALID_ARGUMENT);

  const std::vector<twdiw_json_token_t> valid = {
    make_token(ARRAY, 0U, 5U, 2U, 3U),
    make_token(NUMBER, 1U, 1U, 0U, 2U),
    make_token(NUMBER, 3U, 1U, 0U, 3U)
  };

  const twdiw_json_t valid_json = make_document(text, valid);

  EXPECT_EQ(twdiw_json_array_get(&valid_json, 0U, 1U, &index), TWDIW_SUCCESS);
  EXPECT_EQ(index, 2U);
}

TEST(twdiw_json_array_get, returnsErrorIfGivenNull)
{
  const std::string               text = "[1]";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json  = {};
  size_t                          index = 99U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_json_array_get(nullptr, 0U, 0U, &index), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_json_array_get(&json, 0U, 0U, nullptr), TWDIW_ERROR_POINTER_IS_NULL);

  twdiw_json_t without_text   = json;
  twdiw_json_t without_tokens = json;

  without_text.text     = nullptr;
  without_tokens.tokens = nullptr;

  EXPECT_EQ(twdiw_json_array_get(&without_text, 0U, 0U, &index), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(index, 0U);
  EXPECT_EQ(twdiw_json_array_get(&without_tokens, 0U, 0U, &index), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_json_array_get, clearsValueIndexIfOtherInputIsNull)
{
  size_t index = 99U;

  EXPECT_EQ(twdiw_json_array_get(nullptr, 0U, 0U, &index), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(index, 0U);
}

TEST(twdiw_json_string_equals, comparesDecodedStrings)
{
  for (const DecodedString& string: DECODED_STRINGS)
  {
    std::vector<twdiw_json_token_t> tokens;
    twdiw_json_t                    json = {};

    ASSERT_EQ(parse(string.json, tokens, json), TWDIW_SUCCESS) << string.json;

    EXPECT_TRUE(equals(json, 0U, string.value)) << string.json;
    EXPECT_FALSE(equals(json, 0U, string.value + "a")) << string.json;
    EXPECT_FALSE(equals(json, 0U, "a" + string.value)) << string.json;

    if (!string.value.empty())
    {
      std::string different = string.value;

      different.back() = static_cast<char>(different.back() ^ 0x01);

      EXPECT_FALSE(equals(json, 0U, string.value.substr(0U, string.value.size() - 1U))) << string.json;
      EXPECT_FALSE(equals(json, 0U, different)) << string.json;
    }
  }
}

TEST(twdiw_json_string_equals, doesNotReadPastTheGivenLength)
{
  const std::string               text = "\"ab\"";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_TRUE(twdiw_json_string_equals(&json, 0U, "abc", 2U));
  EXPECT_FALSE(twdiw_json_string_equals(&json, 0U, "abc", 3U));
  EXPECT_FALSE(twdiw_json_string_equals(&json, 0U, "abc", 1U));
  EXPECT_FALSE(twdiw_json_string_equals(&json, 0U, "abc", 0U));
}

TEST(twdiw_json_string_equals, returnsFalseIfTokenIsNotAString)
{
  const std::string               text = "[1,true,null,{},\"1\"]";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_FALSE(equals(json, 0U, "[1,true,null,{},\"1\"]"));
  EXPECT_FALSE(equals(json, 1U, "1"));
  EXPECT_FALSE(equals(json, 2U, "true"));
  EXPECT_FALSE(equals(json, 3U, "null"));
  EXPECT_FALSE(equals(json, 4U, "{}"));
  EXPECT_TRUE(equals(json, 5U, "1"));
  EXPECT_FALSE(equals(json, 6U, "1"));
  EXPECT_FALSE(equals(json, SIZE_MAX, "1"));
}

TEST(twdiw_json_string_equals, returnsFalseIfTokensWereNotProducedByTheParser)
{
  const std::string text = "\"ab\"";

  const std::vector<twdiw_json_token_t> past_the_text  = { make_token(STRING, 1U, 4U, 0U, 1U) };
  const std::vector<twdiw_json_token_t> outside        = { make_token(STRING, 5U, 0U, 0U, 1U) };
  const std::vector<twdiw_json_token_t> huge           = { make_token(STRING, 1U, SIZE_MAX, 0U, 1U) };
  const std::vector<twdiw_json_token_t> inside         = { make_token(STRING, 1U, 2U, 0U, 1U) };
  const std::vector<twdiw_json_token_t> empty_at_edges = { make_token(STRING, 4U, 0U, 0U, 1U) };

  EXPECT_FALSE(equals(make_document(text, past_the_text), 0U, "ab\""));
  EXPECT_FALSE(equals(make_document(text, outside), 0U, ""));
  EXPECT_FALSE(equals(make_document(text, huge), 0U, "ab"));
  EXPECT_TRUE(equals(make_document(text, inside), 0U, "ab"));
  EXPECT_TRUE(equals(make_document(text, empty_at_edges), 0U, ""));

  for (const std::string& contents: MALFORMED_ESCAPES)
  {
    const std::vector<twdiw_json_token_t> tokens = { make_token(STRING, 0U, contents.size(), 0U, 1U) };

    EXPECT_FALSE(equals(make_document(contents, tokens), 0U, contents)) << contents;
    EXPECT_FALSE(equals(make_document(contents, tokens), 0U, "")) << contents;
  }
}

TEST(twdiw_json_string_equals, returnsFalseIfGivenNull)
{
  const std::string               text = "\"\"";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_TRUE(twdiw_json_string_equals(&json, 0U, "", 0U));
  EXPECT_FALSE(twdiw_json_string_equals(nullptr, 0U, "", 0U));
  EXPECT_FALSE(twdiw_json_string_equals(&json, 0U, nullptr, 0U));

  twdiw_json_t without_text   = json;
  twdiw_json_t without_tokens = json;

  without_text.text     = nullptr;
  without_tokens.tokens = nullptr;

  EXPECT_FALSE(twdiw_json_string_equals(&without_text, 0U, "", 0U));
  EXPECT_FALSE(twdiw_json_string_equals(&without_tokens, 0U, "", 0U));
}

TEST(twdiw_json_string_starts_with, comparesTheStartOfDecodedStrings)
{
  for (const DecodedString& string: DECODED_STRINGS)
  {
    std::vector<twdiw_json_token_t> tokens;
    twdiw_json_t                    json = {};

    ASSERT_EQ(parse(string.json, tokens, json), TWDIW_SUCCESS) << string.json;

    for (size_t length = 0U; length <= string.value.size(); ++length)
    {
      EXPECT_TRUE(starts_with(json, 0U, string.value.substr(0U, length))) << string.json << " " << length;
    }

    EXPECT_FALSE(starts_with(json, 0U, string.value + "a")) << string.json;

    if (!string.value.empty())
    {
      std::string different = string.value;

      different.back() = static_cast<char>(different.back() ^ 0x01);

      EXPECT_FALSE(starts_with(json, 0U, different)) << string.json;
      EXPECT_FALSE(starts_with(json, 0U, "a" + string.value)) << string.json;
    }
  }
}

TEST(twdiw_json_string_starts_with, doesNotReadPastTheGivenLength)
{
  const std::string               text = "\"ab\"";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_TRUE(twdiw_json_string_starts_with(&json, 0U, "abc", 2U));
  EXPECT_TRUE(twdiw_json_string_starts_with(&json, 0U, "abc", 1U));
  EXPECT_TRUE(twdiw_json_string_starts_with(&json, 0U, "abc", 0U));
  EXPECT_FALSE(twdiw_json_string_starts_with(&json, 0U, "abc", 3U));
}

TEST(twdiw_json_string_starts_with, readsNothingOfTheStringAfterTheText)
{
  const std::vector<twdiw_json_token_t> tokens = { make_token(STRING, 0U, 5U, 0U, 1U) };
  const std::string                     text   = "ab\\u0";

  EXPECT_TRUE(starts_with(make_document(text, tokens), 0U, "ab"));
  EXPECT_FALSE(starts_with(make_document(text, tokens), 0U, "ab\\"));
}

TEST(twdiw_json_string_starts_with, returnsFalseIfTokenIsNotAString)
{
  const std::string               text = "[1,true,null,{},\"1\"]";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_FALSE(starts_with(json, 0U, ""));
  EXPECT_FALSE(starts_with(json, 1U, "1"));
  EXPECT_FALSE(starts_with(json, 2U, "t"));
  EXPECT_FALSE(starts_with(json, 3U, ""));
  EXPECT_FALSE(starts_with(json, 4U, "{"));
  EXPECT_TRUE(starts_with(json, 5U, "1"));
  EXPECT_FALSE(starts_with(json, 6U, ""));
  EXPECT_FALSE(starts_with(json, SIZE_MAX, ""));
}

TEST(twdiw_json_string_starts_with, returnsFalseIfTokensWereNotProducedByTheParser)
{
  const std::string text = "\"ab\"";

  const std::vector<twdiw_json_token_t> past_the_text = { make_token(STRING, 1U, 4U, 0U, 1U) };
  const std::vector<twdiw_json_token_t> outside       = { make_token(STRING, 5U, 0U, 0U, 1U) };
  const std::vector<twdiw_json_token_t> huge          = { make_token(STRING, 1U, SIZE_MAX, 0U, 1U) };
  const std::vector<twdiw_json_token_t> inside        = { make_token(STRING, 1U, 2U, 0U, 1U) };

  EXPECT_FALSE(starts_with(make_document(text, past_the_text), 0U, "a"));
  EXPECT_FALSE(starts_with(make_document(text, outside), 0U, ""));
  EXPECT_FALSE(starts_with(make_document(text, huge), 0U, "a"));
  EXPECT_TRUE(starts_with(make_document(text, inside), 0U, "ab"));

  for (const std::string& contents: MALFORMED_ESCAPES)
  {
    const std::vector<twdiw_json_token_t> tokens = { make_token(STRING, 0U, contents.size(), 0U, 1U) };

    EXPECT_FALSE(starts_with(make_document(contents, tokens), 0U, contents)) << contents;
  }
}

TEST(twdiw_json_string_starts_with, returnsFalseIfGivenNull)
{
  const std::string               text = "\"\"";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_TRUE(twdiw_json_string_starts_with(&json, 0U, "", 0U));
  EXPECT_FALSE(twdiw_json_string_starts_with(nullptr, 0U, "", 0U));
  EXPECT_FALSE(twdiw_json_string_starts_with(&json, 0U, nullptr, 0U));

  twdiw_json_t without_text   = json;
  twdiw_json_t without_tokens = json;

  without_text.text     = nullptr;
  without_tokens.tokens = nullptr;

  EXPECT_FALSE(twdiw_json_string_starts_with(&without_text, 0U, "", 0U));
  EXPECT_FALSE(twdiw_json_string_starts_with(&without_tokens, 0U, "", 0U));
}

TEST(twdiw_json_string_copy, decodesStrings)
{
  for (const DecodedString& string: DECODED_STRINGS)
  {
    std::vector<twdiw_json_token_t> tokens;
    twdiw_json_t                    json = {};
    std::string                     out;

    ASSERT_EQ(parse(string.json, tokens, json), TWDIW_SUCCESS) << string.json;
    ASSERT_EQ(copy(json, 0U, out), TWDIW_SUCCESS) << string.json;
    EXPECT_EQ(out, string.value) << string.json;
  }
}

TEST(twdiw_json_string_copy, copiesWellFormedUtf8Unchanged)
{
  for (const std::string& contents: WELL_FORMED_UTF8)
  {
    const std::string               text = "[\"" + contents + "\"]";
    std::vector<twdiw_json_token_t> tokens;
    twdiw_json_t                    json = {};
    std::string                     out;

    ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);
    ASSERT_EQ(copy(json, 1U, out), TWDIW_SUCCESS);
    EXPECT_EQ(out, contents);
    EXPECT_TRUE(equals(json, 1U, contents));
  }
}

TEST(twdiw_json_string_copy, returnsErrorIfBufferIsTooSmall)
{
  for (const DecodedString& string: DECODED_STRINGS)
  {
    std::vector<twdiw_json_token_t> tokens;
    twdiw_json_t                    json = {};

    ASSERT_EQ(parse(string.json, tokens, json), TWDIW_SUCCESS) << string.json;

    for (size_t size = 0U; size <= string.value.size(); ++size)
    {
      std::vector<char> out(string.value.size() + 1U, 'x');
      size_t            length = 99U;

      EXPECT_EQ(twdiw_json_string_copy(&json, 0U, out.data(), size, &length), TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE) << string.json;
      EXPECT_EQ(length, 0U);
      EXPECT_EQ(out[0], (size == 0U) ? 'x' : '\0');
      EXPECT_EQ(out[size], 'x');
    }

    std::vector<char> out(string.value.size() + 2U, 'x');
    size_t            length = 99U;

    EXPECT_EQ(twdiw_json_string_copy(&json, 0U, out.data(), string.value.size() + 1U, &length), TWDIW_SUCCESS) << string.json;
    EXPECT_EQ(length, string.value.size());
    EXPECT_EQ(out[length], '\0');
    EXPECT_EQ(out[length + 1U], 'x');
  }
}

TEST(twdiw_json_string_copy, returnsErrorIfTokenIsNotAString)
{
  const std::string               text = "[1,true,null,{}]";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json = {};

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  for (size_t index = 0U; index <= json.count; ++index)
  {
    char   out[4] = { 'x', 'x', 'x', 'x' };
    size_t length = 99U;

    EXPECT_EQ(twdiw_json_string_copy(&json, index, out, sizeof(out), &length), TWDIW_ERROR_INVALID_ARGUMENT) << index;
    EXPECT_EQ(length, 0U);
    EXPECT_EQ(out[0], '\0');
  }
}

TEST(twdiw_json_string_copy, returnsErrorIfTokensWereNotProducedByTheParser)
{
  const std::string text    = "\"ab\"";
  char              out[32] = { 0 };
  size_t            length  = 99U;

  const std::vector<twdiw_json_token_t> past_the_text = { make_token(STRING, 1U, 4U, 0U, 1U) };
  const std::vector<twdiw_json_token_t> outside       = { make_token(STRING, 5U, 0U, 0U, 1U) };

  const twdiw_json_t past_the_text_json = make_document(text, past_the_text);
  const twdiw_json_t outside_json       = make_document(text, outside);

  EXPECT_EQ(twdiw_json_string_copy(&past_the_text_json, 0U, out, sizeof(out), &length), TWDIW_ERROR_INVALID_ARGUMENT);
  EXPECT_EQ(twdiw_json_string_copy(&outside_json, 0U, out, sizeof(out), &length), TWDIW_ERROR_INVALID_ARGUMENT);

  for (const std::string& contents: MALFORMED_ESCAPES)
  {
    const std::string                     padded = "ab" + contents;
    const std::vector<twdiw_json_token_t> tokens = { make_token(STRING, 0U, padded.size(), 0U, 1U) };

    const twdiw_json_t json = make_document(padded, tokens);

    out[0] = 'x';
    length = 99U;

    EXPECT_EQ(twdiw_json_string_copy(&json, 0U, out, sizeof(out), &length), TWDIW_ERROR_DECODING) << contents;
    EXPECT_EQ(length, 0U);
    EXPECT_EQ(out[0], '\0');
  }
}

TEST(twdiw_json_string_copy, returnsErrorIfGivenNull)
{
  const std::string               text = "\"a\"";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json   = {};
  char                            out[4] = { 0 };
  size_t                          length = 99U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_json_string_copy(nullptr, 0U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_json_string_copy(&json, 0U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(twdiw_json_string_copy(&json, 0U, out, sizeof(out), nullptr), TWDIW_ERROR_POINTER_IS_NULL);

  twdiw_json_t without_text   = json;
  twdiw_json_t without_tokens = json;

  without_text.text     = nullptr;
  without_tokens.tokens = nullptr;

  EXPECT_EQ(twdiw_json_string_copy(&without_text, 0U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);
  EXPECT_EQ(twdiw_json_string_copy(&without_tokens, 0U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
}

TEST(twdiw_json_string_copy, clearsOutputsIfOtherInputIsNull)
{
  const std::string               text = "\"a\"";
  std::vector<twdiw_json_token_t> tokens;
  twdiw_json_t                    json   = {};
  char                            out[4] = { 'x', 'x', 'x', 'x' };
  size_t                          length = 99U;

  ASSERT_EQ(parse(text, tokens, json), TWDIW_SUCCESS);

  EXPECT_EQ(twdiw_json_string_copy(nullptr, 0U, out, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(out[0], '\0');
  EXPECT_EQ(length, 0U);

  out[0] = 'x';

  EXPECT_EQ(twdiw_json_string_copy(&json, 0U, out, sizeof(out), nullptr), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(out[0], '\0');

  length = 99U;

  EXPECT_EQ(twdiw_json_string_copy(&json, 0U, nullptr, sizeof(out), &length), TWDIW_ERROR_POINTER_IS_NULL);
  EXPECT_EQ(length, 0U);
}
