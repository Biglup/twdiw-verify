/*
 * \file JsonTest.java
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

package io.biglup.twdiw.verify;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalLong;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Tests the reader of JSON text on its own, with texts the library never writes among them.
 */
class JsonTest {
    /** Creates the tests. The test framework does so once for each test. */
    JsonTest() {
    }

    /**
     * Reads a JSON text into a value.
     *
     * @param text the text
     * @return the value
     */
    private static ClaimValue parse(String text) {
        try {
            return Json.parse(text);
        } catch (MalformedDocumentException malformed) {
            throw new AssertionError("The text is JSON: " + text, malformed);
        }
    }

    /**
     * Checks that a text is refused.
     *
     * @param text the text
     */
    private static void assertRefused(String text) {
        assertThrows(MalformedDocumentException.class, () -> Json.parse(text), text);
    }

    /**
     * Nests a value in arrays.
     *
     * @param arrays the number of arrays around the value
     * @return the JSON text
     */
    private static String nest(int arrays) {
        return "[".repeat(arrays) + "0" + "]".repeat(arrays);
    }

    /** The escape sequences of a string are decoded, a surrogate pair included. */
    @Test
    void decodesTheEscapeSequencesOfAString() {
        assertEquals(Optional.of(""), parse("\"\"").asString());
        assertEquals(Optional.of("王小明"), parse("\"王小明\"").asString());
        assertEquals(Optional.of("\"\\/\b\f\n\r\t"), parse("\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"").asString());
        assertEquals(Optional.of("\u0000\u001f\u00e9\u738b"), parse("\"\\u0000\\u001f\\u00e9\\u738B\"").asString());
        assertEquals(Optional.of("\ud83d\ude42"), parse("\"\\ud83d\\ude42\"").asString());
        assertEquals(Optional.of("\ud83d\ude42"), parse("\"\\uD83D\\uDE42\"").asString());
        assertEquals(Optional.of(" a \t"), parse("\" a \\t\"").asString());
        assertEquals(ClaimValue.Kind.STRING, parse("\"a\"").kind());
    }

    /** What is not a JSON string is refused, and so is an escape sequence for a surrogate without its pair. */
    @Test
    void refusesWhatIsNotAString() {
        for (String text : new String[] {
            "\"", "\"a", "\"\\\"", "\"\\x\"", "\"\\u12\"", "\"\\u12g4\"", "\"\\ud83d\"", "\"\\ud83d\\u0041\"",
            "\"\\ude42\"", "\"\\ud83dx\"", "\"\\ud83d\\n\"", "\"a\nb\"", "\"\t\"", "\"\u0000\"", "'a'", "\"a\"\"",
        }) {
            assertRefused(text);
        }
    }

    /** A number is read without inventing digits: as a long when it is one, and as the nearest double otherwise. */
    @Test
    void readsNumbersWithoutInventingDigits() {
        assertEquals(OptionalLong.of(0), parse("0").asLong());
        assertEquals(OptionalLong.of(0), parse("-0").asLong());
        assertEquals(OptionalLong.of(Long.MAX_VALUE), parse("9223372036854775807").asLong());
        assertEquals(OptionalLong.of(Long.MIN_VALUE), parse("-9223372036854775808").asLong());
        assertEquals(OptionalLong.empty(), parse("9223372036854775808").asLong());
        assertEquals(OptionalDouble.of(9.223372036854775808e18), parse("9223372036854775808").asDouble());
        assertEquals(ClaimValue.Kind.FLOAT, parse("9223372036854775808").kind());
        assertEquals(OptionalDouble.of(Double.POSITIVE_INFINITY), parse("1e999").asDouble());
        assertEquals(OptionalDouble.of(Double.NEGATIVE_INFINITY), parse("-1e999").asDouble());
        assertEquals(OptionalDouble.of(100.0), parse("1.0E+2").asDouble());
        assertEquals(OptionalLong.empty(), parse("1.0E+2").asLong());
        assertEquals(OptionalDouble.of(0.1), parse("0.10000000000000000000000000001").asDouble());
        assertEquals(OptionalDouble.of(-0.0), parse("-1E-400").asDouble());
        assertEquals(OptionalDouble.of(1.0), parse("1").asDouble());
        assertEquals(OptionalDouble.of(1.5), parse("1.5").asDouble());
        assertEquals(OptionalLong.empty(), parse("1.0").asLong());
        assertEquals(OptionalLong.empty(), parse("1e0").asLong());
        assertEquals(OptionalDouble.empty(), parse("\"1\"").asDouble());
    }

    /** Only what JSON calls a number is taken, and nothing else the number reader of Java would take. */
    @Test
    void refusesWhatIsNotAJsonNumber() {
        for (String text : new String[] {
            "+1", "01", "-01", ".5", "1.", "1.e2", "1e", "1e+", "-", "--1", "0x10", "1f", "1d", "1L", "NaN", "Infinity",
            "-Infinity", "1_000", "1 2", "",
        }) {
            assertRefused(text);
        }
    }

    /** The literals are read, and nothing that only starts like one. */
    @Test
    void readsTheLiterals() {
        assertTrue(parse("null").isNull());
        assertEquals(Optional.of(true), parse("true").asBoolean());
        assertEquals(Optional.of(false), parse("false").asBoolean());
        assertEquals(Optional.empty(), parse("null").asBoolean());
        assertEquals(ClaimValue.Kind.BOOLEAN, parse("false").kind());

        for (String text : new String[] {"nul", "nulll", "True", "tru", "falsey", "truefalse", "none"}) {
            assertRefused(text);
        }
    }

    /** An object keeps the order of its members, and a name that is repeated stays repeated. */
    @Test
    void keepsTheOrderAndTheRepeatedNamesOfAnObject() {
        List<ClaimValue.Member> members =
            parse("{\"b\":1,\"a\":[true,null],\"b\":{\"\":\"\"}}").asObject().orElseThrow();

        assertEquals(
            List.of("b", "a", "b"), members.stream().map(ClaimValue.Member::name).collect(Collectors.toList()));
        assertEquals(OptionalLong.of(1), members.get(0).value().asLong());
        assertEquals(2, members.get(1).value().asArray().orElseThrow().size());
        assertEquals("", members.get(2).value().asObject().orElseThrow().get(0).name());
        assertEquals(Optional.of(List.of()), parse("{}").asObject());
        assertEquals(Optional.of(List.of()), parse("[]").asArray());
        assertEquals(Optional.empty(), parse("[]").asObject());
        assertEquals(Optional.empty(), parse("{}").asArray());
        assertEquals(ClaimValue.Kind.OBJECT, parse("{}").kind());
        assertThrows(UnsupportedOperationException.class, () -> members.remove(0));
        assertThrows(
            UnsupportedOperationException.class, () -> parse("[1]").asArray().orElseThrow().add(ClaimValue.ofNull()));
    }

    /** White space is taken between the parts of a text when a whole text is read, as JSON allows. */
    @Test
    void takesWhiteSpaceBetweenThePartsOfAText() {
        List<ClaimValue.Member> members =
            parse(" {\n\t\"a\" : [ 1 , 2 ] ,\r\n \"b\" : null } ").asObject().orElseThrow();

        assertEquals(2, members.size());
        assertEquals(2, members.get(0).value().asArray().orElseThrow().size());
        assertRefused("{\u00a0}");
        assertRefused("[1\u000b]");
    }

    /** Arrays and objects that are not well formed are refused. */
    @Test
    void refusesArraysAndObjectsThatAreNotWellFormed() {
        for (String text : new String[] {
            "[", "]", "[1", "[1,", "[1,]", "[,1]", "[1 2]", "[1]]", "{", "}", "{\"a\"}", "{\"a\":}", "{\"a\":1,}",
            "{,\"a\":1}", "{a:1}", "{\"a\":1 \"b\":2}", "{\"a\" 1}", "{1:1}", "[}", "{]", "{}{}", "[][]", "{\"a\":1}}",
        }) {
            assertRefused(text);
        }
    }

    /** A value may be nested as deep as the library allows the value of a claim to be, and no deeper. */
    @Test
    void refusesAValueNestedDeeperThanTheLibraryAllows() {
        assertEquals(32, Json.MAX_CLAIM_DEPTH);
        assertEquals(ClaimValue.Kind.ARRAY, parse(nest(Json.MAX_CLAIM_DEPTH)).kind());
        assertRefused(nest(Json.MAX_CLAIM_DEPTH + 1));
        assertRefused(nest(100000));
        assertRefused("{\"a\":".repeat(Json.MAX_CLAIM_DEPTH + 1) + "0" + "}".repeat(Json.MAX_CLAIM_DEPTH + 1));
        assertRefused("[".repeat(100000));
    }
}
