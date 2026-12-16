/*
 * \file Json.java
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

import java.util.ArrayList;
import java.util.List;

/**
 * Reads JSON text from its start to its end, one part at a time.
 *
 * <p>The documents of the library have their members in a fixed order, so they are read in that order and
 * anything else is refused. The value of a claim is the only part whose shape is not known beforehand, and it
 * is read into a {@link ClaimValue}.
 *
 * <p>A reader belongs to one thread.
 */
final class Json {
    /**
     * The deepest nesting of arrays and objects the value of a claim has, which the library names
     * {@code TWDIW_SIMPLE_MAX_CLAIM_DEPTH}. The library refuses a credential with a claim nested deeper.
     */
    static final int MAX_CLAIM_DEPTH = 32;

    /** The first character a string may hold as it is. The ones below are written as escape sequences. */
    private static final char FIRST_UNESCAPED = 0x20;

    /** The number of hexadecimal digits of a Unicode escape sequence. */
    private static final int ESCAPE_DIGITS = 4;

    /** The base of hexadecimal digits. */
    private static final int HEXADECIMAL = 16;

    /** The text that is read. */
    private final String text;

    /** Whether white space is taken between the parts of the text. The library writes none. */
    private final boolean isWhiteSpaceAllowed;

    /** The index of the next character to read. */
    private int position;

    /**
     * Starts reading a text.
     *
     * @param text the JSON text
     * @param isWhiteSpaceAllowed whether white space is taken between the parts of the text, as JSON allows.
     *     A document of the library has none, and is read without.
     */
    Json(String text, boolean isWhiteSpaceAllowed) {
        this.text = text;
        this.isWhiteSpaceAllowed = isWhiteSpaceAllowed;
    }

    /**
     * Reads a whole JSON text into a value, taking white space between its parts.
     *
     * @param text the JSON text
     * @return the value
     * @throws MalformedDocumentException when the text is not JSON, is followed by anything, or is nested
     *     deeper than {@link #MAX_CLAIM_DEPTH}
     */
    static ClaimValue parse(String text) throws MalformedDocumentException {
        Json json = new Json(text, true);
        ClaimValue value = json.value(0);

        json.expectEnd();

        return value;
    }

    /**
     * Gets where the reader is, after any white space it takes.
     *
     * @return the index of the next character to read
     */
    int position() {
        skipWhiteSpace();

        return position;
    }

    /**
     * Gets the text between an earlier position and the last character that was read.
     *
     * @param start the earlier position
     * @return the text
     */
    String textFrom(int start) {
        return text.substring(start, position);
    }

    /**
     * Reads one character if it is the next one.
     *
     * @param character the character
     * @return true when the character was next and has been read
     */
    boolean consume(char character) {
        skipWhiteSpace();

        if (position < text.length() && text.charAt(position) == character) {
            position++;

            return true;
        }

        return false;
    }

    /**
     * Reads one character that must be the next one.
     *
     * @param character the character
     * @throws MalformedDocumentException when another character or the end of the text is next
     */
    void expect(char character) throws MalformedDocumentException {
        if (!consume(character)) {
            throw new MalformedDocumentException();
        }
    }

    /**
     * Checks that the whole text was read.
     *
     * @throws MalformedDocumentException when something follows
     */
    void expectEnd() throws MalformedDocumentException {
        skipWhiteSpace();

        if (position != text.length()) {
            throw new MalformedDocumentException();
        }
    }

    /**
     * Reads the name of the next member of an object and the colon after it.
     *
     * @param name the name the member must have
     * @throws MalformedDocumentException when the next member has another name or the text is not a member
     */
    void expectName(String name) throws MalformedDocumentException {
        if (!string().equals(name)) {
            throw new MalformedDocumentException();
        }

        expect(':');
    }

    /**
     * Reads a string, decoding its escape sequences.
     *
     * @return the string
     * @throws MalformedDocumentException when the text is not a JSON string, or holds an escape sequence for
     *     a surrogate without its pair
     */
    String string() throws MalformedDocumentException {
        StringBuilder builder = new StringBuilder();

        expect('"');

        while (true) {
            char character = next();

            if (character == '"') {
                return builder.toString();
            }

            if (character == '\\') {
                readEscape(builder);
            } else if (character < FIRST_UNESCAPED) {
                throw new MalformedDocumentException();
            } else {
                builder.append(character);
            }
        }
    }

    /**
     * Reads the literal {@code true} or {@code false}.
     *
     * @return the boolean
     * @throws MalformedDocumentException when neither is next
     */
    boolean bool() throws MalformedDocumentException {
        skipWhiteSpace();

        if (consumeLiteral("true")) {
            return true;
        }

        if (consumeLiteral("false")) {
            return false;
        }

        throw new MalformedDocumentException();
    }

    /**
     * Reads a whole number that fits in a {@code long}.
     *
     * @return the number
     * @throws MalformedDocumentException when the text is not such a number
     */
    long integer() throws MalformedDocumentException {
        ClaimValue number = value(0);

        if (number.kind() != ClaimValue.Kind.INTEGER) {
            throw new MalformedDocumentException();
        }

        return number.asLong().getAsLong();
    }

    /**
     * Reads a JSON value.
     *
     * <p>The reader calls itself for each array and object inside the value, and the limit of the library on
     * their nesting keeps that within a stack of any size, also for a text the library should not have
     * written.
     *
     * @param depth the number of arrays and objects of the value of the claim the next value is inside of
     * @return the value
     * @throws MalformedDocumentException when the text is not a JSON value, or is nested deeper than
     *     {@link #MAX_CLAIM_DEPTH}
     */
    ClaimValue value(int depth) throws MalformedDocumentException {
        skipWhiteSpace();

        if (position >= text.length()) {
            throw new MalformedDocumentException();
        }

        char first = text.charAt(position);

        if (first == '"') {
            return ClaimValue.ofString(string());
        }

        if (first == '[' || first == '{') {
            if (depth >= MAX_CLAIM_DEPTH) {
                throw new MalformedDocumentException();
            }

            return first == '[' ? array(depth + 1) : object(depth + 1);
        }

        if (consumeLiteral("null")) {
            return ClaimValue.ofNull();
        }

        if (first == 't' || first == 'f') {
            return ClaimValue.ofBoolean(bool());
        }

        return number();
    }

    /**
     * Reads an array whose opening bracket is next.
     *
     * @param depth the nesting of the elements of the array
     * @return the array
     * @throws MalformedDocumentException when the text is not a JSON array
     */
    private ClaimValue array(int depth) throws MalformedDocumentException {
        List<ClaimValue> elements = new ArrayList<>();

        expect('[');

        if (!consume(']')) {
            do {
                elements.add(value(depth));
            } while (consume(','));

            expect(']');
        }

        return ClaimValue.ofArray(elements);
    }

    /**
     * Reads an object whose opening brace is next. A member name that is repeated stays repeated.
     *
     * @param depth the nesting of the values of the members of the object
     * @return the object
     * @throws MalformedDocumentException when the text is not a JSON object
     */
    private ClaimValue object(int depth) throws MalformedDocumentException {
        List<ClaimValue.Member> members = new ArrayList<>();

        expect('{');

        if (!consume('}')) {
            do {
                String name = string();

                expect(':');
                members.add(new ClaimValue.Member(name, value(depth)));
            } while (consume(','));

            expect('}');
        }

        return ClaimValue.ofObject(members);
    }

    /**
     * Reads a number: as a {@code long} when it is a whole number that fits in one, and as the nearest
     * {@code double} otherwise. Only what JSON calls a number is taken, so not {@code +1}, {@code 01},
     * {@code .5} or {@code Infinity}.
     *
     * @return the number
     * @throws MalformedDocumentException when the text is not a JSON number
     */
    private ClaimValue number() throws MalformedDocumentException {
        int start = position;
        boolean isWhole = true;

        if (peek() == '-') {
            position++;
        }

        if (peek() == '0') {
            position++;
        } else {
            skipDigits();
        }

        if (peek() == '.') {
            position++;
            isWhole = false;
            skipDigits();
        }

        if (peek() == 'e' || peek() == 'E') {
            position++;
            isWhole = false;

            if (peek() == '+' || peek() == '-') {
                position++;
            }

            skipDigits();
        }

        String number = text.substring(start, position);

        if (isWhole) {
            try {
                return ClaimValue.ofInteger(Long.parseLong(number));
            } catch (NumberFormatException tooLarge) {
                return ClaimValue.ofFloat(Double.parseDouble(number));
            }
        }

        return ClaimValue.ofFloat(Double.parseDouble(number));
    }

    /**
     * Reads one or more decimal digits.
     *
     * @throws MalformedDocumentException when no digit is next
     */
    private void skipDigits() throws MalformedDocumentException {
        int start = position;

        while (peek() >= '0' && peek() <= '9') {
            position++;
        }

        if (position == start) {
            throw new MalformedDocumentException();
        }
    }

    /**
     * Reads what follows a backslash in a string and appends the character it stands for.
     *
     * @param builder receives the character
     * @throws MalformedDocumentException when the text is not an escape sequence of JSON
     */
    private void readEscape(StringBuilder builder) throws MalformedDocumentException {
        char escape = next();

        switch (escape) {
            case '"':
            case '\\':
            case '/':
                builder.append(escape);
                break;
            case 'b':
                builder.append('\b');
                break;
            case 'f':
                builder.append('\f');
                break;
            case 'n':
                builder.append('\n');
                break;
            case 'r':
                builder.append('\r');
                break;
            case 't':
                builder.append('\t');
                break;
            case 'u':
                readUnicodeEscape(builder);
                break;
            default:
                throw new MalformedDocumentException();
        }
    }

    /**
     * Reads what follows a backslash and the letter u in a string: one character, which takes a second escape
     * sequence when the first one is the high half of a surrogate pair.
     *
     * @param builder receives the character
     * @throws MalformedDocumentException when the digits are not hexadecimal or a surrogate has no pair
     */
    private void readUnicodeEscape(StringBuilder builder) throws MalformedDocumentException {
        char unit = readCodeUnit();

        if (Character.isLowSurrogate(unit)) {
            throw new MalformedDocumentException();
        }

        builder.append(unit);

        if (Character.isHighSurrogate(unit)) {
            if (next() != '\\' || next() != 'u') {
                throw new MalformedDocumentException();
            }

            char low = readCodeUnit();

            if (!Character.isLowSurrogate(low)) {
                throw new MalformedDocumentException();
            }

            builder.append(low);
        }
    }

    /**
     * Reads the four hexadecimal digits of a Unicode escape sequence as a UTF-16 code unit.
     *
     * @return the code unit
     * @throws MalformedDocumentException when a character is not a hexadecimal digit
     */
    private char readCodeUnit() throws MalformedDocumentException {
        int unit = 0;

        for (int count = 0; count < ESCAPE_DIGITS; count++) {
            int digit = Character.digit(next(), HEXADECIMAL);

            if (digit < 0) {
                throw new MalformedDocumentException();
            }

            unit = unit * HEXADECIMAL + digit;
        }

        return (char) unit;
    }

    /**
     * Reads a literal if it is next.
     *
     * @param literal the literal
     * @return true when the literal was next and has been read
     */
    private boolean consumeLiteral(String literal) {
        if (text.startsWith(literal, position)) {
            position += literal.length();

            return true;
        }

        return false;
    }

    /**
     * Looks at the next character without reading it.
     *
     * @return the character, or the character with code 0 at the end of the text
     */
    private char peek() {
        return position < text.length() ? text.charAt(position) : '\0';
    }

    /**
     * Reads the next character, whatever it is.
     *
     * @return the character
     * @throws MalformedDocumentException at the end of the text
     */
    private char next() throws MalformedDocumentException {
        if (position >= text.length()) {
            throw new MalformedDocumentException();
        }

        return text.charAt(position++);
    }

    /** Reads the white space JSON allows between the parts of a text, when the reader takes any. */
    private void skipWhiteSpace() {
        while (isWhiteSpaceAllowed && position < text.length() && " \t\n\r".indexOf(text.charAt(position)) >= 0) {
            position++;
        }
    }
}
