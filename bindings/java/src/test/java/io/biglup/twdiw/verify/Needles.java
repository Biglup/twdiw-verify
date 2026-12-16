/*
 * \file Needles.java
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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * One text a credential discloses, with every form it is searched for in what was printed.
 *
 * <p>The forms are the text, the text as a JSON string writes it, its UTF-8 bytes as hexadecimal digits and
 * as decimal numbers, signed and unsigned, with several separators, its UTF-16 units as decimal numbers, and
 * what Base64 makes of its bytes at each of the three positions they can have in a longer buffer.
 */
final class Needles {
    /** The separators hexadecimal digits and decimal numbers of bytes are printed with. */
    private static final String[] SEPARATORS = {"", "-", " ", ":", ",", ", "};

    /** What the text is, for the message of a test. */
    private final String name;

    /** The forms of the text. */
    private final List<String> forms;

    /**
     * Makes the forms of a text.
     *
     * @param name what the text is, for the message of a test
     * @param text the text
     */
    Needles(String name, String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        Set<String> found = new LinkedHashSet<>();

        found.add(text);
        found.add(escape(text, ""));
        found.add(escape(text, "\\u%04x"));
        found.add(escape(text, "\\u%04X"));

        for (String separator : SEPARATORS) {
            String hexadecimal = join(bytes, separator, 0);

            found.add(hexadecimal);
            found.add(hexadecimal.toUpperCase(Locale.ROOT));

            if (!separator.isEmpty()) {
                found.add(join(bytes, separator, 1));
                found.add(units(text, separator));

                if (!separator.equals("-")) {
                    found.add(join(bytes, separator, 2));
                }
            }
        }

        for (String window : base64Windows(bytes)) {
            found.add(window);
            found.add(window.replace('+', '-').replace('/', '_'));
        }

        this.name = name;
        this.forms = List.copyOf(found);
    }

    /**
     * Gets what the text is.
     *
     * @return the name
     */
    String name() {
        return name;
    }

    /**
     * Gets the forms the text is searched for in.
     *
     * @return the forms, the text itself first
     */
    List<String> forms() {
        return forms;
    }

    /**
     * Finds the first form of the text in what was printed.
     *
     * @param printed what was printed
     * @return the form that was found, or null when none is there
     */
    String findIn(String printed) {
        for (String form : forms) {
            if (printed.contains(form)) {
                return form;
            }
        }

        return null;
    }

    /**
     * Writes a text the way a JSON string holds it.
     *
     * @param text the text
     * @param format the format a character outside ASCII is written as an escape with, or an empty string to
     *     write such a character as it is
     * @return the text with its quotation marks and backslashes escaped
     */
    private static String escape(String text, String format) {
        StringBuilder escaped = new StringBuilder();

        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);

            if (character == '"' || character == '\\') {
                escaped.append('\\').append(character);
            } else if (!format.isEmpty() && character > 0x7e) {
                escaped.append(String.format(Locale.ROOT, format, (int) character));
            } else {
                escaped.append(character);
            }
        }

        return escaped.toString();
    }

    /**
     * Writes bytes as numbers.
     *
     * @param bytes the bytes
     * @param separator what is written between two numbers
     * @param form 0 for two hexadecimal digits, 1 for an unsigned decimal number and 2 for a signed one, which
     *     is how Java prints a byte
     * @return the numbers
     */
    private static String join(byte[] bytes, String separator, int form) {
        List<String> numbers = new ArrayList<>();

        for (byte value : bytes) {
            if (form == 0) {
                numbers.add(String.format(Locale.ROOT, "%02x", value & 0xff));
            } else {
                numbers.add(Integer.toString(form == 1 ? value & 0xff : value));
            }
        }

        return String.join(separator, numbers);
    }

    /**
     * Writes the UTF-16 units of a text as decimal numbers.
     *
     * @param text the text
     * @param separator what is written between two numbers
     * @return the numbers
     */
    private static String units(String text, String separator) {
        List<String> numbers = new ArrayList<>();

        for (int index = 0; index < text.length(); index++) {
            numbers.add(Integer.toString(text.charAt(index)));
        }

        return String.join(separator, numbers);
    }

    /**
     * Makes the Base64 digits bytes give wherever they are in a buffer.
     *
     * @param bytes the bytes
     * @return for each of the three positions the bytes can start at within a group of three, the digits that
     *     depend on these bytes alone
     */
    private static List<String> base64Windows(byte[] bytes) {
        List<String> windows = new ArrayList<>();

        for (int offset = 0; offset < 3; offset++) {
            byte[] padded = new byte[offset + bytes.length];

            System.arraycopy(bytes, 0, padded, offset, bytes.length);

            String digits = Base64.getEncoder().withoutPadding().encodeToString(padded);
            int skippedAtStart = offset == 0 ? 0 : offset + 1;
            int skippedAtEnd = padded.length % 3 == 0 ? 0 : 1;

            windows.add(digits.substring(skippedAtStart, digits.length() - skippedAtEnd));
        }

        return windows;
    }
}
