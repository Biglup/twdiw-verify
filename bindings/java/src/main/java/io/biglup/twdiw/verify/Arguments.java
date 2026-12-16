/*
 * \file Arguments.java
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

/**
 * Checks what a caller hands in before anything is allocated for it: the clock skew, the input limit and the
 * texts.
 */
final class Arguments {
    /** The largest clock skew the library takes, which is the largest unsigned number of 32 bits. */
    static final long MAX_CLOCK_SKEW = 4294967295L;

    /** The number of milliseconds in a second, for reading the clock in whole seconds. */
    private static final long MILLISECONDS_IN_A_SECOND = 1000L;

    /** The first code unit UTF-8 encodes with two bytes. */
    private static final char FIRST_OF_TWO_BYTES = 0x80;

    /** The first code unit UTF-8 encodes with three bytes. */
    private static final char FIRST_OF_THREE_BYTES = 0x800;

    /** This class has only static members. */
    private Arguments() {
    }

    /**
     * Checks a clock skew.
     *
     * @param clockSkew the clock skew in seconds
     * @return the clock skew
     * @throws IllegalArgumentException when it is not from 0 to {@link #MAX_CLOCK_SKEW}
     */
    static long requireClockSkew(long clockSkew) {
        if (clockSkew < 0 || clockSkew > MAX_CLOCK_SKEW) {
            throw new IllegalArgumentException(
                "clockSkew must be from 0 to " + MAX_CLOCK_SKEW + ", and is " + clockSkew + ".");
        }

        return clockSkew;
    }

    /**
     * Checks the input limit of a call.
     *
     * @param maxInputLength the limit in UTF-8 bytes
     * @return the limit
     * @throws IllegalArgumentException when it is not from 0 to {@link TwdiwVerify#LARGEST_MAX_INPUT_LENGTH}
     */
    static int requireMaxInputLength(int maxInputLength) {
        if (maxInputLength < 0 || maxInputLength > TwdiwVerify.LARGEST_MAX_INPUT_LENGTH) {
            throw new IllegalArgumentException(
                "maxInputLength must be from 0 to " + TwdiwVerify.LARGEST_MAX_INPUT_LENGTH + ", and is "
                    + maxInputLength + ".");
        }

        return maxInputLength;
    }

    /**
     * Converts a time in milliseconds since the Unix epoch to whole seconds, rounded down on both sides of the
     * epoch.
     *
     * @param milliseconds the time in milliseconds
     * @return the time in seconds
     */
    static long toSeconds(long milliseconds) {
        return Math.floorDiv(milliseconds, MILLISECONDS_IN_A_SECOND);
    }

    /**
     * Counts the bytes of the UTF-8 encoding of a string, without encoding it.
     *
     * @param text the string
     * @param name the name of the argument, for the message
     * @return the number of bytes
     * @throws IllegalArgumentException when the string holds a surrogate without its pair, which UTF-8 does
     *     not encode. The string is never repaired.
     */
    static long countUtf8(String text, String name) {
        int length = text.length();
        long count = 0;

        for (int index = 0; index < length; index++) {
            char unit = text.charAt(index);

            if (unit < FIRST_OF_TWO_BYTES) {
                count += 1;
            } else if (unit < FIRST_OF_THREE_BYTES) {
                count += 2;
            } else if (!Character.isSurrogate(unit)) {
                count += 3;
            } else if (Character.isHighSurrogate(unit) && index + 1 < length
                && Character.isLowSurrogate(text.charAt(index + 1))) {
                count += 4;
                index++;
            } else {
                throw new IllegalArgumentException(
                    name + " holds a surrogate without its pair at index " + index
                        + ", so it is not well-formed Unicode. Hand over a well-formed String or the bytes.");
            }
        }

        return count;
    }

    /**
     * Encodes a string as UTF-8 once its length is known to be within the input limit.
     *
     * <p>A string of more code units than the limit is longer than the limit in UTF-8 as well, so it is
     * refused without being read.
     *
     * @param text the string
     * @param name the name of the argument, for the message
     * @param limit the input limit in bytes
     * @return the UTF-8 bytes of the string
     * @throws IllegalArgumentException when the string is longer than the limit or is not well-formed Unicode
     */
    static byte[] encode(String text, String name, int limit) {
        if (text.length() > limit || countUtf8(text, name) > limit) {
            throw tooLong(name, limit);
        }

        return text.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Checks that a text given as bytes is within the input limit.
     *
     * @param text the bytes
     * @param name the name of the argument, for the message
     * @param limit the input limit in bytes
     * @return the same array
     * @throws IllegalArgumentException when the text is longer than the limit
     */
    static byte[] check(byte[] text, String name, int limit) {
        if (text.length > limit) {
            throw tooLong(name, limit);
        }

        return text;
    }

    /**
     * Gives the bytes of a text of the options that was set as a string or as bytes, or not at all.
     *
     * @param text the text as a string, or null
     * @param bytes the text as bytes, or null
     * @param name the name of the option, for the message
     * @param limit the input limit in bytes
     * @return the UTF-8 bytes of the string, a copy of the bytes, or null when neither was set
     * @throws IllegalArgumentException when the text is longer than the limit or is not well-formed Unicode
     */
    static byte[] toBytes(String text, byte[] bytes, String name, int limit) {
        if (text != null) {
            return encode(text, name, limit);
        }

        return bytes == null ? null : check(bytes, name, limit).clone();
    }

    /**
     * Makes the exception for a text that is longer than the input limit.
     *
     * @param name the name of the argument
     * @param limit the input limit in bytes
     * @return the exception, which names the limit and how to change it
     */
    private static IllegalArgumentException tooLong(String name, int limit) {
        return new IllegalArgumentException(
            name + " is longer than the limit of " + limit + " bytes of UTF-8. Set maxInputLength to change the"
                + " limit, up to " + TwdiwVerify.LARGEST_MAX_INPUT_LENGTH + ".");
    }
}
