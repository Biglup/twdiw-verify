/*
 * \file ClaimValue.java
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
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalLong;

/**
 * A JSON value: what the value of a claim is read into.
 *
 * <p>The value of a claim is JSON the issuer wrote. Reading it keeps everything JSON can say but the exact
 * text of a number: one with a fraction or an exponent, and a whole one that does not fit in a {@code long},
 * becomes a {@code double}, which loses digits or becomes infinite outside the range of a double. Read
 * {@link Claim#rawValue()} when the value is needed exactly.
 *
 * <p>A value says what it is with {@link #kind()}, and each of the other methods gives its content when it is
 * of the matching kind and an empty answer otherwise. The class is written this way, as one class with a
 * kind, because the binding runs on Java 11, which has neither sealed types nor records.
 *
 * <p>A value cannot be changed and can be shared between threads.
 */
public final class ClaimValue {
    /** What a JSON value is. */
    public enum Kind {
        /** The literal {@code null}. */
        NULL,

        /** The literal {@code true} or {@code false}. */
        BOOLEAN,

        /** A number without a fraction and without an exponent that fits in a {@code long}. */
        INTEGER,

        /** Every other number, as the nearest {@code double}. A number beyond its range is an infinity. */
        FLOAT,

        /** A string, with its escape sequences decoded. */
        STRING,

        /** An array, with its elements in order. */
        ARRAY,

        /** An object, with its members in the order they were written. */
        OBJECT
    }

    /** The value {@code null}. */
    private static final ClaimValue NULL_VALUE = new ClaimValue(Kind.NULL, false, 0, 0.0, null, null, null);

    /** The value {@code true}. */
    private static final ClaimValue TRUE_VALUE = new ClaimValue(Kind.BOOLEAN, true, 0, 0.0, null, null, null);

    /** The value {@code false}. */
    private static final ClaimValue FALSE_VALUE = new ClaimValue(Kind.BOOLEAN, false, 0, 0.0, null, null, null);

    /** What the value is. */
    private final Kind kind;

    /** The content of a boolean. */
    private final boolean booleanValue;

    /** The content of a whole number. */
    private final long longValue;

    /** The content of any other number. */
    private final double doubleValue;

    /** The content of a string, or null for another kind. */
    private final String stringValue;

    /** The elements of an array, or null for another kind. */
    private final List<ClaimValue> elements;

    /** The members of an object, or null for another kind. */
    private final List<Member> members;

    /**
     * Creates a value of a kind with its content. The content of the other kinds is left at nothing.
     *
     * @param kind what the value is
     * @param booleanValue the content of a boolean
     * @param longValue the content of a whole number
     * @param doubleValue the content of any other number
     * @param stringValue the content of a string, or null
     * @param elements the elements of an array, which the value keeps as they are, or null
     * @param members the members of an object, which the value keeps as they are, or null
     */
    private ClaimValue(
        Kind kind,
        boolean booleanValue,
        long longValue,
        double doubleValue,
        String stringValue,
        List<ClaimValue> elements,
        List<Member> members) {
        this.kind = kind;
        this.booleanValue = booleanValue;
        this.longValue = longValue;
        this.doubleValue = doubleValue;
        this.stringValue = stringValue;
        this.elements = elements;
        this.members = members;
    }

    /**
     * Gives the value {@code null}.
     *
     * @return the value
     */
    static ClaimValue ofNull() {
        return NULL_VALUE;
    }

    /**
     * Gives the value of a boolean.
     *
     * @param value the boolean
     * @return the value
     */
    static ClaimValue ofBoolean(boolean value) {
        return value ? TRUE_VALUE : FALSE_VALUE;
    }

    /**
     * Gives the value of a whole number.
     *
     * @param value the number
     * @return the value
     */
    static ClaimValue ofInteger(long value) {
        return new ClaimValue(Kind.INTEGER, false, value, 0.0, null, null, null);
    }

    /**
     * Gives the value of a number that is not a whole number of 64 bits.
     *
     * @param value the number
     * @return the value
     */
    static ClaimValue ofFloat(double value) {
        return new ClaimValue(Kind.FLOAT, false, 0, value, null, null, null);
    }

    /**
     * Gives the value of a string.
     *
     * @param value the string
     * @return the value
     */
    static ClaimValue ofString(String value) {
        return new ClaimValue(Kind.STRING, false, 0, 0.0, value, null, null);
    }

    /**
     * Gives the value of an array.
     *
     * @param elements the elements, which are copied
     * @return the value
     */
    static ClaimValue ofArray(List<ClaimValue> elements) {
        return new ClaimValue(
            Kind.ARRAY, false, 0, 0.0, null, Collections.unmodifiableList(new ArrayList<>(elements)), null);
    }

    /**
     * Gives the value of an object.
     *
     * @param members the members, which are copied
     * @return the value
     */
    static ClaimValue ofObject(List<Member> members) {
        return new ClaimValue(
            Kind.OBJECT, false, 0, 0.0, null, null, Collections.unmodifiableList(new ArrayList<>(members)));
    }

    /**
     * Tells what the value is.
     *
     * @return the kind, never null
     */
    public Kind kind() {
        return kind;
    }

    /**
     * Tells whether the value is the literal {@code null}.
     *
     * @return true when it is
     */
    public boolean isNull() {
        return kind == Kind.NULL;
    }

    /**
     * Gives the boolean when the value is {@code true} or {@code false}.
     *
     * @return the boolean, or empty for another kind. Never null.
     */
    public Optional<Boolean> asBoolean() {
        return kind == Kind.BOOLEAN ? Optional.of(booleanValue) : Optional.empty();
    }

    /**
     * Gives the number when the value is a whole number that fits in a {@code long}.
     *
     * @return the number, or empty for another kind. Never null.
     */
    public OptionalLong asLong() {
        return kind == Kind.INTEGER ? OptionalLong.of(longValue) : OptionalLong.empty();
    }

    /**
     * Gives the number when the value is one. A whole number is converted to the nearest {@code double}.
     *
     * @return the number, or empty for another kind. Never null.
     */
    public OptionalDouble asDouble() {
        if (kind == Kind.INTEGER) {
            return OptionalDouble.of((double) longValue);
        }

        return kind == Kind.FLOAT ? OptionalDouble.of(doubleValue) : OptionalDouble.empty();
    }

    /**
     * Gives the string when the value is one.
     *
     * @return the string, or empty for another kind. Never null.
     */
    public Optional<String> asString() {
        return Optional.ofNullable(stringValue);
    }

    /**
     * Gives the elements when the value is an array.
     *
     * @return the elements in order, as a list that cannot be changed, or empty for another kind. Never null.
     */
    public Optional<List<ClaimValue>> asArray() {
        return Optional.ofNullable(elements);
    }

    /**
     * Gives the members when the value is an object.
     *
     * @return the members in the order they were written, as a list that cannot be changed, or empty for
     *     another kind. A member name that is repeated stays repeated. Never null.
     */
    public Optional<List<Member>> asObject() {
        return Optional.ofNullable(members);
    }

    /**
     * One member of a JSON object: a name and a value.
     *
     * <p>A member cannot be changed and can be shared between threads.
     */
    public static final class Member {
        /** The name of the member. */
        private final String name;

        /** The value of the member. */
        private final ClaimValue value;

        /**
         * Creates a member.
         *
         * @param name the name of the member
         * @param value the value of the member
         */
        Member(String name, ClaimValue value) {
            this.name = name;
            this.value = value;
        }

        /**
         * Gets the name of the member.
         *
         * @return the name, with its escape sequences decoded. Never null.
         */
        public String name() {
            return name;
        }

        /**
         * Gets the value of the member.
         *
         * @return the value, never null
         */
        public ClaimValue value() {
            return value;
        }
    }
}
