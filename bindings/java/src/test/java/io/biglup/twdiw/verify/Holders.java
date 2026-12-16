/*
 * \file Holders.java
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * The ways a value that is printed, logged or serialized holds a result.
 */
final class Holders {
    /** This class has only static members. */
    private Holders() {
    }

    /**
     * Gives every way a result is held: on its own, in a field of another object, public or private and
     * declared as a result or as an {@code Object}, in a bean, in a class made like a record, in a generic
     * class, in arrays, in a list, in a map as a value and as a key, in an {@code Optional}, nested inside
     * several of these, and captured by a function.
     *
     * @param result the result
     * @return the name of each way with the value that holds the result, in a fixed order
     */
    static Map<String, Object> hold(VerificationResult result) {
        Map<String, Object> holds = new LinkedHashMap<>();
        Map<String, List<Object>> nested = new LinkedHashMap<>();
        Map<VerificationResult, String> keyed = new LinkedHashMap<>();
        Map<String, VerificationResult> valued = new LinkedHashMap<>();

        nested.put("results", new ArrayList<>(List.of(1, new VerificationResult[] {result})));
        keyed.put(result, "result");
        valued.put("result", result);

        holds.put("the result itself", result);
        holds.put("a public field", new PublicField(result));
        holds.put("a private field", new PrivateField(result));
        holds.put("a public field declared as an Object", new PublicObjectField(result));
        holds.put("a private field declared as an Object", new PrivateObjectField(result));
        holds.put("a bean with a getter", new Bean(result));
        holds.put("a class made like a record", new RecordLike(1, result));
        holds.put("a generic class", new Box<>(result));
        holds.put("an array of results", new VerificationResult[] {result});
        holds.put("an array of objects", new Object[] {1, result});
        holds.put("a list", new ArrayList<>(List.of(result)));
        holds.put("a map value", valued);
        holds.put("a map key", keyed);
        holds.put("an Optional", Optional.of(result));
        holds.put("an array in a list in a map in a private field", new PrivateObjectField(nested));
        holds.put("a function that captured it", new Captured(() -> result));

        return holds;
    }

    /** Holds a result in a public field. */
    static final class PublicField {
        /** A number next to the result. */
        public final int count = 1;

        /** The result. */
        public final VerificationResult result;

        /**
         * Creates the holder.
         *
         * @param result the result
         */
        PublicField(VerificationResult result) {
            this.result = result;
        }
    }

    /** Holds a result in a private field. */
    static final class PrivateField {
        /** A number next to the result. */
        private final int count = 1;

        /** The result. */
        private final VerificationResult result;

        /**
         * Creates the holder.
         *
         * @param result the result
         */
        PrivateField(VerificationResult result) {
            this.result = result;
        }
    }

    /** Holds a value in a public field that is declared as an {@code Object}. */
    static final class PublicObjectField {
        /** The value. */
        public final Object value;

        /**
         * Creates the holder.
         *
         * @param value the value
         */
        PublicObjectField(Object value) {
            this.value = value;
        }
    }

    /** Holds a value in a private field that is declared as an {@code Object} and. */
    static final class PrivateObjectField {
        /** The value. */
        private final Object value;

        /**
         * Creates the holder.
         *
         * @param value the value
         */
        PrivateObjectField(Object value) {
            this.value = value;
        }
    }

    /** Holds a result the way a bean does: in a private field with a public getter. */
    public static final class Bean {
        /** The result. */
        private final VerificationResult result;

        /**
         * Creates the bean.
         *
         * @param result the result
         */
        Bean(VerificationResult result) {
            this.result = result;
        }

        /**
         * Gets the result.
         *
         * @return the result
         */
        public VerificationResult getResult() {
            return result;
        }
    }

    /** Holds a result the way a record does: in private final fields, each with a method of its name. */
    static final class RecordLike {
        /** A number next to the result. */
        private final int count;

        /** The result. */
        private final VerificationResult result;

        /**
         * Creates the holder.
         *
         * @param count a number next to the result
         * @param result the result
         */
        RecordLike(int count, VerificationResult result) {
            this.count = count;
            this.result = result;
        }

        /**
         * Gets the number.
         *
         * @return the number
         */
        public int count() {
            return count;
        }

        /**
         * Gets the result.
         *
         * @return the result
         */
        public VerificationResult result() {
            return result;
        }
    }

    /**
     * Holds a value in a field of a type parameter.
     *
     * @param <T> the type of the value
     */
    static final class Box<T> {
        /** The value. */
        private final T value;

        /**
         * Creates the holder.
         *
         * @param value the value
         */
        Box(T value) {
            this.value = value;
        }

        /**
         * Gets the value.
         *
         * @return the value
         */
        T value() {
            return value;
        }
    }

    /** Holds a function that gives a result, which the function captured. */
    static final class Captured {
        /** The function. */
        private final Supplier<VerificationResult> source;

        /**
         * Creates the holder.
         *
         * @param source the function
         */
        Captured(Supplier<VerificationResult> source) {
            this.source = source;
        }
    }
}
