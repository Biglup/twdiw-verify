/*
 * \file VerificationResult.java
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

import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * What every result carries: whether the check succeeded, the result code as a name and as a number, a
 * sentence for people, and the JSON document the library wrote.
 *
 * <p>The results of the binding are {@link CredentialResult}, {@link PresentationResult} and
 * {@link StatusListResult}, and there are no others: the class cannot be extended outside the binding.
 *
 * <p>A result cannot be changed and can be shared between threads.
 *
 * <p>A result is safe to print and to serialize. {@link #toString()} gives the type of the result, whether it
 * is valid and the result code. The fields of a result are the validity, the name of the result code, the
 * result code and the message, and for a status list whether the bit is set, and none of them holds anything
 * a credential discloses.
 *
 * <p>What a credential discloses is handed out by methods only: {@link #json()}, {@link #jsonText()} and the
 * method of each kind of result that gives the verified data. The document and the verified data are not
 * fields of the result, and no field of it leads to them: they are kept in a table that is keyed by the result
 * and lets go of them when the result is collected. Code that walks the fields of a result, as serializers
 * that go by fields and object dumpers do, finds the fields above and nothing else. Code that reads the
 * static state of this class, or that calls the methods, gets what they hold.
 *
 * <p>Two results are equal only when they are the same object.
 */
public abstract class VerificationResult {
    /**
     * What each result keeps out of its own fields. The keys are held weakly and compared by identity, and a
     * value never refers to its key, so an entry goes when its result is collected.
     */
    private static final Map<VerificationResult, Disclosed> VAULT = Collections.synchronizedMap(new WeakHashMap<>());

    /** Whether the check succeeded. */
    private final boolean valid;

    /** The name of the result code. */
    private final String errorName;

    /** The result code as a number. */
    private final int errorCode;

    /** A sentence that describes the result code. */
    private final String message;

    /**
     * Creates a result from the members every document starts with.
     *
     * @param valid whether the check succeeded
     * @param errorName the name of the result code
     * @param errorCode the result code as a number
     * @param message a sentence that describes the result code
     * @param json the document as the bytes the library wrote, which are kept without copying
     * @param jsonText the document as a string
     * @param verified the verified data, or null when the result is not valid or its kind has none. It must
     *     not lead back to the result.
     */
    VerificationResult(
        boolean valid,
        String errorName,
        int errorCode,
        String message,
        byte[] json,
        String jsonText,
        Object verified) {
        this.valid = valid;
        this.errorName = errorName;
        this.errorCode = errorCode;
        this.message = message;

        VAULT.put(this, new Disclosed(json, jsonText, verified));
    }

    /**
     * Tells whether the check succeeded.
     *
     * @return true only when the result code is {@code TWDIW_SUCCESS}
     */
    public final boolean valid() {
        return valid;
    }

    /**
     * Gets the name of the result code, such as {@code TWDIW_ERROR_INVALID_SIGNATURE}. It does not change
     * between versions of the library, so it can be compared.
     *
     * @return the name, never null
     */
    public final String errorName() {
        return errorName;
    }

    /**
     * Gets the result code as a number.
     *
     * @return the result code, which is 0 only when the check succeeded
     */
    public final int errorCode() {
        return errorCode;
    }

    /**
     * Gets a sentence that describes the result code. It is for people and may be reworded.
     *
     * @return the sentence, never null
     */
    public final String message() {
        return message;
    }

    /**
     * Gets the JSON document exactly as the library wrote it, as its UTF-8 bytes. Every binding of the library
     * gives the same document for the same input, byte for byte. The document of a valid result holds
     * everything the credential discloses, so logging it logs personal data.
     *
     * @return a copy of the bytes, never null
     */
    public final byte[] json() {
        return open().json.clone();
    }

    /**
     * Gets the JSON document as a string: the same bytes as {@link #json()}, decoded as UTF-8. The document of
     * a valid result holds everything the credential discloses, so logging it logs personal data.
     *
     * @return the document, never null
     */
    public final String jsonText() {
        return open().jsonText;
    }

    /**
     * Describes the result for a log, such as {@code CredentialResult[valid=false,
     * errorName=TWDIW_ERROR_INVALID_SIGNATURE, errorCode=6]}. The text has the name of the class, {@link #valid()},
     * {@link #errorName()} and {@link #errorCode()}. It never has the document, a claim, an identifier of an
     * issuer or of a holder, or a key.
     *
     * @return the description, never null
     */
    @Override
    public final String toString() {
        return getClass().getSimpleName() + "[valid=" + valid + ", errorName=" + errorName + ", errorCode="
            + errorCode + "]";
    }

    /**
     * Tells whether another object is this result. Two results are never equal, also when they were made from
     * the same text. The method cannot be overridden, because the table that keeps what a result discloses
     * finds a result by its identity.
     *
     * @param other the other object, or null
     * @return true only when {@code other} is this object
     */
    @Override
    public final boolean equals(Object other) {
        return this == other;
    }

    /**
     * Gets the hash code of the result, which is the one of its identity and has nothing to do with what the
     * result holds. The method cannot be overridden, for the reason {@link #equals(Object)} gives.
     *
     * @return the identity hash code
     */
    @Override
    public final int hashCode() {
        return System.identityHashCode(this);
    }

    /**
     * Gets the verified data of the result.
     *
     * @return the verified data, or null when the result is not valid or its kind has none
     */
    final Object verified() {
        return open().verified;
    }

    /**
     * Gets what the result keeps out of its own fields.
     *
     * @return the document and the verified data
     */
    private Disclosed open() {
        Disclosed disclosed = VAULT.get(this);

        if (disclosed == null) {
            throw new IllegalStateException("The result holds no document.");
        }

        return disclosed;
    }

    /**
     * What a result discloses only through its methods. It holds no reference to the result it belongs to.
     */
    private static final class Disclosed {
        /** The document as the bytes the library wrote. */
        private final byte[] json;

        /** The document as a string. */
        private final String jsonText;

        /** The verified data, or null when there is none. */
        private final Object verified;

        /**
         * Creates the disclosed part of a result.
         *
         * @param json the document as the bytes the library wrote
         * @param jsonText the document as a string
         * @param verified the verified data, or null
         */
        Disclosed(byte[] json, String jsonText, Object verified) {
            this.json = json;
            this.jsonText = jsonText;
            this.verified = verified;
        }
    }
}
