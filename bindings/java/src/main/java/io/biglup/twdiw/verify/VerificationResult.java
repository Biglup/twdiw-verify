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

/**
 * What every result carries: whether the check succeeded, the result code as a name and as a number, a
 * sentence for people, and the JSON document the library wrote.
 *
 * <p>The results of the binding are {@link CredentialResult}, {@link PresentationResult} and
 * {@link StatusListResult}, and there are no others: the class cannot be extended outside the binding.
 *
 * <p>A result cannot be changed and can be shared between threads.
 *
 * <p>A result is safe to log: {@link #toString()} gives the type of the result, whether it is valid and the
 * result code, and nothing of the document. The document itself, which {@link #json()} and
 * {@link #jsonText()} give, holds what a credential discloses and is not for a log.
 */
public abstract class VerificationResult {
    /** Whether the check succeeded. */
    private final boolean valid;

    /** The name of the result code. */
    private final String error;

    /** The result code as a number. */
    private final int errorCode;

    /** A sentence that describes the result code. */
    private final String message;

    /** The document as the bytes the library wrote. */
    private final byte[] json;

    /** The document as a string. */
    private final String jsonText;

    /**
     * Creates a result from the members every document starts with.
     *
     * @param valid whether the check succeeded
     * @param error the name of the result code
     * @param errorCode the result code as a number
     * @param message a sentence that describes the result code
     * @param json the document as the bytes the library wrote, which the result keeps without copying
     * @param jsonText the document as a string
     */
    VerificationResult(boolean valid, String error, int errorCode, String message, byte[] json, String jsonText) {
        this.valid = valid;
        this.error = error;
        this.errorCode = errorCode;
        this.message = message;
        this.json = json;
        this.jsonText = jsonText;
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
    public final String error() {
        return error;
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
     * gives the same document for the same input, byte for byte.
     *
     * @return a copy of the bytes, never null
     */
    public final byte[] json() {
        return json.clone();
    }

    /**
     * Gets the JSON document as a string: the same bytes as {@link #json()}, decoded as UTF-8.
     *
     * @return the document, never null
     */
    public final String jsonText() {
        return jsonText;
    }

    /**
     * Describes the result for a log, such as {@code CredentialResult[valid=false,
     * error=TWDIW_ERROR_INVALID_SIGNATURE, errorCode=6]}. The text has the name of the class, {@link #valid()},
     * {@link #error()} and {@link #errorCode()}. It never has the document, a claim, an identifier of an
     * issuer or of a holder, or a key.
     *
     * @return the description, never null
     */
    @Override
    public final String toString() {
        return getClass().getSimpleName() + "[valid=" + valid + ", error=" + error + ", errorCode=" + errorCode
            + "]";
    }
}
