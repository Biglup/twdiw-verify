/*
 * \file StatusListResult.java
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
 * The result of {@link TwdiwVerify#checkStatusList(String, String, String, String, String, StatusListOptions)}.
 *
 * <p>{@link #valid()} tells whether the check itself succeeded, whatever the bit is, and {@link #set()} tells
 * the bit. A caller that reads {@code set()} alone fails closed.
 *
 * <p>A result cannot be changed and can be shared between threads.
 *
 * <p>A result is safe to print and to serialize: {@link #toString()} gives the name of this class,
 * {@link #valid()}, {@link #errorName()} and {@link #errorCode()}, and no field of the result leads to the
 * document, see {@link VerificationResult}. A serializer that goes by fields writes {@link #set()} as well.
 */
public final class StatusListResult extends VerificationResult {
    /** Whether the bit of the entry is set, or the check failed. */
    private final boolean set;

    /**
     * Creates the result of a status list check.
     *
     * @param valid whether the check succeeded
     * @param errorName the name of the result code
     * @param errorCode the result code as a number
     * @param message a sentence that describes the result code
     * @param json the document as the bytes the library wrote
     * @param jsonText the document as a string
     * @param set whether the bit of the entry is set, or the check failed
     */
    StatusListResult(
        boolean valid,
        String errorName,
        int errorCode,
        String message,
        byte[] json,
        String jsonText,
        boolean set) {
        super(valid, errorName, errorCode, message, json, jsonText, null);

        this.set = set;
    }

    /**
     * Tells whether the bit of the status entry is set, which means revoked in a revocation list and suspended
     * in a suspension list.
     *
     * @return false only when the check succeeded and the bit is 0. On every failure it is true: the status is
     *     then not known, which is a reason not to accept the credential.
     */
    public boolean set() {
        return set;
    }
}
