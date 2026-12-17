/*
 * \file PresentationResult.java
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

import java.util.Optional;

/**
 * The result of {@link TwdiwVerify#verifyPresentation(String, PresentationOptions)}.
 *
 * <p>A result cannot be changed and can be shared between threads.
 *
 * <p>A result is safe to print and to serialize: {@link #toString()} gives the name of this class,
 * {@link #valid()}, {@link #errorName()} and {@link #errorCode()}, and no field of the result leads to the
 * presentation, see {@link VerificationResult}. The presentation itself, which {@link #presentation()}
 * gives, is not safe to log: its fields hold what it discloses.
 */
public final class PresentationResult extends VerificationResult {
    /**
     * Creates the result of a presentation.
     *
     * @param valid whether the check succeeded
     * @param errorName the name of the result code
     * @param errorCode the result code as a number
     * @param message a sentence that describes the result code
     * @param json the document as the bytes the library wrote
     * @param jsonText the document as a string
     * @param presentation what the presentation says, or null when the result is not valid
     */
    PresentationResult(
        boolean valid,
        String errorName,
        int errorCode,
        String message,
        byte[] json,
        String jsonText,
        Presentation presentation) {
        super(valid, errorName, errorCode, message, json, jsonText, presentation);
    }

    /**
     * Gets what the presentation says.
     *
     * @return the presentation when the result is valid, and empty otherwise: a result holds nothing from a
     *     text the library refused. Never null.
     */
    public Optional<Presentation> presentation() {
        return Optional.ofNullable((Presentation) verified());
    }
}
