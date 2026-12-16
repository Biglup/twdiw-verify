/*
 * \file TwdiwInternalException.java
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
 * Thrown when the C library did what it never does: its one-time initialization failed, a call wrote no
 * document, or the document is not one the library writes.
 *
 * <p>This is a defect of the library or of the binding to report, not a fault of the texts or the options of
 * the call, and no input is meant to cause it. It is an exception and not a crash so that a service is not
 * stopped by it. The call verified nothing and is to be treated as a failure. The exception carries the result
 * code of the library and nothing from the input. A failed initialization is kept: every later call throws the
 * same exception.
 */
public final class TwdiwInternalException extends RuntimeException {
    /** The version of the serialized form. */
    private static final long serialVersionUID = 1L;

    /** The result code the library gave at the step that went wrong. */
    private final int code;

    /**
     * Creates the exception for a result code.
     *
     * @param code the result code the library gave at the step that went wrong
     */
    TwdiwInternalException(int code) {
        super("The library or the binding has a defect, which is not caused by the input. Result code: " + code + ".");

        this.code = code;
    }

    /**
     * Gets the result code the library gave at the step that went wrong.
     *
     * @return the result code. It is the code of success, 0, when the library reported success and what it
     *     wrote could not be used.
     */
    public int code() {
        return code;
    }
}
