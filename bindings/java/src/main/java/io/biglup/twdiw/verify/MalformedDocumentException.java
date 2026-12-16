/*
 * \file MalformedDocumentException.java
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
 * Thrown by the reader of the binding for a text that is not JSON, or not a document the library writes.
 *
 * <p>It never leaves the binding: a call turns it into a {@link TwdiwInternalException}. It carries no
 * message, so nothing of the text it was thrown for travels with it.
 */
final class MalformedDocumentException extends Exception {
    /** The version of the serialized form. */
    private static final long serialVersionUID = 1L;

    /** Creates the exception. No stack trace is kept, because where the reader stopped tells nothing. */
    MalformedDocumentException() {
        super(null, null, false, false);
    }
}
