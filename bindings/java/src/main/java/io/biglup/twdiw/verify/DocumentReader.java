/*
 * \file DocumentReader.java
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

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Reads the JSON documents the library writes into the results of the binding.
 *
 * <p>A document is read strictly: its members must be the ones the library writes, in the order it writes
 * them, with no white space between them. Anything else is not a document of the library, and is reported as a
 * {@link TwdiwInternalException} with the result code of the call and with nothing of the document.
 */
final class DocumentReader {
    /**
     * Reads what follows the first four members of a document into a result.
     *
     * @param <T> the type of the result
     */
    @FunctionalInterface
    private interface Body<T> {
        /**
         * Reads the rest of a document, up to and including the brace that closes it.
         *
         * @param json the reader, which stands after the first four members
         * @param start the first four members
         * @return the result
         * @throws MalformedDocumentException when the rest is not what the library writes
         */
        T read(Json json, Start start) throws MalformedDocumentException;
    }

    /** The members every document starts with, and the document itself. */
    private static final class Start {
        /** Whether the check succeeded. */
        private final boolean valid;

        /** The name of the result code. */
        private final String errorName;

        /** The result code as a number. */
        private final int errorCode;

        /** A sentence that describes the result code. */
        private final String message;

        /** The document as the bytes the library wrote. */
        private final byte[] bytes;

        /** The document as a string. */
        private final String text;

        /**
         * Keeps the first four members of a document.
         *
         * @param valid whether the check succeeded
         * @param errorName the name of the result code
         * @param errorCode the result code as a number
         * @param message a sentence that describes the result code
         * @param bytes the document as the bytes the library wrote
         * @param text the document as a string
         */
        private Start(boolean valid, String errorName, int errorCode, String message, byte[] bytes, String text) {
            this.valid = valid;
            this.errorName = errorName;
            this.errorCode = errorCode;
            this.message = message;
            this.bytes = bytes;
            this.text = text;
        }
    }

    /** This class has only static members. */
    private DocumentReader() {
    }

    /**
     * Reads the document the library writes for a credential.
     *
     * @param json the document, which the result keeps without copying, or null when the call wrote none
     * @param code the result code of the call
     * @return the result
     * @throws TwdiwInternalException when there is no document or it is not one the library writes
     */
    static CredentialResult readCredential(byte[] json, int code) {
        return read(json, code, (reader, start) -> {
            Credential credential = null;

            if (start.valid) {
                reader.expect(',');
                credential = readCredentialMembers(reader);
            }

            reader.expect('}');

            return new CredentialResult(
                start.valid, start.errorName, start.errorCode, start.message, start.bytes, start.text, credential);
        });
    }

    /**
     * Reads the document the library writes for a presentation.
     *
     * @param json the document, which the result keeps without copying, or null when the call wrote none
     * @param code the result code of the call
     * @return the result
     * @throws TwdiwInternalException when there is no document or it is not one the library writes
     */
    static PresentationResult readPresentation(byte[] json, int code) {
        return read(json, code, (reader, start) -> {
            Presentation presentation = null;

            if (start.valid) {
                reader.expect(',');
                presentation = readPresentationMembers(reader);
            }

            reader.expect('}');

            return new PresentationResult(
                start.valid, start.errorName, start.errorCode, start.message, start.bytes, start.text, presentation);
        });
    }

    /**
     * Reads the document the library writes for a status list check.
     *
     * <p>The library writes {@code set} as true whenever the check failed. A document that says otherwise is
     * not one it writes, so a result never tells that a bit is clear when the check did not succeed.
     *
     * @param json the document, which the result keeps without copying, or null when the call wrote none
     * @param code the result code of the call
     * @return the result
     * @throws TwdiwInternalException when there is no document or it is not one the library writes
     */
    static StatusListResult readStatusList(byte[] json, int code) {
        return read(json, code, (reader, start) -> {
            reader.expect(',');
            reader.expectName("set");

            boolean set = reader.bool();

            reader.expect('}');

            if (!start.valid && !set) {
                throw new MalformedDocumentException();
            }

            return new StatusListResult(
                start.valid, start.errorName, start.errorCode, start.message, start.bytes, start.text, set);
        });
    }

    /**
     * Reads a document: the members every document starts with, and whatever {@code body} reads from the
     * rest.
     *
     * @param <T> the type of the result
     * @param json the document, or null when the call wrote none
     * @param code the result code of the call
     * @param body reads what follows the first four members
     * @return the result
     * @throws TwdiwInternalException when there is no document, it is not UTF-8, or it is not one the library
     *     writes
     */
    private static <T> T read(byte[] json, int code, Body<T> body) {
        if (json == null) {
            throw new TwdiwInternalException(code);
        }

        try {
            String text = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(json))
                .toString();
            Json reader = new Json(text, false);

            reader.expect('{');
            reader.expectName("valid");

            boolean valid = reader.bool();

            reader.expect(',');
            reader.expectName("error");

            String errorName = reader.string();

            reader.expect(',');
            reader.expectName("error_code");

            long errorCode = reader.integer();

            reader.expect(',');
            reader.expectName("message");

            String message = reader.string();

            if (errorCode != (int) errorCode || valid != (errorCode == NativeLibrary.SUCCESS)) {
                throw new MalformedDocumentException();
            }

            T result = body.read(reader, new Start(valid, errorName, (int) errorCode, message, json, text));

            reader.expectEnd();

            return result;
        } catch (CharacterCodingException | MalformedDocumentException malformed) {
            throw new TwdiwInternalException(code);
        }
    }

    /**
     * Reads the members of a credential, from {@code issuer} to {@code claims}: of the document of a
     * credential, or of one credential of a presentation.
     *
     * @param json the reader, which stands at the name of the first member
     * @return the credential
     * @throws MalformedDocumentException when the members are not the ones the library writes
     */
    private static Credential readCredentialMembers(Json json) throws MalformedDocumentException {
        String issuer = readString(json, "issuer");
        String subject = readString(json, "subject");
        String id = readString(json, "id");
        long notBefore = readInteger(json, "not_before");
        long expiresAt = readInteger(json, "expires_at");
        List<String> types = new ArrayList<>();
        List<StatusEntry> status = new ArrayList<>();
        List<Claim> claims = new ArrayList<>();

        json.expectName("types");
        json.expect('[');

        if (!json.consume(']')) {
            do {
                types.add(json.string());
            } while (json.consume(','));

            json.expect(']');
        }

        json.expect(',');
        json.expectName("schema");

        String schema = consumeNull(json) ? null : json.string();

        json.expect(',');
        json.expectName("status");
        json.expect('[');

        if (!json.consume(']')) {
            do {
                status.add(readStatusEntry(json));
            } while (json.consume(','));

            json.expect(']');
        }

        json.expect(',');

        String holderPublicKey = readString(json, "holder_public_key");

        json.expectName("claims");
        json.expect('[');

        if (!json.consume(']')) {
            do {
                claims.add(readClaim(json));
            } while (json.consume(','));

            json.expect(']');
        }

        return new Credential(
            issuer, subject, id, notBefore, expiresAt, types, schema, status, holderPublicKey, claims);
    }

    /**
     * Reads the members of a presentation, from {@code holder} to {@code credentials}.
     *
     * @param json the reader, which stands at the name of the first member
     * @return the presentation
     * @throws MalformedDocumentException when the members are not the ones the library writes
     */
    private static Presentation readPresentationMembers(Json json) throws MalformedDocumentException {
        String holder = readString(json, "holder");
        String audience = readString(json, "audience");
        String nonce = readString(json, "nonce");
        String id = readString(json, "id");
        long notBefore = readInteger(json, "not_before");
        long expiresAt = readInteger(json, "expires_at");
        String holderPublicKey = readString(json, "holder_public_key");
        List<Credential> credentials = new ArrayList<>();

        json.expectName("credentials");
        json.expect('[');

        if (!json.consume(']')) {
            do {
                json.expect('{');
                credentials.add(readCredentialMembers(json));
                json.expect('}');
            } while (json.consume(','));

            json.expect(']');
        }

        return new Presentation(
            holder, audience, nonce, id, notBefore, expiresAt, holderPublicKey, credentials);
    }

    /**
     * Reads one status entry.
     *
     * @param json the reader, which stands at the brace that opens the entry
     * @return the status entry
     * @throws MalformedDocumentException when the entry is not what the library writes
     */
    private static StatusEntry readStatusEntry(Json json) throws MalformedDocumentException {
        json.expect('{');

        String list = readString(json, "list");
        String index = readString(json, "index");

        json.expectName("purpose");

        String purpose = json.string();

        json.expect('}');

        return new StatusEntry(list, index, purpose);
    }

    /**
     * Reads one claim, keeping its value as text as well.
     *
     * @param json the reader, which stands at the brace that opens the claim
     * @return the claim
     * @throws MalformedDocumentException when the claim is not what the library writes
     */
    private static Claim readClaim(Json json) throws MalformedDocumentException {
        json.expect('{');

        String name = readString(json, "name");

        json.expectName("value");

        int start = json.position();
        ClaimValue value = json.value(0);
        String rawValue = json.textFrom(start);

        json.expect('}');

        return new Claim(name, value, rawValue);
    }

    /**
     * Reads a member whose value is a string, and the comma after it.
     *
     * @param json the reader, which stands at the name of the member
     * @param name the name the member must have
     * @return the string
     * @throws MalformedDocumentException when the member is not what the library writes
     */
    private static String readString(Json json, String name) throws MalformedDocumentException {
        json.expectName(name);

        String value = json.string();

        json.expect(',');

        return value;
    }

    /**
     * Reads a member whose value is a whole number, and the comma after it.
     *
     * @param json the reader, which stands at the name of the member
     * @param name the name the member must have
     * @return the number
     * @throws MalformedDocumentException when the member is not what the library writes
     */
    private static long readInteger(Json json, String name) throws MalformedDocumentException {
        json.expectName(name);

        long value = json.integer();

        json.expect(',');

        return value;
    }

    /**
     * Reads the literal {@code null} if it is next.
     *
     * @param json the reader
     * @return true when the literal was next and has been read
     * @throws MalformedDocumentException when the text ends
     */
    private static boolean consumeNull(Json json) throws MalformedDocumentException {
        if (json.consume('n')) {
            json.expect('u');
            json.expect('l');
            json.expect('l');

            return true;
        }

        return false;
    }
}
