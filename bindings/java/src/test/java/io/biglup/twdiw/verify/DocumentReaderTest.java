/*
 * \file DocumentReaderTest.java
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

import static io.biglup.twdiw.verify.TestData.readBytes;
import static io.biglup.twdiw.verify.TestData.readText;
import static io.biglup.twdiw.verify.TestData.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * Tests the reader of the documents, on its own, with documents the library never writes. The C library gives
 * none of them, so they are handed to the reader directly: each must be read or reported as a defect, and none
 * may make the reader fail in another way.
 */
class DocumentReaderTest {
    /** Creates the tests. The test framework does so once for each test. */
    DocumentReaderTest() {
    }

    /** A document that says a check failed. */
    private static final String REFUSED =
        "{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":12,\"message\":\"Expired.\"}";

    /** The first four members of a document that says a check succeeded. */
    private static final String ACCEPTED =
        "{\"valid\":true,\"error\":\"TWDIW_SUCCESS\",\"error_code\":0,\"message\":\"Successful operation.\"";

    /**
     * Checks that a document is reported as a defect by every reader, with the result code of the call and
     * with nothing of the document.
     *
     * @param json the document, or null for a call that wrote none
     */
    private static void assertDefect(byte[] json) {
        for (int code : new int[] {0, 12, -7, Integer.MIN_VALUE}) {
            TwdiwInternalException[] thrown = {
                assertThrows(TwdiwInternalException.class, () -> DocumentReader.readCredential(json, code)),
                assertThrows(TwdiwInternalException.class, () -> DocumentReader.readPresentation(json, code)),
                assertThrows(TwdiwInternalException.class, () -> DocumentReader.readStatusList(json, code)),
            };

            for (TwdiwInternalException defect : thrown) {
                assertEquals(code, defect.code());
                assertEquals(
                    "The library or the binding has a defect, which is not caused by the input. Result code: " + code
                        + ".",
                    defect.getMessage());
                assertEquals(null, defect.getCause());
            }
        }
    }

    /** A document that says a check failed is read, and the result keeps its bytes. */
    @Test
    void readsADocumentThatSaysACheckFailed() {
        byte[] json = utf8(REFUSED);
        CredentialResult credential = DocumentReader.readCredential(json, 12);
        PresentationResult presentation = DocumentReader.readPresentation(json, 12);
        StatusListResult statusList =
            DocumentReader.readStatusList(utf8(REFUSED.replace("}", ",\"set\":true}")), 12);

        assertFalse(credential.valid());
        assertEquals("TWDIW_ERROR_EXPIRED", credential.errorName());
        assertEquals(12, credential.errorCode());
        assertEquals("Expired.", credential.message());
        assertArrayEquals(json, credential.json());
        assertEquals(REFUSED, credential.jsonText());
        assertEquals(Optional.empty(), credential.credential());
        assertEquals(Optional.empty(), presentation.presentation());
        assertFalse(statusList.valid());
        assertTrue(statusList.set());
    }

    /** The bit of a status list document is read, and a document that calls a failed check clear is a defect. */
    @Test
    void readsTheBitOfAStatusListDocument() {
        assertFalse(DocumentReader.readStatusList(utf8(ACCEPTED + ",\"set\":false}"), 0).set());
        assertTrue(DocumentReader.readStatusList(utf8(ACCEPTED + ",\"set\":true}"), 0).set());
        assertTrue(DocumentReader.readStatusList(utf8(ACCEPTED + ",\"set\":true}"), 0).valid());
        assertThrows(
            TwdiwInternalException.class,
            () -> DocumentReader.readStatusList(utf8(REFUSED.replace("}", ",\"set\":false}")), 12));
        assertThrows(TwdiwInternalException.class, () -> DocumentReader.readStatusList(utf8(ACCEPTED + "}"), 0));
        assertThrows(
            TwdiwInternalException.class, () -> DocumentReader.readStatusList(utf8(ACCEPTED + ",\"set\":1}"), 0));
    }

    /** A call that wrote no document and a document the library never writes are defects, never another failure. */
    @Test
    void reportsADocumentTheLibraryNeverWritesAsADefect() {
        String[] documents = {
            "",
            "{}",
            "[]",
            "null",
            "{\"valid\":true}",
            ACCEPTED + "}",
            ACCEPTED,
            REFUSED + " ",
            " " + REFUSED,
            REFUSED + REFUSED,
            REFUSED.replace(",", ", "),
            REFUSED.replace("}", ",\"issuer\":\"a\"}"),
            REFUSED.replace("false", "true"),
            REFUSED.replace("12", "0"),
            REFUSED.replace("12", "12.0"),
            REFUSED.replace("12", "2147483648"),
            REFUSED.replace("12", "\"12\""),
            REFUSED.replace("\"valid\"", "\"Valid\""),
            REFUSED.replace("false", "0"),
            "{\"error\":\"TWDIW_ERROR_EXPIRED\",\"valid\":false,\"error_code\":12,\"message\":\"Expired.\"}",
            ACCEPTED.replace("\"error_code\":0", "\"error_code\":12") + "}",
            ACCEPTED + ",\"set\":false,\"set\":true}",
        };

        assertDefect(null);
        assertDefect(new byte[] {(byte) 0xff});
        assertDefect(new byte[] {'{', (byte) 0xc0, (byte) 0x80, '}'});
        assertDefect(new byte[] {'"', (byte) 0xed, (byte) 0xa0, (byte) 0x80, '"'});

        for (String document : documents) {
            assertDefect(utf8(document));
        }
    }

    /** A valid document is read, and the result keeps the very bytes it was read from. */
    @Test
    void readsAValidDocumentAndKeepsItsBytes() {
        byte[] json = readBytes("expected/credential_claim_white_space.json");
        CredentialResult result = DocumentReader.readCredential(json, 0);

        assertTrue(result.valid());
        assertArrayEquals(json, result.json());
        assertEquals(readText("expected/credential_claim_white_space.json"), result.jsonText());
        assertEquals(10, result.credential().orElseThrow().claims().size());
        assertSame(result.jsonText(), result.jsonText());
        assertThrows(TwdiwInternalException.class, () -> DocumentReader.readPresentation(json, 0));
        assertThrows(TwdiwInternalException.class, () -> DocumentReader.readStatusList(json, 0));
        assertTrue(
            DocumentReader.readPresentation(readBytes("expected/presentation_two_credentials.json"), 0).valid());
    }

    /** A document whose claim value is nested deeper than the library allows is a defect. */
    @Test
    void reportsAValueNestedDeeperThanTheLibraryAllowsAsADefect() {
        String document = readText("expected/credential_valid.json");
        String atLimit = "[".repeat(Json.MAX_CLAIM_DEPTH) + "]".repeat(Json.MAX_CLAIM_DEPTH);
        String beyond = document.replace("\"value\":\"gold\"", "\"value\":[" + atLimit + "]");

        assertTrue(document.contains("\"value\":\"gold\""));
        assertEquals(
            atLimit,
            DocumentReader.readCredential(utf8(document.replace("\"value\":\"gold\"", "\"value\":" + atLimit)), 0)
                .credential()
                .orElseThrow()
                .claims()
                .get(2)
                .rawValue());
        assertThrows(TwdiwInternalException.class, () -> DocumentReader.readCredential(utf8(beyond), 0));
    }

    /**
     * A valid document that is cut at every character, and that has every character replaced, is read or
     * reported as a defect. Nothing else is thrown.
     */
    @Test
    void readsOrReportsEveryDamagedDocument() {
        String[] documents = {
            readText("expected/credential_claim_white_space.json"),
            readText("expected/presentation_valid.json"),
            readText("expected/status_list_clear.json"),
        };
        char[] replacements = {'"', '\\', '{', '}', '[', ']', ',', ':', '0', 'e', ' ', '\u0000', '\ud800'};
        int read = 0;
        int refused = 0;

        for (String document : documents) {
            for (int position = 0; position < document.length(); position++) {
                StringBuilder damaged = new StringBuilder(document);

                if (readsOrReports(document.substring(0, position))) {
                    read++;
                } else {
                    refused++;
                }

                damaged.setCharAt(position, replacements[position % replacements.length]);

                if (readsOrReports(damaged.toString())) {
                    read++;
                } else {
                    refused++;
                }
            }
        }

        assertTrue(refused > read, read + " documents were read and " + refused + " refused.");
    }

    /**
     * Hands a document to the three readers.
     *
     * @param document the document
     * @return true when at least one reader read it, false when all three reported a defect
     */
    private static boolean readsOrReports(String document) {
        byte[] json = utf8(document);
        boolean isRead = false;

        try {
            DocumentReader.readCredential(json, 0);
            isRead = true;
        } catch (TwdiwInternalException defect) {
            assertEquals(0, defect.code());
        }

        try {
            DocumentReader.readPresentation(json, 0);
            isRead = true;
        } catch (TwdiwInternalException defect) {
            assertEquals(0, defect.code());
        }

        try {
            DocumentReader.readStatusList(json, 0);
            isRead = true;
        } catch (TwdiwInternalException defect) {
            assertEquals(0, defect.code());
        }

        return isRead;
    }
}
