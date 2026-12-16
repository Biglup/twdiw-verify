/*
 * \file TestData.java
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

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Reads the shared test data and runs its cases through the binding.
 *
 * <p>The folder that holds the test data is given by the build, in the system property
 * {@code twdiw.verify.root}: the root of the repository, or the vendor folder of a source bundle.
 */
final class TestData {
    /** The time the samples of the shared test data are valid at. */
    static final long NOW = 1781000000L;

    /** The audience the presentation of the shared test data was made for. */
    static final String AUDIENCE = "https://verifier.example/api/oidvp/response";

    /** The nonce the presentation of the shared test data carries. */
    static final String NONCE = "n-0S6_WzA2Mj";

    /** This class has only static members. */
    private TestData() {
    }

    /**
     * Gets the folder that holds the C sources, the shared test data and the VERSION file.
     *
     * @return the folder
     */
    static Path root() {
        String root = System.getProperty("twdiw.verify.root");

        if (root == null) {
            throw new IllegalStateException("The system property twdiw.verify.root is not set.");
        }

        return Paths.get(root);
    }

    /**
     * Reads a file of the shared test data without the line feed that ends it.
     *
     * @param name the name of the file, relative to the testdata folder
     * @return the value the file holds, as bytes
     */
    static byte[] readBytes(String name) {
        try {
            byte[] bytes = Files.readAllBytes(root().resolve("testdata").resolve(name));

            if (bytes.length == 0 || bytes[bytes.length - 1] != '\n') {
                throw new IllegalStateException("The file " + name + " does not end with a line feed.");
            }

            return Arrays.copyOf(bytes, bytes.length - 1);
        } catch (IOException failure) {
            throw new UncheckedIOException(failure);
        }
    }

    /**
     * Reads a file of the shared test data as a string, without the line feed that ends it.
     *
     * @param name the name of the file, relative to the testdata folder
     * @return the value the file holds
     */
    static String readText(String name) {
        return new String(readBytes(name), StandardCharsets.UTF_8);
    }

    /**
     * Encodes a string as UTF-8.
     *
     * @param text the string, or null
     * @return the bytes, or null for null
     */
    static byte[] utf8(String text) {
        return text == null ? null : text.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Reads the cases of the manifest, with the reader the binding reads its documents with.
     *
     * @return the cases, in the order of the manifest
     */
    static List<Case> readCases() {
        try {
            ClaimValue manifest = Json.parse(readText("manifest.json"));
            List<Case> cases = new ArrayList<>();

            for (ClaimValue entry : member(manifest, "cases").asArray().orElseThrow()) {
                cases.add(new Case(entry));
            }

            return cases;
        } catch (MalformedDocumentException malformed) {
            throw new IllegalStateException("The manifest is not JSON.", malformed);
        }
    }

    /**
     * Gets one case of the manifest.
     *
     * @param name the name of the case
     * @return the case
     */
    static Case getCase(String name) {
        return readCases().stream()
            .filter(candidate -> candidate.name.equals(name))
            .findFirst()
            .orElseThrow(() -> new IllegalStateException("The manifest has no case " + name + "."));
    }

    /**
     * Gets a member of a JSON object.
     *
     * @param object the object
     * @param name the name of the member
     * @return the value of the first member with that name
     */
    static ClaimValue member(ClaimValue object, String name) {
        return object.asObject().orElseThrow().stream()
            .filter(candidate -> candidate.name().equals(name))
            .map(ClaimValue.Member::value)
            .findFirst()
            .orElseThrow(() -> new IllegalStateException("The object has no member " + name + "."));
    }

    /** One case of the shared test data, as testdata/README.md describes it. */
    static final class Case {
        /** The name of the case. */
        final String name;

        /** The function to call: credential, presentation or status_list. */
        final String operation;

        /** The file that holds the credential, the presentation or the status list. */
        final String input;

        /** The current time. */
        final long now;

        /** The clock skew. */
        final long clockSkew;

        /** The expected audience, or null. */
        final String audience;

        /** The expected nonce, or null. */
        final String nonce;

        /** Whether the audience check is skipped. */
        final boolean skipAudienceCheck;

        /** Whether the nonce check is skipped. */
        final boolean skipNonceCheck;

        /** The file that holds the key, or null. */
        final String key;

        /** The key id, or null. */
        final String keyId;

        /** The address of the list in the status entry, or null. */
        final String statusList;

        /** The index of the status entry, or null. */
        final String statusIndex;

        /** The purpose of the status entry, or null. */
        final String statusPurpose;

        /** The name of the result code the case was built for. */
        final String result;

        /** The file that holds the expected output. */
        final String expected;

        /**
         * Reads a case from its object in the manifest.
         *
         * @param entry the object
         */
        private Case(ClaimValue entry) {
            name = string(entry, "name");
            operation = string(entry, "operation");
            input = string(entry, "input");
            now = member(entry, "now").asLong().orElseThrow();
            clockSkew = member(entry, "clock_skew").asLong().orElseThrow();
            audience = string(entry, "audience");
            nonce = string(entry, "nonce");
            skipAudienceCheck = member(entry, "skip_audience_check").asBoolean().orElseThrow();
            skipNonceCheck = member(entry, "skip_nonce_check").asBoolean().orElseThrow();
            key = string(entry, "key");
            keyId = string(entry, "key_id");
            statusList = string(entry, "status_list");
            statusIndex = string(entry, "status_index");
            statusPurpose = string(entry, "status_purpose");
            result = string(entry, "result");
            expected = string(entry, "expected");
        }

        /**
         * Reads a member that is a string or null.
         *
         * @param entry the object of the case
         * @param name the name of the member
         * @return the string, or null
         */
        private static String string(ClaimValue entry, String name) {
            ClaimValue value = member(entry, name);

            return value.isNull() ? null : value.asString().orElseThrow();
        }

        /**
         * Runs the case with every text as a string.
         *
         * @return the result
         */
        VerificationResult run() {
            return run(now, false);
        }

        /**
         * Runs the case at another time or with every text as bytes.
         *
         * @param time the current time
         * @param asBytes whether the texts are handed over as bytes and not as strings
         * @return the result
         */
        VerificationResult run(long time, boolean asBytes) {
            switch (operation) {
                case "credential":
                    return runCredential(time, asBytes);
                case "presentation":
                    return runPresentation(time, asBytes);
                case "status_list":
                    return runStatusList(time, asBytes);
                default:
                    throw new IllegalStateException("The case " + name + " has the operation " + operation + ".");
            }
        }

        /**
         * Tells whether a result holds what was verified exactly when it is valid.
         *
         * @param result the result of the case
         * @return true when the verified data is there for a valid result and absent otherwise. For a status
         *     list, true when the bit is not reported as clear by a check that failed.
         */
        static boolean holdsWhatWasVerified(VerificationResult result) {
            if (result instanceof CredentialResult) {
                return ((CredentialResult) result).credential().isPresent() == result.valid();
            }

            if (result instanceof PresentationResult) {
                return ((PresentationResult) result).presentation().isPresent() == result.valid();
            }

            return result.valid() || ((StatusListResult) result).set();
        }

        /**
         * Runs a case of a credential.
         *
         * @param time the current time
         * @param asBytes whether the credential is handed over as bytes
         * @return the result
         */
        private CredentialResult runCredential(long time, boolean asBytes) {
            CredentialOptions options = CredentialOptions.builder().now(time).clockSkew(clockSkew).build();

            return asBytes
                ? TwdiwVerify.verifyCredential(readBytes(input), options)
                : TwdiwVerify.verifyCredential(readText(input), options);
        }

        /**
         * Runs a case of a presentation.
         *
         * @param time the current time
         * @param asBytes whether the texts are handed over as bytes
         * @return the result
         */
        private PresentationResult runPresentation(long time, boolean asBytes) {
            PresentationOptions.Builder builder = PresentationOptions.builder()
                .skipAudienceCheck(skipAudienceCheck)
                .skipNonceCheck(skipNonceCheck)
                .now(time)
                .clockSkew(clockSkew);

            if (audience != null && asBytes) {
                builder.audience(utf8(audience));
            } else if (audience != null) {
                builder.audience(audience);
            }

            if (nonce != null && asBytes) {
                builder.nonce(utf8(nonce));
            } else if (nonce != null) {
                builder.nonce(nonce);
            }

            return asBytes
                ? TwdiwVerify.verifyPresentation(readBytes(input), builder.build())
                : TwdiwVerify.verifyPresentation(readText(input), builder.build());
        }

        /**
         * Runs a case of a status list.
         *
         * @param time the current time
         * @param asBytes whether the texts are handed over as bytes
         * @return the result
         */
        private StatusListResult runStatusList(long time, boolean asBytes) {
            StatusListOptions.Builder builder = StatusListOptions.builder().now(time).clockSkew(clockSkew);

            if (keyId != null && asBytes) {
                builder.keyId(utf8(keyId));
            } else if (keyId != null) {
                builder.keyId(keyId);
            }

            return asBytes
                ? TwdiwVerify.checkStatusList(
                    readBytes(input),
                    readBytes(key),
                    utf8(statusList),
                    utf8(statusIndex),
                    utf8(statusPurpose),
                    builder.build())
                : TwdiwVerify.checkStatusList(
                    readText(input), readText(key), statusList, statusIndex, statusPurpose, builder.build());
        }
    }
}
