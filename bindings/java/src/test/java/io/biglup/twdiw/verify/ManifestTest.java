/*
 * \file ManifestTest.java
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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * Tests that the binding reproduces the shared test data byte for byte.
 */
class ManifestTest {
    /** Creates the tests. The test framework does so once for each test. */
    ManifestTest() {
    }

    /** The smallest number of cases the manifest is known to have, so that a manifest read short is noticed. */
    private static final int KNOWN_CASES = 126;

    /**
     * The manifest is read whole: it has the cases it is known to have, each under a name of its own, and
     * every operation among them.
     */
    @Test
    void readsEveryCaseOfTheManifest() {
        List<TestData.Case> cases = TestData.readCases();
        Set<String> names = new HashSet<>();
        Set<String> operations = new HashSet<>();

        for (TestData.Case entry : cases) {
            names.add(entry.name);
            operations.add(entry.operation);
        }

        assertTrue(cases.size() >= KNOWN_CASES, "The manifest has " + cases.size() + " cases.");
        assertEquals(cases.size(), names.size());
        assertEquals(Set.of("credential", "presentation", "status_list"), operations);
    }

    /**
     * Every case gives the expected document, byte for byte, with its texts handed over as strings and as
     * bytes.
     *
     * @return one test for each case of the manifest
     */
    @TestFactory
    Stream<DynamicTest> givesTheExpectedDocumentOfEveryCase() {
        return TestData.readCases().stream().map(entry -> dynamicTest(entry.name, () -> {
            byte[] expected = TestData.readBytes(entry.expected);

            for (boolean asBytes : new boolean[] {false, true}) {
                VerificationResult result = entry.run(entry.now, asBytes);

                assertArrayEquals(expected, result.json(), entry.name);
                assertEquals(new String(expected, StandardCharsets.UTF_8), result.jsonText(), entry.name);
                assertEquals(entry.result, result.errorName(), entry.name);
                assertEquals(entry.result.equals("TWDIW_SUCCESS"), result.valid(), entry.name);
                assertTrue(TestData.Case.holdsWhatWasVerified(result), entry.name);
            }
        }));
    }
}
