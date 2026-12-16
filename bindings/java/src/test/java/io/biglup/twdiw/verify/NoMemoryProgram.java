/*
 * \file NoMemoryProgram.java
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

import java.util.Arrays;

/**
 * A program that asks for more memory than its address space has. {@link MemoryTest} starts it with the
 * address space limited, because a limit cannot be put on the program that runs the tests.
 */
final class NoMemoryProgram {
    /** What the program prints once the Java virtual machine runs within the limit. */
    static final String STARTED = "started";

    /** What the program prints when every call did what it must. */
    static final String PASSED = "passed";

    /** This class has only static members. */
    private NoMemoryProgram() {
    }

    /**
     * Verifies the largest presentation the input limit allows, whose buffers do not fit in the address space,
     * and then a credential, three times over.
     *
     * @param arguments not used
     */
    public static void main(String[] arguments) {
        byte[] largest = new byte[TwdiwVerify.LARGEST_MAX_INPUT_LENGTH];
        byte[] credential = TestData.readBytes("inputs/credential.txt");
        PresentationOptions options = PresentationOptions.builder()
            .skipAudienceCheck(true)
            .skipNonceCheck(true)
            .now(TestData.NOW)
            .maxInputLength(TwdiwVerify.LARGEST_MAX_INPUT_LENGTH)
            .build();
        CredentialOptions credentialOptions = CredentialOptions.builder().now(TestData.NOW).build();
        boolean isPassed = TwdiwVerify.verifyCredential(credential, credentialOptions).valid();

        Arrays.fill(largest, (byte) 'a');
        System.out.println(STARTED);

        for (int round = 0; round < 3; round++) {
            try {
                TwdiwVerify.verifyPresentation(largest, options);
                isPassed = false;
            } catch (OutOfMemoryError noMemory) {
                isPassed = isPassed && noMemory.getMessage().startsWith("There is no memory for the buffers");
            }

            isPassed = isPassed && TwdiwVerify.verifyCredential(credential, credentialOptions).valid();
        }

        System.out.println(isPassed ? PASSED : "failed");
    }
}
