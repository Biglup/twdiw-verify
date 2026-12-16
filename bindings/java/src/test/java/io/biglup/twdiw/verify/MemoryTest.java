/*
 * \file MemoryTest.java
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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Tests that repeated calls leave no memory behind and that running out of memory is an error.
 */
class MemoryTest {
    /** Creates the tests. The test framework does so once for each test. */
    MemoryTest() {
    }

    /**
     * Number of times every case of the shared test data runs before the memory is measured, so that what the
     * program allocates once, and what the Java virtual machine compiles, is not counted.
     */
    private static final int WARM_UP_ROUNDS = 40;

    /** Number of times every case of the shared test data runs between the two measurements. */
    private static final int ROUNDS = 250;

    /**
     * Number of kibibytes the resident set of the program may grow by between the two measurements: 48 MiB.
     * The room is for the Java heap, which the virtual machine grows as it sees fit.
     */
    private static final long ALLOWED_GROWTH = 48L * 1024L;

    /**
     * The address space the program that must run out of memory is limited to, in kibibytes: about 954 MiB.
     * The Java virtual machine starts within it, and the buffers of the largest presentation, about 572 MiB,
     * do not fit next to it.
     */
    private static final long ADDRESS_SPACE_LIMIT = 1000000L;

    /**
     * The options that keep the address space the Java virtual machine reserves for itself small, so that it
     * starts within the limit.
     */
    private static final List<String> SMALL_VIRTUAL_MACHINE = List.of(
        "-Xmx128m",
        "-Xss512k",
        "-XX:ReservedCodeCacheSize=32m",
        "-XX:MaxMetaspaceSize=64m",
        "-XX:CompressedClassSpaceSize=32m",
        "-XX:+UseSerialGC",
        "-XX:TieredStopAtLevel=1",
        "-Xcheck:jni");

    /**
     * What the Java virtual machine prints when it stops because an allocation of its own failed, which the
     * limit can bring about and which says nothing about the binding.
     */
    private static final String VIRTUAL_MACHINE_HAS_NO_MEMORY = "insufficient memory for the Java Runtime Environment";

    /**
     * Reads the resident set size of the program in kibibytes, where the platform tells it: on Linux, from the
     * VmRSS line of /proc/self/status.
     *
     * @return the size, or empty where the platform does not tell it
     */
    private static OptionalLong readResidentSetSize() {
        Path status = Paths.get("/proc/self/status");

        if (!Files.isReadable(status)) {
            return OptionalLong.empty();
        }

        try {
            for (String line : Files.readAllLines(status, StandardCharsets.UTF_8)) {
                if (line.startsWith("VmRSS:")) {
                    return OptionalLong.of(Long.parseLong(line.replaceAll("[^0-9]", "")));
                }
            }
        } catch (IOException | NumberFormatException unreadable) {
            return OptionalLong.empty();
        }

        return OptionalLong.empty();
    }

    /**
     * Runs every case of the shared test data and some misuse a number of times.
     *
     * @param cases the cases
     * @param rounds the number of times
     * @return the number of calls made
     */
    private static int runRounds(List<TestData.Case> cases, int rounds) {
        CredentialOptions one = CredentialOptions.builder().maxInputLength(1).build();
        int calls = 0;

        for (int round = 0; round < rounds; round++) {
            for (TestData.Case entry : cases) {
                entry.run(entry.now, round % 2 == 1);
                calls++;
            }

            assertThrows(IllegalArgumentException.class, () -> TwdiwVerify.verifyCredential("ab", one));
            assertThrows(IllegalArgumentException.class, () -> PresentationOptions.builder().build());
            calls += 2;
        }

        return calls;
    }

    /**
     * The resident set of the program does not grow with the number of calls. The measurement is coarse: it
     * catches a call that keeps its buffers, its texts or its document on the native side, not a leak of a few
     * bytes for each call.
     */
    @Test
    void leavesNoMemoryBehindAfterTensOfThousandsOfCalls() {
        List<TestData.Case> cases = TestData.readCases();

        runRounds(cases, WARM_UP_ROUNDS);
        System.gc();

        OptionalLong before = readResidentSetSize();
        int calls = runRounds(cases, ROUNDS);

        System.gc();

        OptionalLong after = readResidentSetSize();

        assertTrue(calls >= 30000, calls + " calls were made.");

        if (before.isPresent() && after.isPresent()) {
            long growth = Math.max(0, after.getAsLong() - before.getAsLong());

            assertTrue(
                growth <= ALLOWED_GROWTH, "The resident set grew by " + growth + " KiB over " + calls + " calls.");
            System.out.printf("memory: %d calls, the resident set grew by %d KiB%n", calls, growth);
        } else {
            System.out.printf("memory: %d calls, the platform does not tell the resident set size%n", calls);
        }
    }

    /**
     * A call whose buffers cannot be allocated throws an OutOfMemoryError and leaves a working library. The
     * test starts another Java virtual machine in a shell that limits its address space, which needs a POSIX
     * shell and a platform that enforces the limit, so it runs on Linux only. Where the virtual machine does
     * not start within the limit, or stops because an allocation of its own failed, the test is skipped.
     *
     * @param folder an empty folder the program runs in, so that what a virtual machine that stops leaves
     *     behind is removed with it
     * @throws IOException when the program cannot be started
     * @throws InterruptedException when the test is interrupted while it waits for the program
     */
    @Test
    void reportsNoMemoryAsAnErrorAndWorksAfterwards(@TempDir Path folder) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        String classPath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));

        assumeTrue(readResidentSetSize().isPresent(), "The test runs on Linux only.");

        command.add("sh");
        command.add("-c");
        command.add("ulimit -v " + ADDRESS_SPACE_LIMIT + " && exec \"$0\" \"$@\"");
        command.add(Paths.get(System.getProperty("java.home"), "bin", "java").toString());
        command.addAll(SMALL_VIRTUAL_MACHINE);
        command.add("-Dtwdiw.verify.root=" + TestData.root().toAbsolutePath());
        command.add("-cp");
        command.add(classPath);
        command.add(NoMemoryProgram.class.getName());

        ProcessBuilder builder = new ProcessBuilder(command).directory(folder.toFile()).redirectErrorStream(true);

        builder.environment().put("MALLOC_ARENA_MAX", "2");

        Process program = builder.start();
        String output = new String(program.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exitCode = program.waitFor();

        assumeTrue(output.contains(NoMemoryProgram.STARTED), "The virtual machine did not start: " + output);
        assumeFalse(output.contains(VIRTUAL_MACHINE_HAS_NO_MEMORY), "The virtual machine stopped: " + output);
        assertTrue(exitCode == 0 && output.contains(NoMemoryProgram.PASSED), output);
        assertFalse(output.contains("in native method"), output);
    }
}
