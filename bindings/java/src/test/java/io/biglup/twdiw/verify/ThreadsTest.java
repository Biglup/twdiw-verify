/*
 * \file ThreadsTest.java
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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * Tests that the functions give correct results when many threads call them at once.
 */
class ThreadsTest {
    /** Creates the tests. The test framework does so once for each test. */
    ThreadsTest() {
    }

    /** Number of threads that call the library at the same time. */
    private static final int THREADS = 16;

    /** Number of times each thread runs every case of the shared test data. */
    private static final int ROUNDS = 6;

    /**
     * Every thread runs every case, each starting at another one so that the operations are mixed, and every
     * document is compared with the expected one. Half the threads hand their texts over as bytes.
     *
     * @throws InterruptedException when the test is interrupted while it waits for its threads
     * @throws ExecutionException when a thread fails
     */
    @Test
    void givesTheExpectedDocumentOfEveryCaseFromManyThreadsAtOnce() throws InterruptedException, ExecutionException {
        List<TestData.Case> cases = TestData.readCases();
        List<byte[]> expected = new ArrayList<>();
        CyclicBarrier barrier = new CyclicBarrier(THREADS);
        AtomicInteger calls = new AtomicInteger();
        ExecutorService executor = Executors.newFixedThreadPool(THREADS);
        List<Future<List<String>>> workers = new ArrayList<>();
        List<String> wrong = new ArrayList<>();
        long statusListCalls =
            (long) THREADS * ROUNDS * cases.stream().filter(entry -> entry.operation.equals("status_list")).count();
        long started = System.nanoTime();

        for (TestData.Case entry : cases) {
            expected.add(TestData.readBytes(entry.expected));
        }

        try {
            for (int thread = 0; thread < THREADS; thread++) {
                int start = thread * cases.size() / THREADS;
                boolean asBytes = thread % 2 == 1;

                workers.add(executor.submit(() -> {
                    List<String> mismatches = new ArrayList<>();

                    barrier.await();

                    for (int round = 0; round < ROUNDS; round++) {
                        for (int offset = 0; offset < cases.size(); offset++) {
                            int index = (start + offset) % cases.size();
                            TestData.Case entry = cases.get(index);
                            VerificationResult result = entry.run(entry.now, asBytes);

                            calls.incrementAndGet();

                            if (!Arrays.equals(expected.get(index), result.json())
                                || !entry.result.equals(result.errorName())
                                || !TestData.Case.holdsWhatWasVerified(result)) {
                                mismatches.add(entry.name);
                            }
                        }
                    }

                    return mismatches;
                }));
            }

            for (Future<List<String>> worker : workers) {
                wrong.addAll(worker.get());
            }
        } finally {
            executor.shutdownNow();
        }

        assertEquals(List.of(), wrong);
        assertEquals(THREADS * ROUNDS * cases.size(), calls.get());
        System.out.printf(
            "threads: %d threads made %d calls in %.2f seconds, %d of them status list checks, with %d wrong"
                + " documents%n",
            THREADS, calls.get(), (System.nanoTime() - started) / 1e9, statusListCalls, wrong.size());
    }
}
