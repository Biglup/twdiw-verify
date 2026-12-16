/*
 * \file VaultTest.java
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
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.ref.WeakReference;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * Tests the table that keeps the document and the verified data of every result out of the fields of the
 * result: that it finds a result by its identity, that it lets go of what a collected result disclosed, and
 * that it gives each result its own data when several threads use it.
 *
 * <p>The table is private, so the tests read it by reflection.
 */
class VaultTest {
    /** How many results the test of collection makes. */
    private static final int RESULTS = 2000;

    /** How many times the test of collection asks for a collection before it gives up. */
    private static final int ATTEMPTS = 400;

    /** How many threads the test of threads starts. */
    private static final int THREADS = 8;

    /** How many results each thread of the test of threads makes. */
    private static final int ROUNDS = 400;

    /** Creates the tests. The test framework does so once for each test. */
    VaultTest() {
    }

    /**
     * Gets the table.
     *
     * @return the table, whose keys are the results that are alive
     */
    private static Map<?, ?> vault() {
        try {
            Field field = VerificationResult.class.getDeclaredField("VAULT");

            field.setAccessible(true);

            return (Map<?, ?>) field.get(null);
        } catch (ReflectiveOperationException missing) {
            throw new IllegalStateException(missing);
        }
    }

    /**
     * Reads the documents the shared test data expects for a valid credential, a valid presentation and a
     * status list check, in this order.
     *
     * @return the documents
     */
    private static List<byte[]> documents() {
        return List.of(
            readBytes("expected/credential_valid.json"),
            readBytes("expected/presentation_valid.json"),
            readBytes("expected/status_list_set.json"));
    }

    /**
     * Makes a result of each kind from the documents of the shared test data.
     *
     * @return a credential result, a presentation result and a status list result
     */
    private static List<VerificationResult> results() {
        List<byte[]> documents = documents();

        return List.of(
            DocumentReader.readCredential(documents.get(0), 0),
            DocumentReader.readPresentation(documents.get(1), 0),
            DocumentReader.readStatusList(documents.get(2), 0));
    }

    /**
     * Makes results, checks that the table holds each of them, and lets go of them.
     *
     * @param results gets a weak reference to each result that was made
     * @param disclosed gets a weak reference to what the table holds for each result
     * @return the size of the table while every result was alive
     */
    private static int makeAndDrop(List<WeakReference<Object>> results, List<WeakReference<Object>> disclosed) {
        Map<?, ?> vault = vault();
        List<byte[]> documents = documents();
        List<VerificationResult> alive = new ArrayList<>();

        for (int index = 0; index < RESULTS; index++) {
            byte[] document = documents.get(index % 3).clone();

            alive.add(
                index % 3 == 0
                    ? DocumentReader.readCredential(document, 0)
                    : index % 3 == 1
                        ? DocumentReader.readPresentation(document, 0)
                        : DocumentReader.readStatusList(document, 0));
        }

        int size = vault.size();

        for (VerificationResult result : alive) {
            assertNotNull(vault.get(result));
            results.add(new WeakReference<>(result));
            disclosed.add(new WeakReference<>(vault.get(result)));
        }

        alive.clear();

        return size;
    }

    /**
     * Tells whether every reference was cleared.
     *
     * @param references the references
     * @return true when none of them still gives its object
     */
    private static boolean cleared(List<WeakReference<Object>> references) {
        for (WeakReference<Object> reference : references) {
            if (reference.get() != null) {
                return false;
            }
        }

        return true;
    }

    /**
     * The table lets go of the document and the verified data of a result once the result is collected: after
     * many results were made and dropped, the table has that many entries fewer and what it held for them is
     * collected as well. A map with weak keys whose value refers to its key keeps its entry through the same
     * collections, which is what the table would do if what it holds led back to the result.
     *
     * @throws InterruptedException when the test is interrupted while it waits for a collection
     */
    @Test
    void letsGoOfWhatACollectedResultDisclosed() throws InterruptedException {
        Map<?, ?> vault = vault();
        List<WeakReference<Object>> results = new ArrayList<>();
        List<WeakReference<Object>> disclosed = new ArrayList<>();
        Map<Object, Object> circular = new WeakHashMap<>();
        int sizeWhileAlive = makeAndDrop(results, disclosed);
        int size = sizeWhileAlive;
        boolean collected = false;
        Object key = new Object();

        circular.put(key, new Object[] {key});
        key = null;

        assertEquals(RESULTS, results.size());
        assertTrue(sizeWhileAlive >= RESULTS);

        for (int attempt = 0; attempt < ATTEMPTS && !collected; attempt++) {
            System.gc();
            Thread.sleep(25);

            size = vault.size();
            collected = size <= sizeWhileAlive - RESULTS && cleared(results) && cleared(disclosed);
        }

        assertTrue(cleared(results), "the results were not collected");
        assertTrue(size <= sizeWhileAlive - RESULTS, "the table went from " + sizeWhileAlive + " entries to " + size);
        assertTrue(cleared(disclosed), "what the table held for the results was not collected");
        assertEquals(1, circular.size());
        assertEquals(null, key);
    }

    /**
     * What the table holds for a result does not lead back to the result through any instance field, which
     * is what lets an entry go: a table with weak keys holds its values strongly.
     */
    @Test
    void holdsNothingThatLeadsBackToTheResult() {
        Map<?, ?> vault = vault();

        for (VerificationResult result : results()) {
            Object disclosed = vault.get(result);

            assertNotNull(disclosed);

            ObjectWalker walk = new ObjectWalker(disclosed, false);
            boolean holdsTheDocument = false;

            for (Object reached : walk.reached()) {
                assertFalse(reached instanceof VerificationResult);

                holdsTheDocument |= reached instanceof byte[];
            }

            assertTrue(holdsTheDocument);
            assertTrue(walk.text().contains(result.jsonText()));
            assertEquals(1, new ObjectWalker(result, false).reached().size());
        }
    }

    /**
     * A result is found by its identity: two results of the same document are not equal, a result is equal to
     * itself, and no class of the binding can change that, because the methods are final, the kinds of result
     * are final and no class outside the binding can extend the type they share.
     *
     * @throws NoSuchMethodException when a result has no {@code equals} or no {@code hashCode}
     */
    @Test
    void comparesResultsByIdentity() throws NoSuchMethodException {
        List<VerificationResult> first = results();
        List<VerificationResult> second = results();

        for (int index = 0; index < first.size(); index++) {
            VerificationResult result = first.get(index);
            VerificationResult same = second.get(index);

            assertEquals(result, result);
            assertNotEquals(result, same);
            assertNotEquals(result, null);
            assertEquals(System.identityHashCode(result), result.hashCode());
            assertArrayEquals(result.json(), same.json());
            assertTrue(Modifier.isFinal(result.getClass().getModifiers()));
            assertSame(VerificationResult.class, result.getClass().getSuperclass());
        }

        for (Method method : List.of(
            VerificationResult.class.getMethod("equals", Object.class),
            VerificationResult.class.getMethod("hashCode"),
            VerificationResult.class.getMethod("toString"))) {
            assertSame(VerificationResult.class, method.getDeclaringClass());
            assertTrue(Modifier.isFinal(method.getModifiers()), method.getName());
        }

        for (Constructor<?> constructor : VerificationResult.class.getDeclaredConstructors()) {
            assertEquals(0, constructor.getModifiers() & (Modifier.PUBLIC | Modifier.PROTECTED));
        }
    }

    /**
     * A result gives the same verified data each time and a new copy of its document each time, so a caller
     * that changes a copy changes neither the result nor what the table holds.
     */
    @Test
    void givesTheSameVerifiedDataAndACopyOfTheDocument() {
        List<VerificationResult> results = results();
        List<byte[]> documents = documents();
        CredentialResult credential = (CredentialResult) results.get(0);
        PresentationResult presentation = (PresentationResult) results.get(1);

        assertSame(credential.credential().orElseThrow(), credential.credential().orElseThrow());
        assertSame(presentation.presentation().orElseThrow(), presentation.presentation().orElseThrow());

        for (int index = 0; index < results.size(); index++) {
            VerificationResult result = results.get(index);
            byte[] copy = result.json();

            assertNotSame(copy, result.json());

            Arrays.fill(copy, (byte) 'x');

            assertArrayEquals(documents.get(index), result.json());
            assertSame(result.jsonText(), result.jsonText());
        }
    }

    /**
     * Several threads that make results and read them at the same moment, while another thread asks for
     * collections, each get the document and the verified data of their own result.
     *
     * @throws InterruptedException when the test is interrupted while it waits for its threads
     */
    @Test
    void givesEachResultItsOwnDataUnderThreads() throws InterruptedException {
        List<byte[]> documents = documents();
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger mismatches = new AtomicInteger();
        AtomicInteger made = new AtomicInteger();
        AtomicBoolean done = new AtomicBoolean();
        List<Thread> threads = new ArrayList<>();

        for (int number = 0; number < THREADS; number++) {
            int kind = number % 3;

            threads.add(new Thread(() -> {
                try {
                    start.await();

                    for (int round = 0; round < ROUNDS; round++) {
                        byte[] document = documents.get(kind);
                        VerificationResult result = kind == 0
                            ? DocumentReader.readCredential(document.clone(), 0)
                            : kind == 1
                                ? DocumentReader.readPresentation(document.clone(), 0)
                                : DocumentReader.readStatusList(document.clone(), 0);
                        boolean holdsItsOwn = Arrays.equals(document, result.json())
                            && result.jsonText().length() > 0
                            && TestData.Case.holdsWhatWasVerified(result)
                            && (kind == 0) == (result.verified() instanceof Credential)
                            && (kind == 1) == (result.verified() instanceof Presentation);

                        if (!holdsItsOwn) {
                            mismatches.incrementAndGet();
                        }

                        made.incrementAndGet();
                    }
                } catch (InterruptedException | RuntimeException failure) {
                    mismatches.incrementAndGet();
                }
            }));
        }

        Thread collector = new Thread(() -> {
            try {
                while (!done.get()) {
                    System.gc();
                    Thread.sleep(10);
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        });

        for (Thread thread : threads) {
            thread.start();
        }

        collector.start();
        start.countDown();

        for (Thread thread : threads) {
            thread.join();
        }

        done.set(true);
        collector.join();

        assertEquals(0, mismatches.get());
        assertEquals(THREADS * ROUNDS, made.get());
    }
}
