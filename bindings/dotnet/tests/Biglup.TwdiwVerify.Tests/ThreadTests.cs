/*
 * \file ThreadTests.cs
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

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Calls the binding from many threads and tasks at the same moment and compares every document.
/// </summary>
[Collection(SequentialTests.Name)]
public class ThreadTests
{
    /// <summary>The number of threads that are started.</summary>
    private const int ThreadCount = 16;

    /// <summary>The number of times each thread runs every case.</summary>
    private const int RoundsOfAThread = 4;

    /// <summary>The number of tasks that are started.</summary>
    private const int TaskCount = 32;

    /// <summary>The number of times each task runs every case.</summary>
    private const int RoundsOfATask = 2;

    /// <summary>
    /// Runs every case a number of times, with the texts as bytes and as strings in turn, and compares each
    /// document with the expected one.
    /// </summary>
    /// <param name="worker">The number of the thread or task, which decides where in the cases it starts.</param>
    /// <param name="rounds">The number of times every case is run.</param>
    /// <param name="expected">The expected documents, by the name of the case.</param>
    /// <param name="failures">Receives the name of each case whose document differs.</param>
    /// <returns>The number of calls that were made.</returns>
    private static int RunEveryCase(int worker, int rounds, Dictionary<string, byte[]> expected, ConcurrentQueue<string> failures)
    {
        IReadOnlyList<TestData.TestCase> cases = TestData.Cases;
        int calls = 0;

        for (int round = 0; round < rounds; round++)
        {
            for (int index = 0; index < cases.Count; index++)
            {
                TestData.TestCase testCase = cases[(index + (worker * 7)) % cases.Count];
                VerificationResult result = TestData.Run(testCase, (index + round + worker) % 2 == 0);

                calls++;

                if (!result.GetJson().AsSpan().SequenceEqual(expected[testCase.Name]) || result.ErrorName != testCase.Result)
                {
                    failures.Enqueue(testCase.Name);
                }
            }
        }

        return calls;
    }

    /// <summary>
    /// Checks that threads and tasks that mix the three operations at the same moment each get the expected
    /// document for every case.
    /// </summary>
    /// <returns>A task that ends when every thread and every task has ended.</returns>
    [Fact]
    public async Task GivesEveryThreadAndTaskTheExpectedDocuments()
    {
        Dictionary<string, byte[]> expected = TestData.Cases.ToDictionary(testCase => testCase.Name, testCase => TestData.ReadBytes(testCase.Expected));
        ConcurrentQueue<string> failures = new();
        ConcurrentQueue<Exception> exceptions = new();
        int calls = 0;
        using Barrier start = new(ThreadCount);
        Thread[] threads = Enumerable.Range(0, ThreadCount).Select(worker => new Thread(() =>
        {
            try
            {
                start.SignalAndWait();
                Interlocked.Add(ref calls, RunEveryCase(worker, RoundsOfAThread, expected, failures));
            }
            catch (Exception exception)
            {
                exceptions.Enqueue(exception);
            }
        })).ToArray();

        foreach (Thread thread in threads)
        {
            thread.Start();
        }

        Task[] tasks = Enumerable.Range(0, TaskCount).Select(worker => Task.Run(() =>
        {
            Interlocked.Add(ref calls, RunEveryCase(worker, RoundsOfATask, expected, failures));
        })).ToArray();

        await Task.WhenAll(tasks);

        foreach (Thread thread in threads)
        {
            thread.Join();
        }

        Assert.Empty(exceptions);
        Assert.Empty(failures);
        Assert.Equal(((ThreadCount * RoundsOfAThread) + (TaskCount * RoundsOfATask)) * TestData.Cases.Count, calls);
        Assert.Equal(16128, calls);
    }
}
