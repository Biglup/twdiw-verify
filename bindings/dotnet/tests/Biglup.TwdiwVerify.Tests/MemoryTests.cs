/*
 * \file MemoryTests.cs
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
using System.Diagnostics;
using System.Globalization;
using Xunit;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Calls the binding tens of thousands of times and checks that the memory of the process does not keep
/// growing.
/// </summary>
/// <remarks>
/// The test is coarse. It catches a call that keeps a buffer or the copy of a text, and misses a leak of a few
/// bytes for each call. It cannot tell memory the runtime holds from memory the calls hold.
/// </remarks>
[Collection(SequentialTests.Name)]
public class MemoryTests
{
    /// <summary>The number of times every case is run before the memory is measured for the first time.</summary>
    private const int WarmUpRounds = 20;

    /// <summary>The number of times every case is run between the two measurements.</summary>
    private const int Rounds = 250;

    /// <summary>The number of bytes the memory of the process may grow by between the two measurements.</summary>
    private const long AllowedGrowth = 64L * 1024 * 1024;

    /// <summary>
    /// Runs every case a number of times, with some misuse among the calls.
    /// </summary>
    /// <param name="rounds">The number of times every case is run.</param>
    /// <returns>The number of calls that were made.</returns>
    private static int RunEveryCase(int rounds)
    {
        int calls = 0;

        for (int round = 0; round < rounds; round++)
        {
            foreach (TestData.TestCase testCase in TestData.Cases)
            {
                VerificationResult result = TestData.Run(testCase, round % 2 == 0);

                calls++;
                Assert.Equal(testCase.Result, result.ErrorName);
            }

            Assert.Throws<ArgumentException>(() => TwdiwVerifier.VerifyCredential("abc\ud83d"));
            Assert.Throws<ArgumentException>(() => TwdiwVerifier.VerifyCredential("too long", new CredentialOptions { MaxInputLength = 1 }));
            calls += 2;
        }

        return calls;
    }

    /// <summary>
    /// Measures the memory the system has given the process, once what the garbage collector can release is
    /// released.
    /// </summary>
    /// <returns>The working set of the process in bytes.</returns>
    private static long MeasureWorkingSet()
    {
        for (int pass = 0; pass < 3; pass++)
        {
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
        }

        using Process process = Process.GetCurrentProcess();

        process.Refresh();

        return process.WorkingSet64;
    }

    /// <summary>
    /// Checks that the working set of the process does not grow beyond a bound over tens of thousands of calls.
    /// </summary>
    [Fact]
    public void DoesNotKeepTheBuffersOfACall()
    {
        RunEveryCase(WarmUpRounds);

        long before = MeasureWorkingSet();
        int calls = RunEveryCase(Rounds);
        long after = MeasureWorkingSet();
        long growth = after - before;

        Assert.Equal(Rounds * (TestData.Cases.Count + 2), calls);
        Assert.Equal(32000, calls);
        Assert.True(
            growth < AllowedGrowth,
            "The working set grew by " + growth.ToString(CultureInfo.InvariantCulture) + " bytes over " +
            calls.ToString(CultureInfo.InvariantCulture) + " calls.");
    }
}
