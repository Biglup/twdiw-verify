/*
 * \file ManifestTests.cs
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

using System.Collections.Generic;
using System.Linq;
using System.Text;
using Xunit;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Runs every case of the shared test data through the binding and compares the documents byte for byte.
/// </summary>
public class ManifestTests
{
    /// <summary>The number of cases the manifest has. A case that is added or lost is noticed here.</summary>
    private const int CaseCount = 126;

    /// <summary>
    /// Gets the names of the cases, each once with its texts as bytes and once as strings.
    /// </summary>
    /// <returns>The rows of the tests.</returns>
    public static IEnumerable<object[]> CaseNames()
    {
        foreach (TestData.TestCase testCase in TestData.Cases)
        {
            yield return new object[] { testCase.Name, true };
            yield return new object[] { testCase.Name, false };
        }
    }

    /// <summary>
    /// Checks that the manifest has the cases the tests are meant to run, each with a name of its own.
    /// </summary>
    [Fact]
    public void HasEveryCase()
    {
        Assert.Equal(CaseCount, TestData.Cases.Count);
        Assert.Equal(CaseCount, TestData.Cases.Select(testCase => testCase.Expected).Distinct().Count());
    }

    /// <summary>
    /// Checks that the document of a case is the expected output, byte for byte, and that the result says what
    /// the document says.
    /// </summary>
    /// <param name="name">The name of the case.</param>
    /// <param name="asBytes">Whether the texts are handed over as bytes and not as strings.</param>
    [Theory]
    [MemberData(nameof(CaseNames))]
    public void ReproducesTheExpectedDocument(string name, bool asBytes)
    {
        TestData.TestCase testCase = TestData.GetCase(name);
        byte[] expected = TestData.ReadBytes(testCase.Expected);

        VerificationResult result = TestData.Run(testCase, asBytes);

        Assert.Equal(expected, result.GetJson());
        Assert.Equal(Encoding.UTF8.GetString(expected), result.GetJsonText());
        Assert.Equal(testCase.Result, result.ErrorName);
        Assert.Equal(testCase.Result == "TWDIW_SUCCESS", result.Valid);
        Assert.Equal(result.Valid, result.ErrorCode == 0);
    }
}
