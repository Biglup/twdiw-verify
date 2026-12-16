/*
 * \file TestData.cs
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
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Reads the shared test data of the repository and runs its cases through the binding.
/// </summary>
internal static class TestData
{
    /// <summary>A time the samples of the shared test data are valid at.</summary>
    internal const long SampleNow = 1781000000;

    /// <summary>The audience the sample presentation was made for.</summary>
    internal const string SampleAudience = "https://verifier.example/api/oidvp/response";

    /// <summary>The nonce the sample presentation carries.</summary>
    internal const string SampleNonce = "n-0S6_WzA2Mj";

    /// <summary>The address of the revocation list of the sample credential.</summary>
    internal const string SampleStatusList = "https://issuer.example/api/status-list/ExampleMemberCredential/r0";

    /// <summary>The root of the repository.</summary>
    private static readonly Lazy<string> Root = new(FindRoot);

    /// <summary>The cases of the manifest, in its order.</summary>
    private static readonly Lazy<List<TestCase>> Manifest = new(ReadManifest);

    /// <summary>The cases of the manifest, by name.</summary>
    private static readonly Lazy<Dictionary<string, TestCase>> CasesByName =
        new(() => Manifest.Value.ToDictionary(testCase => testCase.Name, StringComparer.Ordinal));

    /// <summary>Gets the root of the repository, which holds <c>testdata</c> and <c>VERSION</c>.</summary>
    internal static string RepositoryRoot => Root.Value;

    /// <summary>Gets the cases of the manifest, in its order.</summary>
    internal static IReadOnlyList<TestCase> Cases => Manifest.Value;

    /// <summary>
    /// Gets a case of the manifest.
    /// </summary>
    /// <param name="name">The name of the case.</param>
    /// <returns>The case.</returns>
    internal static TestCase GetCase(string name)
    {
        return CasesByName.Value[name];
    }

    /// <summary>
    /// Reads a file of the shared test data without the line feed that ends it.
    /// </summary>
    /// <param name="name">The name of the file, relative to the <c>testdata</c> folder.</param>
    /// <returns>The value the file holds, as bytes.</returns>
    internal static byte[] ReadBytes(string name)
    {
        byte[] content = File.ReadAllBytes(Path.Combine(RepositoryRoot, "testdata", name));

        if (content.Length == 0 || content[^1] != (byte)'\n')
        {
            throw new InvalidDataException("The file " + name + " does not end with a line feed.");
        }

        return content[..^1];
    }

    /// <summary>
    /// Reads a file of the shared test data without the line feed that ends it.
    /// </summary>
    /// <param name="name">The name of the file, relative to the <c>testdata</c> folder.</param>
    /// <returns>The value the file holds, as a string.</returns>
    internal static string ReadText(string name)
    {
        return new UTF8Encoding(false, true).GetString(ReadBytes(name));
    }

    /// <summary>
    /// Runs a case through the binding.
    /// </summary>
    /// <param name="testCase">The case.</param>
    /// <param name="asBytes">Whether every text is handed over as bytes and not as a string.</param>
    /// <returns>The result.</returns>
    internal static VerificationResult Run(TestCase testCase, bool asBytes)
    {
        switch (testCase.Operation)
        {
            case "credential":
                {
                    CredentialOptions options = new() { Now = testCase.Now, ClockSkew = testCase.ClockSkew };

                    return asBytes
                        ? TwdiwVerifier.VerifyCredential(ReadBytes(testCase.Input), options)
                        : TwdiwVerifier.VerifyCredential(ReadText(testCase.Input), options);
                }

            case "presentation":
                {
                    PresentationOptions options = asBytes
                        ? new PresentationOptions
                        {
                            AudienceBytes = BytesOf(testCase.Audience),
                            NonceBytes = BytesOf(testCase.Nonce),
                            SkipAudienceCheck = testCase.SkipAudienceCheck,
                            SkipNonceCheck = testCase.SkipNonceCheck,
                            Now = testCase.Now,
                            ClockSkew = testCase.ClockSkew,
                        }
                        : new PresentationOptions
                        {
                            Audience = testCase.Audience,
                            Nonce = testCase.Nonce,
                            SkipAudienceCheck = testCase.SkipAudienceCheck,
                            SkipNonceCheck = testCase.SkipNonceCheck,
                            Now = testCase.Now,
                            ClockSkew = testCase.ClockSkew,
                        };

                    return asBytes
                        ? TwdiwVerifier.VerifyPresentation(ReadBytes(testCase.Input), options)
                        : TwdiwVerifier.VerifyPresentation(ReadText(testCase.Input), options);
                }

            case "status_list":
                {
                    StatusListOptions options = asBytes
                        ? new StatusListOptions { KeyIdBytes = BytesOf(testCase.KeyId), Now = testCase.Now, ClockSkew = testCase.ClockSkew }
                        : new StatusListOptions { KeyId = testCase.KeyId, Now = testCase.Now, ClockSkew = testCase.ClockSkew };

                    return asBytes
                        ? TwdiwVerifier.CheckStatusList(
                            ReadBytes(testCase.Input),
                            ReadBytes(testCase.Key!),
                            Encoding.UTF8.GetBytes(testCase.StatusList!),
                            Encoding.UTF8.GetBytes(testCase.StatusIndex!),
                            Encoding.UTF8.GetBytes(testCase.StatusPurpose!),
                            options)
                        : TwdiwVerifier.CheckStatusList(
                            ReadText(testCase.Input),
                            ReadText(testCase.Key!),
                            testCase.StatusList!,
                            testCase.StatusIndex!,
                            testCase.StatusPurpose!,
                            options);
                }

            default:
                throw new InvalidDataException("The case " + testCase.Name + " has an operation the tests do not know.");
        }
    }

    /// <summary>
    /// Gets the UTF-8 bytes of a text of the manifest that may be null.
    /// </summary>
    /// <param name="text">The text, or null.</param>
    /// <returns>The bytes, or null for no text.</returns>
    private static ReadOnlyMemory<byte>? BytesOf(string? text)
    {
        if (text is null)
        {
            return null;
        }

        return new ReadOnlyMemory<byte>(Encoding.UTF8.GetBytes(text));
    }

    /// <summary>
    /// Finds the root of the repository above the folder of the tests.
    /// </summary>
    /// <returns>The first folder above the tests that holds <c>testdata/manifest.json</c>.</returns>
    private static string FindRoot()
    {
        DirectoryInfo? folder = new(AppContext.BaseDirectory);

        while (folder is not null)
        {
            if (File.Exists(Path.Combine(folder.FullName, "testdata", "manifest.json")))
            {
                return folder.FullName;
            }

            folder = folder.Parent;
        }

        throw new DirectoryNotFoundException("The shared test data was not found above " + AppContext.BaseDirectory + ".");
    }

    /// <summary>
    /// Reads the manifest.
    /// </summary>
    /// <returns>The cases, in the order of the manifest.</returns>
    private static List<TestCase> ReadManifest()
    {
        using JsonDocument manifest = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(RepositoryRoot, "testdata", "manifest.json")));
        List<TestCase> cases = new();

        foreach (JsonElement element in manifest.RootElement.GetProperty("cases").EnumerateArray())
        {
            cases.Add(new TestCase(
                element.GetProperty("name").GetString()!,
                element.GetProperty("operation").GetString()!,
                element.GetProperty("input").GetString()!,
                element.GetProperty("now").GetInt64(),
                element.GetProperty("clock_skew").GetUInt32(),
                element.GetProperty("audience").GetString(),
                element.GetProperty("nonce").GetString(),
                element.GetProperty("skip_audience_check").GetBoolean(),
                element.GetProperty("skip_nonce_check").GetBoolean(),
                element.GetProperty("key").GetString(),
                element.GetProperty("key_id").GetString(),
                element.GetProperty("status_list").GetString(),
                element.GetProperty("status_index").GetString(),
                element.GetProperty("status_purpose").GetString(),
                element.GetProperty("result").GetString()!,
                element.GetProperty("expected").GetString()!));
        }

        return cases;
    }

    /// <summary>
    /// One case of the manifest, with the members <c>testdata/README.md</c> describes.
    /// </summary>
    /// <param name="Name">The name of the case.</param>
    /// <param name="Operation">The function to call: <c>credential</c>, <c>presentation</c> or <c>status_list</c>.</param>
    /// <param name="Input">The file that holds the credential, the presentation or the status list.</param>
    /// <param name="Now">The current time.</param>
    /// <param name="ClockSkew">The clock skew.</param>
    /// <param name="Audience">The expected audience, or null.</param>
    /// <param name="Nonce">The expected nonce, or null.</param>
    /// <param name="SkipAudienceCheck">Whether the audience check is skipped.</param>
    /// <param name="SkipNonceCheck">Whether the nonce check is skipped.</param>
    /// <param name="Key">The file that holds the key, or null.</param>
    /// <param name="KeyId">The key id, or null.</param>
    /// <param name="StatusList">The address of the list in the status entry, or null.</param>
    /// <param name="StatusIndex">The index of the status entry, or null.</param>
    /// <param name="StatusPurpose">The purpose of the status entry, or null.</param>
    /// <param name="Result">The name of the result code the case was built for.</param>
    /// <param name="Expected">The file that holds the expected document.</param>
    internal sealed record TestCase(
        string Name,
        string Operation,
        string Input,
        long Now,
        uint ClockSkew,
        string? Audience,
        string? Nonce,
        bool SkipAudienceCheck,
        bool SkipNonceCheck,
        string? Key,
        string? KeyId,
        string? StatusList,
        string? StatusIndex,
        string? StatusPurpose,
        string Result,
        string Expected);
}
