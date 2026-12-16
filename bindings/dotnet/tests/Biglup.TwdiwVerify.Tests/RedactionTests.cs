/*
 * \file RedactionTests.cs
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
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Xunit;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Checks that a result discloses nothing of a credential however it is held and however it is printed,
/// formatted, serialized or dumped.
/// </summary>
public class RedactionTests
{
    /// <summary>The number of ways a result is held in.</summary>
    private const int HoldingCount = 22;

    /// <summary>The number of ways a held result is rendered in.</summary>
    private const int RenderingCount = 26;

    /// <summary>The serializer options a result is serialized with, by name.</summary>
    private static readonly (string Name, JsonSerializerOptions Options)[] SerializerOptions =
    {
        ("the default options", new JsonSerializerOptions()),
        ("IncludeFields", new JsonSerializerOptions { IncludeFields = true }),
        (
            "IncludeFields, the web defaults and indentation",
            new JsonSerializerOptions(JsonSerializerDefaults.Web) { IncludeFields = true, WriteIndented = true }),
        (
            "IncludeFields, no escaping and preserved references",
            new JsonSerializerOptions
            {
                IncludeFields = true,
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
                ReferenceHandler = ReferenceHandler.Preserve,
            }),
    };

    /// <summary>
    /// Gets a valid credential result with the texts it must not disclose.
    /// </summary>
    /// <returns>The result and the texts.</returns>
    private static (CredentialResult Result, Needles[] Sensitive) ValidCredential()
    {
        CredentialResult result = (CredentialResult)TestData.Run(TestData.GetCase("credential_valid"), true);
        Credential credential = result.GetCredential()!;

        return (result, new[]
        {
            new Needles("the document", result.GetJson()),
            new Needles("the start of the document", result.GetJson()[..32]),
            new Needles("a claim value", credential.Claims[0].Value.GetString()!),
            new Needles("another claim value", credential.Claims[1].Value.GetString()!),
            new Needles("a claim name", credential.Claims[1].Name),
            new Needles("the issuer", credential.Issuer),
            new Needles("the holder", credential.Subject),
            new Needles("the holder key", credential.HolderPublicKey),
            new Needles("the credential id", credential.Id),
        });
    }

    /// <summary>
    /// Gets a valid presentation result with the texts it must not disclose.
    /// </summary>
    /// <returns>The result and the texts.</returns>
    private static (PresentationResult Result, Needles[] Sensitive) ValidPresentation()
    {
        PresentationResult result = (PresentationResult)TestData.Run(TestData.GetCase("presentation_claim_values"), false);
        Presentation presentation = result.GetPresentation()!;
        Credential credential = presentation.Credentials[0];

        return (result, new[]
        {
            new Needles("the document", result.GetJson()),
            new Needles("the start of the document", result.GetJson()[..32]),
            new Needles("a claim value", credential.Claims[1].Value.GetString()!),
            new Needles("a claim name", credential.Claims[1].Name),
            new Needles("the issuer", credential.Issuer),
            new Needles("the holder", presentation.Holder),
            new Needles("the holder key", presentation.HolderPublicKey),
            new Needles("the credential id", credential.Id),
            new Needles("the presentation id", presentation.Id),
            new Needles("the nonce", presentation.Nonce),
            new Needles("the audience", presentation.Audience),
        });
    }

    /// <summary>
    /// Gets a status list result with its document, which is all it holds beyond its properties.
    /// </summary>
    /// <returns>The result and the document.</returns>
    private static (StatusListResult Result, Needles[] Sensitive) ValidStatusList()
    {
        StatusListResult result = (StatusListResult)TestData.Run(TestData.GetCase("status_list_set"), true);

        return (result, new[]
        {
            new Needles("the document", result.GetJson()),
            new Needles("the start of the document", result.GetJson()[..32]),
        });
    }

    /// <summary>
    /// Holds a result in every way the tests know.
    /// </summary>
    /// <typeparam name="T">The kind of result.</typeparam>
    /// <param name="result">The result.</param>
    /// <returns>The values that hold the result, by name.</returns>
    private static List<(string Name, object Value)> Hold<T>(T result)
        where T : VerificationResult
    {
        return new List<(string Name, object Value)>
        {
            ("a value", result),
            ("a public property", new PublicPropertyHolder<T>(result)),
            ("a public field", new PublicFieldHolder<T>(result)),
            ("a private field", new PrivateFieldHolder<T>(result)),
            ("a property of the base type", new BasePropertyHolder(result)),
            ("a property of type object", new ObjectPropertyHolder(result)),
            ("an array", new[] { result, result }),
            ("an array of objects", new object[] { 1, result }),
            ("an array of holders with a private field", new[] { new PrivateFieldHolder<T>(result) }),
            ("a list", new List<T> { result }),
            ("a list of the base type", new List<VerificationResult> { result }),
            ("a dictionary", new Dictionary<string, T> { ["result"] = result }),
            ("a dictionary of objects", new Dictionary<string, object> { ["count"] = 1, ["result"] = result }),
            ("a key and value pair", new KeyValuePair<string, T>("result", result)),
            ("a value tuple", (result, 1)),
            ("a tuple", Tuple.Create(result, "next")),
            ("an anonymous type", new { Result = result, Count = 1 }),
            ("a record", new RecordHolder<T>(result, 1)),
            ("a record that is a structure", new RecordStructHolder<T>(result, 1)),
            ("a lazy value", MakeLazy(result)),
            (
                "an anonymous type with a list of records of holders",
                new { Items = new List<RecordHolder<PublicPropertyHolder<T>>> { new(new PublicPropertyHolder<T>(result), 1) } }),
            (
                "a record of a dictionary of tuples",
                new RecordHolder<Dictionary<string, (T, PrivateFieldHolder<T>)>>(
                    new Dictionary<string, (T, PrivateFieldHolder<T>)> { ["result"] = (result, new PrivateFieldHolder<T>(result)) },
                    1)),
        };
    }

    /// <summary>
    /// Makes a lazy value that is already computed.
    /// </summary>
    /// <typeparam name="T">The type of the value.</typeparam>
    /// <param name="value">The value.</param>
    /// <returns>The lazy value.</returns>
    private static Lazy<T> MakeLazy<T>(T value)
        where T : class
    {
        Lazy<T> lazy = new(() => value);

        Assert.Same(value, lazy.Value);

        return lazy;
    }

    /// <summary>
    /// Lists every way a held value is rendered in: printing, formatting, serializing and dumping.
    /// </summary>
    /// <returns>The renderings, by name.</returns>
    private static List<(string Name, Func<object, string> Render)> Renderings()
    {
        CultureInfo taiwan = CultureInfo.GetCultureInfo("zh-TW");
        List<(string Name, Func<object, string> Render)> renderings = new()
        {
            ("ToString", held => held.ToString()!),
            ("Convert.ToString", held => Convert.ToString(held, CultureInfo.InvariantCulture)!),
            ("string.Concat", held => string.Concat("held: ", held)),
            ("string.Join", held => string.Join(", ", held, held)),
            ("StringBuilder.Append", held => new StringBuilder().Append(held).ToString()),
            ("StringBuilder.AppendFormat", held => new StringBuilder().AppendFormat(taiwan, "{0:X} {0}", held).ToString()),
            ("an interpolated string", held => $"{held}"),
            ("an interpolated string with X", held => $"{held:X}"),
            ("an interpolated string with x8", held => $"{held:x8}"),
            ("an interpolated string with G", held => $"{held:G}"),
            ("an interpolated string with D", held => $"{held:D}"),
            ("an interpolated string with N2", held => $"{held:N2}"),
            ("an interpolated string with e", held => $"{held:e}"),
            ("an interpolated string with O", held => $"{held:O}"),
            ("an interpolated string with R", held => $"{held:R}"),
            ("an interpolated string with an alignment", held => $"{held,80}"),
            ("an interpolated string with a custom format", held => $"{held,-80:json}"),
            ("an interpolated string of a culture", held => string.Create(taiwan, $"{held:C} {held}")),
            ("string.Format", held => string.Format(CultureInfo.InvariantCulture, "{0}", held)),
            ("string.Format with X", held => string.Format(CultureInfo.InvariantCulture, "{0:X}", held)),
            ("string.Format with G and a culture", held => string.Format(taiwan, "{0:G} {0:x}", held)),
        };

        foreach ((string name, JsonSerializerOptions options) in SerializerOptions)
        {
            renderings.Add(("System.Text.Json with " + name, held => JsonSerializer.Serialize(held, held.GetType(), options)));
        }

        renderings.Add(("a walk over fields and properties", held => new ObjectWalker(held).Text));

        return renderings;
    }

    /// <summary>
    /// Renders a result in every holding and every rendering and collects what it discloses.
    /// </summary>
    /// <typeparam name="T">The kind of result.</typeparam>
    /// <param name="result">The result.</param>
    /// <param name="sensitive">The texts that must not appear.</param>
    /// <param name="leaks">Receives a line for each text that was found.</param>
    /// <returns>The number of combinations of a holding and a rendering that were searched.</returns>
    private static int Search<T>(T result, Needles[] sensitive, List<string> leaks)
        where T : VerificationResult
    {
        int combinations = 0;

        foreach ((string holding, object held) in Hold(result))
        {
            foreach ((string rendering, Func<object, string> render) in Renderings())
            {
                string printed = render(held);

                combinations++;
                Assert.NotEmpty(printed);

                foreach (Needles needles in sensitive)
                {
                    string? found = needles.FindIn(printed);

                    if (found is not null)
                    {
                        leaks.Add(typeof(T).Name + " in " + holding + " rendered with " + rendering + " discloses " + needles.Name);
                    }
                }
            }
        }

        return combinations;
    }

    /// <summary>
    /// Checks that no rendering of a result in any holding holds anything the credential discloses, for each
    /// of the three kinds of result.
    /// </summary>
    [Fact]
    public void DisclosesNothingHoweverAResultIsHeldAndRendered()
    {
        List<string> leaks = new();
        (CredentialResult credential, Needles[] ofCredential) = ValidCredential();
        (PresentationResult presentation, Needles[] ofPresentation) = ValidPresentation();
        (StatusListResult statusList, Needles[] ofStatusList) = ValidStatusList();

        int combinations = Search(credential, ofCredential, leaks) +
            Search(presentation, ofPresentation, leaks) +
            Search(statusList, ofStatusList, leaks);

        Assert.Empty(leaks);
        Assert.Equal(3 * HoldingCount * RenderingCount, combinations);
        Assert.Equal(1716, combinations);
    }

    /// <summary>
    /// Checks the text a result prints: its kind, the validity, the name of the result code and the result
    /// code, whatever the culture is.
    /// </summary>
    [Fact]
    public void PrintsTheKindTheValidityAndTheResultCode()
    {
        CredentialResult valid = ValidCredential().Result;
        CredentialResult refused = (CredentialResult)TestData.Run(TestData.GetCase("credential_signature_changed"), true);
        StatusListResult statusList = ValidStatusList().Result;

        Assert.Equal("CredentialResult { Valid = True, ErrorName = TWDIW_SUCCESS, ErrorCode = 0 }", valid.ToString());
        Assert.Equal(
            "CredentialResult { Valid = False, ErrorName = TWDIW_ERROR_INVALID_SIGNATURE, ErrorCode = " +
            refused.ErrorCode.ToString(CultureInfo.InvariantCulture) + " }",
            refused.ToString());
        Assert.Equal("PresentationResult { Valid = True, ErrorName = TWDIW_SUCCESS, ErrorCode = 0 }", ValidPresentation().Result.ToString());
        Assert.Equal("StatusListResult { Valid = True, ErrorName = TWDIW_SUCCESS, ErrorCode = 0 }", statusList.ToString());
        Assert.Equal(valid.ToString(), $"{valid:X}");
        Assert.Equal(valid.ToString(), ((VerificationResult)valid).ToString());
    }

    /// <summary>
    /// Checks what the serializer writes for a result: the redacted form, whatever type the result is declared
    /// as, and that a result cannot be read back.
    /// </summary>
    [Fact]
    public void SerializesTheRedactedForm()
    {
        CredentialResult credential = ValidCredential().Result;
        StatusListResult statusList = ValidStatusList().Result;
        CredentialResult refused = (CredentialResult)TestData.Run(TestData.GetCase("credential_expired"), true);
        string redacted = "{\"type\":\"CredentialResult\",\"valid\":true,\"error\":\"TWDIW_SUCCESS\",\"error_code\":0}";

        Assert.Equal(redacted, JsonSerializer.Serialize(credential));
        Assert.Equal(redacted, JsonSerializer.Serialize<VerificationResult>(credential));
        Assert.Equal(redacted, JsonSerializer.Serialize<object>(credential));
        Assert.Equal("{\"Result\":" + redacted + "}", JsonSerializer.Serialize(new BasePropertyHolder(credential)));
        Assert.Equal(
            "{\"type\":\"CredentialResult\",\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":" +
            refused.ErrorCode.ToString(CultureInfo.InvariantCulture) + "}",
            JsonSerializer.Serialize(refused));
        Assert.Equal(
            "{\"type\":\"StatusListResult\",\"valid\":true,\"error\":\"TWDIW_SUCCESS\",\"error_code\":0}",
            JsonSerializer.Serialize(statusList));
        Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<CredentialResult>(redacted));
        Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<VerificationResult>(redacted));
    }

    /// <summary>
    /// Checks that the public properties of the results are the safe ones and no other, and that a result has
    /// no public field: this is what serializers and structured logging read.
    /// </summary>
    [Fact]
    public void HasOnlyTheSafePublicProperties()
    {
        string[] common = { "ErrorCode", "ErrorName", "Message", "Valid" };

        Assert.Equal(common, PropertiesOf(typeof(CredentialResult)));
        Assert.Equal(common, PropertiesOf(typeof(PresentationResult)));
        Assert.Equal(new[] { "ErrorCode", "ErrorName", "IsSet", "Message", "Valid" }, PropertiesOf(typeof(StatusListResult)));

        foreach (Type type in new[] { typeof(VerificationResult), typeof(CredentialResult), typeof(PresentationResult), typeof(StatusListResult) })
        {
            Assert.Empty(type.GetFields());
            Assert.True(type.IsClass && !type.GetMethods().Any(method => method.Name == "<Clone>$"), type.Name + " is not a record");
            Assert.Null(type.GetInterface(nameof(IFormattable)));
        }

        static string[] PropertiesOf(Type type)
        {
            return type.GetProperties().Select(property => property.Name).Order(StringComparer.Ordinal).ToArray();
        }
    }

    /// <summary>
    /// Checks that walking every field from a result, without invoking anything, reaches no byte array and no
    /// string but the name of the result code and the message.
    /// </summary>
    [Fact]
    public void ReachesNothingFromTheFieldsOfAResult()
    {
        VerificationResult[] results = { ValidCredential().Result, ValidPresentation().Result, ValidStatusList().Result };

        foreach (VerificationResult result in results)
        {
            ObjectWalker walker = new(result);

            Assert.Empty(walker.ByteArrays);
            Assert.Equal(new[] { result.ErrorName, result.Message }, walker.Strings.Distinct());
        }
    }

    /// <summary>
    /// Checks that the search finds every text a credential discloses when the verified data, which is not
    /// made safe, is printed, serialized or walked. Without this the tests above could pass by searching for
    /// the wrong texts.
    /// </summary>
    [Fact]
    public void FindsWhatTheVerifiedDataDisclosesWhenItIsRendered()
    {
        (CredentialResult result, Needles[] sensitive) = ValidCredential();
        Credential credential = result.GetCredential()!;
        DisclosingRecord printed = new(
            credential.Issuer,
            credential.Subject,
            credential.HolderPublicKey,
            credential.Id,
            credential.Claims[1].Name,
            credential.Claims[0].Value.GetString()!,
            credential.Claims[1].Value.GetString()!);
        Needles[] parts = sensitive.Where(needles => !needles.Name.Contains("document", StringComparison.Ordinal)).ToArray();

        Assert.Equal(7, parts.Length);

        foreach ((string rendering, Func<object, string> render) in Renderings())
        {
            bool serializes = rendering.StartsWith("System.Text.Json", StringComparison.Ordinal);
            bool walks = rendering.StartsWith("a walk", StringComparison.Ordinal);

            foreach (Needles needles in parts)
            {
                Assert.True(needles.FindIn(render(printed)) is not null, rendering + " of a record does not show " + needles.Name);

                if (serializes || walks)
                {
                    Assert.True(needles.FindIn(render(credential)) is not null, rendering + " of a credential does not show " + needles.Name);
                    Assert.True(
                        needles.FindIn(render(new { Held = new[] { credential } })) is not null,
                        rendering + " of a held credential does not show " + needles.Name);
                }
            }
        }

        Assert.Equal(RenderingCount, Renderings().Count);
        Assert.Equal(HoldingCount, Hold(result).Count);
    }

    /// <summary>
    /// Checks that the search finds the document and its parts in every form bytes are printed in: as text, as
    /// hexadecimal digits, as decimal numbers and as Base64, at any position in a longer buffer.
    /// </summary>
    [Fact]
    public void FindsEveryFormBytesArePrintedIn()
    {
        (CredentialResult result, Needles[] sensitive) = ValidCredential();
        byte[] document = result.GetJson();

        foreach (int offset in new[] { 0, 1, 2 })
        {
            byte[] buffer = new byte[offset].Concat(document).Concat(new byte[offset]).ToArray();
            string[] forms =
            {
                Convert.ToBase64String(buffer),
                Convert.ToBase64String(buffer).Replace('+', '-').Replace('/', '_'),
                Convert.ToHexString(buffer),
                Convert.ToHexString(buffer).ToLowerInvariant(),
                BitConverter.ToString(buffer),
                string.Join(" ", buffer.Select(value => value.ToString("x2", CultureInfo.InvariantCulture))),
                string.Join(", ", buffer),
                JsonSerializer.Serialize(new { Data = buffer }),
                JsonSerializer.Serialize(new { Data = buffer.Select(value => (int)value) }),
                JsonSerializer.Serialize(new { Data = Encoding.UTF8.GetString(buffer) }),
                new ObjectWalker(new PrivateFieldHolder<byte[]>(buffer)).Text,
            };

            foreach (string form in forms)
            {
                foreach (Needles needles in sensitive)
                {
                    Assert.True(needles.FindIn(form) is not null, needles.Name + " is not found in " + form[..40]);
                }
            }
        }
    }

    /// <summary>
    /// Checks that the walk reaches what a function captured without invoking the function. This is why a
    /// result does not keep its document behind a function: a dumper that walks fields finds it there.
    /// </summary>
    [Fact]
    public void ReachesWhatAClosureHoldsWithoutInvokingIt()
    {
        (CredentialResult result, Needles[] sensitive) = ValidCredential();
        byte[] document = result.GetJson();
        int invoked = 0;
        ClosureHolder holder = new(() =>
        {
            invoked++;

            return document;
        });

        string walked = new ObjectWalker(holder).Text;

        Assert.Equal(0, invoked);
        Assert.All(sensitive, needles => Assert.NotNull(needles.FindIn(walked)));
        Assert.Same(document, holder.Open());
    }

    /// <summary>
    /// Checks that the exception of a defect says nothing but the result code.
    /// </summary>
    [Fact]
    public void HasADefectExceptionThatHoldsTheResultCodeAndNothingElse()
    {
        TwdiwInternalException exception = new(7);

        Assert.Equal(7, exception.Code);
        Assert.Equal(
            "The library or the binding has a defect, which is not caused by the input. Result code: 7.",
            exception.Message);
        Assert.Null(exception.InnerException);
        Assert.Empty(exception.Data);
    }
}
