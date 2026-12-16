/*
 * \file DocumentReaderTests.cs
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
using System.Linq;
using System.Text;
using Xunit;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Tests the reader of the documents on its own, with texts the library never writes: each is read or
/// reported as a defect, and nothing else is thrown.
/// </summary>
public class DocumentReaderTests
{
    /// <summary>The document of a refused text.</summary>
    private const string Refused = "{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9,\"message\":\"m\"}";

    /// <summary>The first four members of the document of an accepted text.</summary>
    private const string Accepted = "\"valid\":true,\"error\":\"TWDIW_SUCCESS\",\"error_code\":0,\"message\":\"m\"";

    /// <summary>The members of a credential with one claim, whose value is to be filled in.</summary>
    private const string CredentialMembers =
        "\"issuer\":\"i\",\"subject\":\"s\",\"id\":\"d\",\"not_before\":1,\"expires_at\":2,\"types\":[\"t\"],\"schema\":null," +
        "\"status\":[{\"list\":\"l\",\"index\":\"1\",\"purpose\":\"p\"}],\"holder_public_key\":\"k\",\"claims\":[{\"name\":\"n\",\"value\":VALUE}]";

    /// <summary>
    /// Makes the answer of a call from a text.
    /// </summary>
    /// <param name="json">The text.</param>
    /// <param name="code">The result code of the call.</param>
    /// <returns>The answer.</returns>
    private static NativeDocument DocumentOf(string json, int code)
    {
        return new NativeDocument(code, Encoding.UTF8.GetBytes(json));
    }

    /// <summary>
    /// Makes the document of a credential with one claim.
    /// </summary>
    /// <param name="value">The JSON text of the value of the claim.</param>
    /// <returns>The document.</returns>
    private static string CredentialWith(string value)
    {
        return "{" + Accepted + "," + CredentialMembers.Replace("VALUE", value, StringComparison.Ordinal) + "}";
    }

    /// <summary>
    /// Makes a value nested a number of arrays deep.
    /// </summary>
    /// <param name="depth">The number of arrays.</param>
    /// <returns>The JSON text.</returns>
    private static string Nested(int depth)
    {
        return new string('[', depth) + new string(']', depth);
    }

    /// <summary>
    /// Checks that documents the library writes are read.
    /// </summary>
    [Fact]
    public void ReadsTheDocumentsTheLibraryWrites()
    {
        CredentialResult refused = DocumentReader.ReadCredential(DocumentOf(Refused, 9));
        CredentialResult accepted = DocumentReader.ReadCredential(DocumentOf(CredentialWith("{\"a\":1,\"a\":2}"), 0));
        PresentationResult presentation = DocumentReader.ReadPresentation(DocumentOf(
            "{" + Accepted + ",\"holder\":\"h\",\"audience\":\"a\",\"nonce\":\"n\",\"id\":\"d\",\"not_before\":1,\"expires_at\":2," +
            "\"holder_public_key\":\"k\",\"credentials\":[{" + CredentialMembers.Replace("VALUE", "1e999", StringComparison.Ordinal) + "}]}",
            0));
        StatusListResult clear = DocumentReader.ReadStatusList(DocumentOf("{" + Accepted + ",\"set\":false}", 0));
        StatusListResult failed = DocumentReader.ReadStatusList(DocumentOf(Refused[..^1] + ",\"set\":true}", 9));

        Assert.False(refused.Valid);
        Assert.Equal("TWDIW_ERROR_EXPIRED", refused.ErrorName);
        Assert.Equal(9, refused.ErrorCode);
        Assert.Equal("m", refused.Message);
        Assert.Null(refused.GetCredential());
        Assert.Equal(Refused, refused.GetJsonText());
        Assert.Equal("{\"a\":1,\"a\":2}", accepted.GetCredential()!.Claims[0].RawValue);
        Assert.Null(accepted.GetCredential()!.Schema);
        Assert.Equal("1e999", presentation.GetPresentation()!.Credentials[0].Claims[0].RawValue);
        Assert.False(clear.IsSet);
        Assert.True(failed.IsSet);
        Assert.True(DocumentReader.ReadCredential(DocumentOf(CredentialWith(Nested(DocumentReader.MaxClaimDepth)), 0)).Valid);
    }

    /// <summary>
    /// Checks that a text that is not a document of the library is a defect that carries the result code of the
    /// call.
    /// </summary>
    /// <param name="json">The text.</param>
    /// <param name="code">The result code of the call.</param>
    [Theory]
    [InlineData("", 0)]
    [InlineData("null", 0)]
    [InlineData("[]", 0)]
    [InlineData("{}", 0)]
    [InlineData("not json", 3)]
    [InlineData(Refused + Refused, 9)]
    [InlineData(Refused, 8)]
    [InlineData(Refused, 0)]
    [InlineData("{\"valid\":true,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9,\"message\":\"m\"}", 9)]
    [InlineData("{\"valid\":false,\"error\":\"TWDIW_SUCCESS\",\"error_code\":0,\"message\":\"m\"}", 0)]
    [InlineData("{\"error\":\"TWDIW_ERROR_EXPIRED\",\"valid\":false,\"error_code\":9,\"message\":\"m\"}", 9)]
    [InlineData("{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9}", 9)]
    [InlineData("{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9,\"message\":\"m\",\"issuer\":\"i\"}", 9)]
    [InlineData("{\"valid\":false,\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9,\"message\":\"m\"}", 9)]
    [InlineData("{\"valid\":\"false\",\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9,\"message\":\"m\"}", 9)]
    [InlineData("{\"valid\":false,\"error\":null,\"error_code\":9,\"message\":\"m\"}", 9)]
    [InlineData("{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9.5,\"message\":\"m\"}", 9)]
    [InlineData("{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":4294967305,\"message\":\"m\"}", 9)]
    [InlineData("{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":\"9\",\"message\":\"m\"}", 9)]
    [InlineData("{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9,\"message\":7}", 9)]
    [InlineData("{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9,\"message\":\"m\",}", 9)]
    [InlineData("{\"valid\":false,/* c */\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9,\"message\":\"m\"}", 9)]
    [InlineData("{" + Accepted + "}", 0)]
    public void ReportsATextThatIsNoDocumentAsADefect(string json, int code)
    {
        Assert.Equal(code, Assert.Throws<TwdiwInternalException>(() => DocumentReader.ReadCredential(DocumentOf(json, code))).Code);
        Assert.Equal(code, Assert.Throws<TwdiwInternalException>(() => DocumentReader.ReadPresentation(DocumentOf(json, code))).Code);
        Assert.Equal(code, Assert.Throws<TwdiwInternalException>(() => DocumentReader.ReadStatusList(DocumentOf(json, code))).Code);
    }

    /// <summary>
    /// Checks that the document of a credential with a member of the wrong type, a member too many or a value
    /// nested deeper than the library allows is a defect.
    /// </summary>
    /// <param name="original">A part of the document.</param>
    /// <param name="replacement">What the part is replaced with.</param>
    [Theory]
    [InlineData("\"issuer\":\"i\"", "\"issuer\":1")]
    [InlineData("\"issuer\":\"i\",", "")]
    [InlineData("\"not_before\":1", "\"not_before\":\"1\"")]
    [InlineData("\"not_before\":1", "\"not_before\":1.5")]
    [InlineData("\"expires_at\":2", "\"expires_at\":9223372036854775808")]
    [InlineData("\"types\":[\"t\"]", "\"types\":[1]")]
    [InlineData("\"types\":[\"t\"]", "\"types\":\"t\"")]
    [InlineData("\"schema\":null", "\"schema\":1")]
    [InlineData("\"schema\":null,", "")]
    [InlineData("\"index\":\"1\"", "\"index\":1")]
    [InlineData("\"purpose\":\"p\"", "\"purpose\":\"p\",\"more\":1")]
    [InlineData("{\"list\":\"l\",\"index\":\"1\",\"purpose\":\"p\"}", "\"l\"")]
    [InlineData("\"name\":\"n\"", "\"name\":null")]
    [InlineData("\"name\":\"n\",\"value\":VALUE", "\"value\":VALUE,\"name\":\"n\"")]
    [InlineData(",\"value\":VALUE", "")]
    [InlineData("VALUE}]", "VALUE,\"more\":1}]")]
    [InlineData("VALUE}]", "VALUE}],\"more\":1")]
    [InlineData("\"claims\":[{\"name\":\"n\",\"value\":VALUE}]", "\"claims\":{}")]
    public void ReportsACredentialTheLibraryNeverWritesAsADefect(string original, string replacement)
    {
        string document = "{" + Accepted + "," + CredentialMembers.Replace(original, replacement, StringComparison.Ordinal) + "}";

        Assert.Contains(original, CredentialMembers, StringComparison.Ordinal);
        Assert.Throws<TwdiwInternalException>(
            () => DocumentReader.ReadCredential(DocumentOf(document.Replace("VALUE", "1", StringComparison.Ordinal), 0)));
        Assert.Throws<TwdiwInternalException>(
            () => DocumentReader.ReadCredential(DocumentOf(CredentialWith(Nested(DocumentReader.MaxClaimDepth + 1)), 0)));
        Assert.Throws<TwdiwInternalException>(() => DocumentReader.ReadCredential(DocumentOf(CredentialWith(Nested(70)), 0)));
    }

    /// <summary>
    /// Checks that the document of a status list check without its bit, with a bit of the wrong type, or of a
    /// failed check whose bit is clear, is a defect.
    /// </summary>
    /// <param name="json">The text.</param>
    /// <param name="code">The result code of the call.</param>
    [Theory]
    [InlineData("{" + Accepted + "}", 0)]
    [InlineData("{" + Accepted + ",\"set\":0}", 0)]
    [InlineData("{" + Accepted + ",\"set\":false,\"more\":1}", 0)]
    [InlineData("{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":9,\"message\":\"m\",\"set\":false}", 9)]
    [InlineData(Refused, 9)]
    public void ReportsAStatusListDocumentTheLibraryNeverWritesAsADefect(string json, int code)
    {
        Assert.Equal(code, Assert.Throws<TwdiwInternalException>(() => DocumentReader.ReadStatusList(DocumentOf(json, code))).Code);
    }

    /// <summary>
    /// Checks that bytes that are not UTF-8, in a string of a document or anywhere else, are a defect.
    /// </summary>
    [Fact]
    public void ReportsADocumentThatIsNotUtf8AsADefect()
    {
        byte[] document = Encoding.UTF8.GetBytes(Refused);
        byte[] changed = (byte[])document.Clone();

        changed[Array.LastIndexOf(changed, (byte)'m')] = 0xff;

        Assert.False(DocumentReader.ReadCredential(new NativeDocument(9, document)).Valid);
        Assert.Throws<TwdiwInternalException>(() => DocumentReader.ReadCredential(new NativeDocument(9, changed)));
        Assert.Throws<TwdiwInternalException>(() => DocumentReader.ReadCredential(new NativeDocument(9, new byte[] { 0xff })));
    }

    /// <summary>
    /// Checks that every expected document of the shared test data, cut at every byte and with every byte
    /// replaced, is read or reported as a defect, and that nothing else is thrown.
    /// </summary>
    [Fact]
    public void ReadsOrReportsEveryDamagedDocument()
    {
        string[] names = { "credential_valid", "credential_claim_white_space", "credential_expired", "presentation_two_credentials", "status_list_set" };
        int texts = 0;
        int defects = 0;

        foreach (TestData.TestCase testCase in names.Select(TestData.GetCase))
        {
            byte[] document = TestData.ReadBytes(testCase.Expected);
            int code = testCase.Result == "TWDIW_SUCCESS" ? 0 : TestData.Run(testCase, true).ErrorCode;

            Assert.Equal(document, Read(testCase.Operation, new NativeDocument(code, document))!.GetJson());

            for (int index = 0; index < document.Length; index++)
            {
                byte[] replaced = (byte[])document.Clone();

                foreach (byte replacement in "\"{}[],:\\0x "u8.ToArray().Append((byte)0xff).Append((byte)0))
                {
                    replaced[index] = replacement;
                    texts++;
                    defects += Read(testCase.Operation, new NativeDocument(code, replaced)) is null ? 1 : 0;
                }

                texts++;
                defects += Read(testCase.Operation, new NativeDocument(code, document[..index])) is null ? 1 : 0;
            }
        }

        Assert.True(texts > 50000, texts.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Assert.True(defects > texts / 2);

        static VerificationResult? Read(string operation, NativeDocument document)
        {
            try
            {
                return operation switch
                {
                    "credential" => DocumentReader.ReadCredential(document),
                    "presentation" => DocumentReader.ReadPresentation(document),
                    _ => DocumentReader.ReadStatusList(document),
                };
            }
            catch (TwdiwInternalException exception)
            {
                Assert.Equal(document.Code, exception.Code);

                return null;
            }
        }
    }
}
