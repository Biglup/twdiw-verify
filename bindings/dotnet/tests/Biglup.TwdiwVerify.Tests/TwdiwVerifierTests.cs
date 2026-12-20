/*
 * \file TwdiwVerifierTests.cs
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
using Xunit;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Tests the typed interface: what the results hold, how the time, the texts and the input limit are taken,
/// and what is misuse.
/// </summary>
public class TwdiwVerifierTests
{
    /// <summary>A string with a high surrogate that has no low surrogate after it.</summary>
    private const string UnpairedSurrogate = "abc\ud83dxyz";

    /// <summary>The options the samples are valid with.</summary>
    private static readonly CredentialOptions AtSampleTime = new() { Now = TestData.SampleNow };

    /// <summary>
    /// Checks that the version is the one of the <c>VERSION</c> file and of the assembly.
    /// </summary>
    [Fact]
    public void GivesTheVersionOfTheLibrary()
    {
        string version = File.ReadAllText(Path.Combine(TestData.RepositoryRoot, "VERSION")).Trim();

        Assert.Equal(version, TwdiwVerifier.Version);
        Assert.Equal(new Version(version), new Version(typeof(TwdiwVerifier).Assembly.GetName().Version!.ToString(3)));
    }

    /// <summary>
    /// Checks every member of a valid credential.
    /// </summary>
    [Fact]
    public void GivesWhatAValidCredentialSays()
    {
        CredentialResult result = TwdiwVerifier.VerifyCredential(TestData.ReadText("inputs/credential.txt"), AtSampleTime);
        Credential? credential = result.GetCredential();

        Assert.True(result.Valid);
        Assert.Equal("TWDIW_SUCCESS", result.ErrorName);
        Assert.Equal(0, result.ErrorCode);
        Assert.Equal("Successful operation.", result.Message);
        Assert.NotNull(credential);
        Assert.Same(credential, result.GetCredential());
        Assert.StartsWith("did:key:z2dmzD81cofDbrjLsXScDFqT6iCfQHgtRVeAGhFH5fwZcg6q5", credential.Issuer, StringComparison.Ordinal);
        Assert.StartsWith("did:key:z2dmzD81cofDbrjLsXScDFqT6iCfQHgtRVeAGhFH5fwZcg6q2", credential.Subject, StringComparison.Ordinal);
        Assert.Equal("https://issuer.example/api/credential/00000000-0000-4000-8000-000000000001", credential.Id);
        Assert.Equal(1767225600, credential.NotBefore);
        Assert.Equal(1798761599, credential.ExpiresAt);
        Assert.Equal(new[] { "VerifiableCredential", "ExampleMemberCredential" }, credential.Types);
        Assert.Equal("https://issuer.example/api/schema/ExampleMemberCredential", credential.Schema);
        Assert.Equal(2, credential.Status.Count);
        Assert.Equal(TestData.SampleStatusList, credential.Status[0].List);
        Assert.Equal("7", credential.Status[0].Index);
        Assert.Equal("revocation", credential.Status[0].Purpose);
        Assert.Equal("suspension", credential.Status[1].Purpose);
        Assert.Equal(
            "4267411d117c2d528b9e5d7de9c3386b88294dcbd1702111671ec4bd00c3ad70e5ab22d62d7f21e65713a19fe00e35d9798d309c5cee26e608af1aac941324f4",
            credential.HolderPublicKey);
        Assert.Equal(new[] { "name", "memberId", "level" }, credential.Claims.Select(claim => claim.Name));
        Assert.Equal("\"王小明\"", credential.Claims[0].RawValue);
        Assert.Equal("王小明", credential.Claims[0].Value.GetString());
    }

    /// <summary>
    /// Checks that a credential without a schema has a null schema.
    /// </summary>
    [Fact]
    public void GivesNoSchemaAsNull()
    {
        CredentialResult result = (CredentialResult)TestData.Run(TestData.GetCase("credential_no_schema"), true);

        Assert.True(result.Valid);
        Assert.Null(result.GetCredential()!.Schema);
    }

    /// <summary>
    /// Checks that a refused credential is a result that holds the four common members and nothing else.
    /// </summary>
    [Fact]
    public void GivesNothingFromACredentialThatIsRefused()
    {
        CredentialResult result = (CredentialResult)TestData.Run(TestData.GetCase("credential_signature_changed"), true);

        Assert.False(result.Valid);
        Assert.Equal("TWDIW_ERROR_INVALID_SIGNATURE", result.ErrorName);
        Assert.NotEqual(0, result.ErrorCode);
        Assert.NotEmpty(result.Message);
        Assert.Null(result.GetCredential());
        Assert.Equal(
            "{\"valid\":false,\"error\":\"TWDIW_ERROR_INVALID_SIGNATURE\",\"error_code\":" + result.ErrorCode + ",\"message\":" +
            JsonSerializer.Serialize(result.Message) + "}",
            result.GetJsonText());
    }

    /// <summary>
    /// Checks that texts that are no credential at all, the empty text among them, are refused with a result.
    /// </summary>
    /// <param name="text">The text.</param>
    [Theory]
    [InlineData("")]
    [InlineData("not a credential")]
    [InlineData("a.b.c")]
    [InlineData("\0")]
    public void RefusesTextThatIsNotACredentialWithAResult(string text)
    {
        CredentialResult fromString = TwdiwVerifier.VerifyCredential(text, AtSampleTime);
        CredentialResult fromBytes = TwdiwVerifier.VerifyCredential(Encoding.UTF8.GetBytes(text), AtSampleTime);

        Assert.False(fromString.Valid);
        Assert.Null(fromString.GetCredential());
        Assert.StartsWith("TWDIW_ERROR_", fromString.ErrorName, StringComparison.Ordinal);
        Assert.NotEqual("TWDIW_ERROR_POINTER_IS_NULL", fromString.ErrorName);
        Assert.Equal(fromString.GetJson(), fromBytes.GetJson());
    }

    /// <summary>
    /// Checks that an array that is null is a text of no bytes.
    /// </summary>
    [Fact]
    public void TakesANullArrayAsATextOfNoBytes()
    {
        byte[]? nothing = null;

        CredentialResult result = TwdiwVerifier.VerifyCredential(nothing, AtSampleTime);

        Assert.False(result.Valid);
        Assert.Equal(TwdiwVerifier.VerifyCredential(string.Empty, AtSampleTime).GetJson(), result.GetJson());
    }

    /// <summary>
    /// Checks that the value of a claim is kept exactly as text, with numbers no reader keeps and member names
    /// that are repeated, and that the parsed value does not lose them either.
    /// </summary>
    [Fact]
    public void KeepsTheValueOfAClaimAsTextAndParsed()
    {
        Credential credential = TwdiwVerifier
            .VerifyCredential(TestData.ReadBytes("inputs/credential-claim-white-space.txt"), AtSampleTime)
            .GetCredential()!;
        string[] texts = { "1e999", "-0", "1.0E+2", "0.10000000000000000000000000001", "123456789012345678901234567890", "-1E-400" };

        Claim numbers = credential.Claims.Single(claim => claim.Name == "numbers");
        JsonElement[] values = numbers.Value.EnumerateArray().ToArray();

        Assert.Equal("[" + string.Join(",", texts) + "]", numbers.RawValue);
        Assert.Equal(texts, values.Select(value => value.GetRawText()));
        Assert.All(values, value => Assert.Equal(JsonValueKind.Number, value.ValueKind));
        Assert.False(values[0].TryGetInt64(out _));
        Assert.False(values[4].TryGetInt64(out _));
        Assert.Equal(100.0, values[2].GetDouble());
        Assert.Equal(0.1m + 0.00000000000000000000000000001m, values[3].GetDecimal());

        Claim repeated = credential.Claims.Single(claim => claim.Name == "repeatedNames");
        JsonProperty[] members = repeated.Value.EnumerateObject().ToArray();

        Assert.Equal("{\"a\":1,\"a\":2,\"b\":{\"a\":3,\"a\":null}}", repeated.RawValue);
        Assert.Equal(new[] { "a", "a", "b" }, members.Select(member => member.Name));
        Assert.Equal(new[] { "1", "2", "{\"a\":3,\"a\":null}" }, members.Select(member => member.Value.GetRawText()));

        Claim spaces = credential.Claims.Single(claim => claim.Name == "spacesInStrings");
        string written = "{\"name\":\"spacesInStrings\",\"value\":" + spaces.RawValue + "}";

        Assert.Contains(written, TestData.ReadText("expected/credential_claim_white_space.json"), StringComparison.Ordinal);
        Assert.StartsWith("{\"a b\":\"  two  spaces  \",\"c\":\" \\\" , [ ] { } : \\t \",\"back\\\\\":\" ", spaces.RawValue, StringComparison.Ordinal);
        Assert.Equal("  two  spaces  ", spaces.Value.GetProperty("a b").GetString());
        Assert.Equal(" \" , [ ] { } : \t ", spaces.Value.GetProperty("c").GetString());

        Assert.Equal(
            new[] { "\" plain text \"", "true", "12", "[]", "{}" },
            credential.Claims.Skip(5).Select(claim => claim.RawValue));
        Assert.Equal(
            new[] { JsonValueKind.String, JsonValueKind.True, JsonValueKind.Number, JsonValueKind.Array, JsonValueKind.Object },
            credential.Claims.Skip(5).Select(claim => claim.Value.ValueKind));
    }

    /// <summary>
    /// Checks the values of the claims of the shared test data, with a null, an integer beyond 64 bits and
    /// escape sequences among them, and that each raw value is the text of the document.
    /// </summary>
    [Fact]
    public void ReadsEveryKindOfClaimValue()
    {
        Credential credential = TwdiwVerifier
            .VerifyCredential(TestData.ReadBytes("inputs/credential-claim-values.txt"), AtSampleTime)
            .GetCredential()!;
        Dictionary<string, Claim> claims = credential.Claims.ToDictionary(claim => claim.Name);
        string document = TestData.ReadText("expected/credential_claim_values.json");

        Assert.Equal("臺北市信義區市府路1號", claims["地址"].Value.GetString());
        Assert.Equal(30, claims["age"].Value.GetInt32());
        Assert.Equal(-12.5, claims["balance"].Value.GetDouble());
        Assert.Equal("12345678901234567890", claims["serial"].RawValue);
        Assert.False(claims["serial"].Value.TryGetInt64(out _));
        Assert.Equal("110", claims["address"].Value.GetProperty("zip").GetString());
        Assert.Equal(5, claims["roles"].Value.GetArrayLength());
        Assert.Equal(JsonValueKind.True, claims["active"].Value.ValueKind);
        Assert.Equal(JsonValueKind.False, claims["blocked"].Value.ValueKind);
        Assert.Equal(JsonValueKind.Null, claims["middleName"].Value.ValueKind);
        Assert.Equal(string.Empty, claims["empty"].Value.GetString());
        Assert.Equal("C:\\path", claims["back\\slash"].Value.GetString());
        Assert.Equal("\0\u001f\u007f", claims["control\0\u0001\u001f"].Value.GetString());
        Assert.Equal("\"\\u738b\\ud83d\\ude42\"", claims["escapedA/"].RawValue);
        Assert.Equal("王🙂", claims["escapedA/"].Value.GetString());
        Assert.Equal("{\"a\":[1,2],\"b\":1.0E+2}", claims["spaced"].RawValue);

        foreach (Claim claim in credential.Claims)
        {
            Assert.Contains(",\"value\":" + claim.RawValue + "}", document, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// Checks that a time beyond 2^53 in a result is given in full.
    /// </summary>
    [Fact]
    public void GivesATimeBeyond2To53InFull()
    {
        CredentialResult result = (CredentialResult)TestData.Run(TestData.GetCase("credential_largest_expiry"), true);

        Assert.True(result.Valid);
        Assert.Equal(long.MaxValue, result.GetCredential()!.ExpiresAt);
        Assert.Contains("\"expires_at\":9223372036854775807,", result.GetJsonText(), StringComparison.Ordinal);
    }

    /// <summary>
    /// Checks that a time beyond 32 bits reaches the library as it is: cut off at 32 bits, each of these times
    /// would be one the sample is valid at.
    /// </summary>
    /// <param name="now">The time.</param>
    [Theory]
    [InlineData(TestData.SampleNow + (1L << 32))]
    [InlineData(TestData.SampleNow + (1L << 40))]
    [InlineData(TestData.SampleNow + (1L << 62))]
    [InlineData(long.MaxValue)]
    public void HandsATimeBeyond32BitsToTheLibraryUnchanged(long now)
    {
        string text = TestData.ReadText("inputs/credential.txt");

        Assert.True(TwdiwVerifier.VerifyCredential(text, new CredentialOptions { Now = (uint)now }).Valid || now == long.MaxValue);
        Assert.Equal("TWDIW_ERROR_EXPIRED", TwdiwVerifier.VerifyCredential(text, new CredentialOptions { Now = now }).ErrorName);
    }

    /// <summary>
    /// Checks that a negative time is handed to the library, which refuses it with a result.
    /// </summary>
    /// <param name="now">The time.</param>
    [Theory]
    [InlineData(-1)]
    [InlineData(-TestData.SampleNow)]
    [InlineData(long.MinValue)]
    public void HandsANegativeTimeToTheLibraryWhichRefusesIt(long now)
    {
        CredentialResult result = TwdiwVerifier.VerifyCredential(
            TestData.ReadBytes("inputs/credential.txt"),
            new CredentialOptions { Now = now });

        Assert.False(result.Valid);
        Assert.Equal("TWDIW_ERROR_INVALID_ARGUMENT", result.ErrorName);
    }

    /// <summary>
    /// Checks that the time zero is a time, and that only options without a time read the clock.
    /// </summary>
    [Fact]
    public void TellsTheTimeZeroFromNoTime()
    {
        byte[] text = TestData.ReadBytes("inputs/credential.txt");
        long clock = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string expectedOfClock = clock < 1767225600 ? "TWDIW_ERROR_NOT_YET_VALID" : clock > 1798761599 ? "TWDIW_ERROR_EXPIRED" : "TWDIW_SUCCESS";

        Assert.Equal("TWDIW_ERROR_NOT_YET_VALID", TwdiwVerifier.VerifyCredential(text, new CredentialOptions { Now = 0 }).ErrorName);
        Assert.Equal(expectedOfClock, TwdiwVerifier.VerifyCredential(text, new CredentialOptions()).ErrorName);
        Assert.Equal(expectedOfClock, TwdiwVerifier.VerifyCredential(text).ErrorName);
        Assert.Null(new CredentialOptions().Now);
    }

    /// <summary>
    /// Checks the helper that makes a time of a moment: whole seconds, rounded down before 1970 as well, and
    /// not cut off after 2038.
    /// </summary>
    [Fact]
    public void TakesTheTimeFromAMoment()
    {
        Assert.Equal(0, VerificationOptions.At(DateTimeOffset.UnixEpoch));
        Assert.Equal(TestData.SampleNow, VerificationOptions.At(DateTimeOffset.FromUnixTimeSeconds(TestData.SampleNow).AddMilliseconds(999)));
        Assert.Equal(-1, VerificationOptions.At(DateTimeOffset.UnixEpoch.AddMilliseconds(-1)));
        Assert.Equal(4102444800, VerificationOptions.At(new DateTimeOffset(2100, 1, 1, 8, 0, 0, TimeSpan.FromHours(8))));
        Assert.True(
            TwdiwVerifier.VerifyCredential(
                TestData.ReadBytes("inputs/credential.txt"),
                new CredentialOptions { Now = VerificationOptions.At(DateTimeOffset.FromUnixTimeSeconds(TestData.SampleNow)) }).Valid);
    }

    /// <summary>
    /// Checks that every clock skew up to one day reaches the library: the sample starts to be valid 86400
    /// seconds after the time 1767139200.
    /// </summary>
    /// <param name="clockSkew">The clock skew.</param>
    /// <param name="valid">Whether the sample is valid at the time 1767139200 with that clock skew.</param>
    [Theory]
    [InlineData(0u, false)]
    [InlineData(86399u, false)]
    [InlineData(86400u, true)]
    public void TakesEveryClockSkewUpToOneDay(uint clockSkew, bool valid)
    {
        CredentialResult result = TwdiwVerifier.VerifyCredential(
            TestData.ReadBytes("inputs/credential.txt"),
            new CredentialOptions { Now = 1767139200, ClockSkew = clockSkew });

        Assert.Equal(valid, result.Valid);
    }

    /// <summary>
    /// Checks that a clock skew beyond one day is refused when the options are created.
    /// </summary>
    [Fact]
    public void RefusesAClockSkewBeyondOneDay()
    {
        Assert.Equal(86400u, TwdiwVerifier.MaxClockSkew);
        Assert.Equal(TwdiwVerifier.MaxClockSkew, new StatusListOptions { ClockSkew = TwdiwVerifier.MaxClockSkew }.ClockSkew);
        Assert.Throws<ArgumentOutOfRangeException>(() => new CredentialOptions { ClockSkew = TwdiwVerifier.MaxClockSkew + 1 });
        Assert.Throws<ArgumentOutOfRangeException>(() => new PresentationOptions { ClockSkew = TwdiwVerifier.MaxClockSkew + 1 });
        Assert.Throws<ArgumentOutOfRangeException>(() => new StatusListOptions { ClockSkew = uint.MaxValue });
    }

    /// <summary>
    /// Checks every member of a valid presentation.
    /// </summary>
    [Fact]
    public void GivesWhatAValidPresentationSays()
    {
        PresentationResult result = TwdiwVerifier.VerifyPresentation(
            TestData.ReadText("inputs/presentation.txt"),
            new PresentationOptions { Audience = TestData.SampleAudience, Nonce = TestData.SampleNonce, Now = TestData.SampleNow });
        Presentation? presentation = result.GetPresentation();

        Assert.True(result.Valid);
        Assert.NotNull(presentation);
        Assert.Same(presentation, result.GetPresentation());
        Assert.StartsWith("did:key:", presentation.Holder, StringComparison.Ordinal);
        Assert.Equal(TestData.SampleAudience, presentation.Audience);
        Assert.Equal(TestData.SampleNonce, presentation.Nonce);
        Assert.NotEmpty(presentation.Id);
        Assert.True(presentation.NotBefore <= TestData.SampleNow && TestData.SampleNow <= presentation.ExpiresAt);
        Assert.Equal(128, presentation.HolderPublicKey.Length);
        Assert.Single(presentation.Credentials);
        Assert.Equal(presentation.Holder, presentation.Credentials[0].Subject);
        Assert.Equal(presentation.HolderPublicKey, presentation.Credentials[0].HolderPublicKey);
        Assert.Equal(new[] { "name" }, presentation.Credentials[0].Claims.Select(claim => claim.Name));
        Assert.Equal("\"王小明\"", presentation.Credentials[0].Claims[0].RawValue);
    }

    /// <summary>
    /// Checks that every credential of a presentation is given, in order.
    /// </summary>
    [Fact]
    public void GivesEveryCredentialOfAPresentation()
    {
        PresentationResult two = (PresentationResult)TestData.Run(TestData.GetCase("presentation_two_credentials"), true);
        PresentationResult most = (PresentationResult)TestData.Run(TestData.GetCase("presentation_most_credentials"), false);
        PresentationResult tooMany = (PresentationResult)TestData.Run(TestData.GetCase("presentation_too_many_credentials"), false);

        Assert.Equal(2, two.GetPresentation()!.Credentials.Count);
        Assert.Equal(16, most.GetPresentation()!.Credentials.Count);
        Assert.Equal("TWDIW_ERROR_UNSUPPORTED", tooMany.ErrorName);
        Assert.Null(tooMany.GetPresentation());
    }

    /// <summary>
    /// Checks that an audience and a nonce outside ASCII are encoded as UTF-8 and compared byte for byte, with
    /// nothing normalized.
    /// </summary>
    [Fact]
    public void ComparesAnAudienceAndANonceOutsideAsciiByteForByte()
    {
        TestData.TestCase testCase = TestData.GetCase("presentation_audience_and_nonce_outside_ascii");
        string text = TestData.ReadText(testCase.Input);
        string audience = testCase.Audience!;
        string nonce = testCase.Nonce!;

        Assert.NotEqual(audience.Length, Encoding.UTF8.GetByteCount(audience));
        Assert.True(Verify(audience, nonce).Valid);
        Assert.True(
            TwdiwVerifier.VerifyPresentation(
                text,
                new PresentationOptions
                {
                    AudienceBytes = Encoding.UTF8.GetBytes(audience),
                    NonceBytes = Encoding.UTF8.GetBytes(nonce),
                    Now = testCase.Now,
                }).Valid);
        Assert.Equal("TWDIW_ERROR_AUDIENCE_MISMATCH", Verify(audience.Normalize(NormalizationForm.FormD), nonce).ErrorName);
        Assert.Equal("TWDIW_ERROR_NONCE_MISMATCH", Verify(audience, nonce.Normalize(NormalizationForm.FormD)).ErrorName);
        Assert.Equal("TWDIW_ERROR_AUDIENCE_MISMATCH", Verify(audience[..^1], nonce).ErrorName);
        Assert.Equal(audience, Verify(audience, nonce).GetPresentation()!.Audience);
        Assert.Equal(nonce, Verify(audience, nonce).GetPresentation()!.Nonce);

        PresentationResult Verify(string expectedAudience, string expectedNonce)
        {
            return TwdiwVerifier.VerifyPresentation(
                text,
                new PresentationOptions { Audience = expectedAudience, Nonce = expectedNonce, Now = testCase.Now });
        }
    }

    /// <summary>
    /// Checks that a check is skipped only when its switch is set, and that both are on by default.
    /// </summary>
    [Fact]
    public void SkipsACheckOnlyWhenAskedTo()
    {
        string text = TestData.ReadText("inputs/presentation.txt");
        PresentationOptions defaults = new();

        Assert.False(defaults.SkipAudienceCheck);
        Assert.False(defaults.SkipNonceCheck);
        Assert.Equal(
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
            Verify(new PresentationOptions { Audience = "https://other.example", Nonce = TestData.SampleNonce, Now = TestData.SampleNow }));
        Assert.Equal(
            "TWDIW_ERROR_NONCE_MISMATCH",
            Verify(new PresentationOptions { Audience = TestData.SampleAudience, Nonce = "other", Now = TestData.SampleNow }));
        Assert.Equal(
            "TWDIW_SUCCESS",
            Verify(new PresentationOptions { Audience = "https://other.example", SkipAudienceCheck = true, Nonce = TestData.SampleNonce, Now = TestData.SampleNow }));
        Assert.Equal(
            "TWDIW_SUCCESS",
            Verify(new PresentationOptions { Audience = TestData.SampleAudience, Nonce = "other", SkipNonceCheck = true, Now = TestData.SampleNow }));
        Assert.Equal(
            "TWDIW_SUCCESS",
            Verify(new PresentationOptions { SkipAudienceCheck = true, SkipNonceCheck = true, Now = TestData.SampleNow }));
        Assert.Equal(
            "TWDIW_ERROR_NONCE_MISMATCH",
            Verify(new PresentationOptions { SkipAudienceCheck = true, Nonce = "other", Now = TestData.SampleNow }));

        string Verify(PresentationOptions options)
        {
            return TwdiwVerifier.VerifyPresentation(text, options).ErrorName;
        }
    }

    /// <summary>
    /// Checks that options without an audience or a nonce are misuse unless the check is skipped, and that an
    /// audience that is set but empty reaches the library, which refuses the presentation.
    /// </summary>
    [Fact]
    public void TakesNoAudienceAndNoNonceOnlyWhenTheCheckIsSkipped()
    {
        byte[] text = TestData.ReadBytes("inputs/presentation.txt");

        ArgumentException noAudience = Assert.Throws<ArgumentException>(
            () => TwdiwVerifier.VerifyPresentation(text, new PresentationOptions { Nonce = TestData.SampleNonce }));
        ArgumentException noNonce = Assert.Throws<ArgumentException>(
            () => TwdiwVerifier.VerifyPresentation(text, new PresentationOptions { Audience = TestData.SampleAudience }));
        ArgumentException noNonceForString = Assert.Throws<ArgumentException>(
            () => TwdiwVerifier.VerifyPresentation("text", new PresentationOptions { SkipAudienceCheck = true }));

        Assert.Equal("options", noAudience.ParamName);
        Assert.Contains("SkipAudienceCheck", noAudience.Message, StringComparison.Ordinal);
        Assert.Equal("options", noNonce.ParamName);
        Assert.Contains("SkipNonceCheck", noNonce.Message, StringComparison.Ordinal);
        Assert.Equal("options", noNonceForString.ParamName);
        Assert.Equal(
            "TWDIW_ERROR_INVALID_ARGUMENT",
            TwdiwVerifier.VerifyPresentation(
                text,
                new PresentationOptions { Audience = string.Empty, Nonce = TestData.SampleNonce, Now = TestData.SampleNow }).ErrorName);
        Assert.Equal(
            "TWDIW_ERROR_INVALID_ARGUMENT",
            TwdiwVerifier.VerifyPresentation(
                text,
                new PresentationOptions { Audience = TestData.SampleAudience, NonceBytes = ReadOnlyMemory<byte>.Empty, Now = TestData.SampleNow }).ErrorName);
    }

    /// <summary>
    /// Checks that a text of the options is set in one form only, and that the options give back what was set.
    /// </summary>
    [Fact]
    public void TakesATextOfTheOptionsAsAStringOrAsBytes()
    {
        byte[] bytes = { 0x61, 0xff };
        PresentationOptions asText = new() { Audience = "a", Nonce = "n" };
        PresentationOptions asBytes = new() { AudienceBytes = bytes, NonceBytes = bytes };
        StatusListOptions keyId = new() { KeyIdBytes = bytes };

        bytes[0] = 0x62;

        Assert.Equal("a", asText.Audience);
        Assert.Null(asText.AudienceBytes);
        Assert.Equal("n", asText.Nonce);
        Assert.Null(asText.NonceBytes);
        Assert.Null(asBytes.Audience);
        Assert.Equal(new byte[] { 0x61, 0xff }, asBytes.AudienceBytes!.Value.ToArray());
        Assert.Null(asBytes.Nonce);
        Assert.Equal(new byte[] { 0x61, 0xff }, asBytes.NonceBytes!.Value.ToArray());
        Assert.Null(keyId.KeyId);
        Assert.Equal(new byte[] { 0x61, 0xff }, keyId.KeyIdBytes!.Value.ToArray());
        Assert.Null(new StatusListOptions().KeyId);
        Assert.Null(new StatusListOptions().KeyIdBytes);
        Assert.Throws<ArgumentException>(() => new PresentationOptions { Audience = "a", AudienceBytes = bytes });
        Assert.Throws<ArgumentException>(() => new PresentationOptions { AudienceBytes = bytes, Audience = "a" });
        Assert.Throws<ArgumentException>(() => new PresentationOptions { Nonce = "n", NonceBytes = bytes });
        Assert.Throws<ArgumentException>(() => new PresentationOptions { NonceBytes = bytes, Nonce = "n" });
        Assert.Throws<ArgumentException>(() => new StatusListOptions { KeyId = "k", KeyIdBytes = bytes });
        Assert.Throws<ArgumentException>(() => new StatusListOptions { KeyIdBytes = bytes, KeyId = "k" });
    }

    /// <summary>
    /// Checks the bit of a status entry that is clear and of one that is set, with every way to hand the texts
    /// over.
    /// </summary>
    [Fact]
    public void TellsWhetherTheBitOfAStatusEntryIsSet()
    {
        StatusListOptions options = new() { KeyId = "key-2", Now = TestData.SampleNow };
        byte[] key = TestData.ReadBytes("inputs/status-keys.json");
        byte[] clear = TestData.ReadBytes("inputs/status-list-revocation.json");
        byte[] set = TestData.ReadBytes("inputs/status-list-revocation-set.json");

        StatusListResult clearResult = TwdiwVerifier.CheckStatusList(clear, key, TestData.SampleStatusList, "7", "revocation", options);
        StatusListResult setResult = TwdiwVerifier.CheckStatusList(set, key, TestData.SampleStatusList, "7", "revocation", options);
        StatusListResult fromStrings = TwdiwVerifier.CheckStatusList(
            Encoding.UTF8.GetString(set), Encoding.UTF8.GetString(key), TestData.SampleStatusList, "7", "revocation", options);
        StatusListResult fromBytes = TwdiwVerifier.CheckStatusList(
            set, key, Encoding.UTF8.GetBytes(TestData.SampleStatusList), "7"u8, "revocation"u8, options);

        Assert.True(clearResult.Valid);
        Assert.False(clearResult.IsSet);
        Assert.Equal("{\"valid\":true,\"error\":\"TWDIW_SUCCESS\",\"error_code\":0,\"message\":\"Successful operation.\",\"set\":false}", clearResult.GetJsonText());
        Assert.True(setResult.Valid);
        Assert.True(setResult.IsSet);
        Assert.Equal(setResult.GetJson(), fromStrings.GetJson());
        Assert.Equal(setResult.GetJson(), fromBytes.GetJson());
    }

    /// <summary>
    /// Checks that the status entries of a verified credential are what a status list check takes.
    /// </summary>
    [Fact]
    public void ChecksTheStatusEntriesOfAVerifiedCredential()
    {
        Credential credential = TwdiwVerifier.VerifyCredential(TestData.ReadText("inputs/credential.txt"), AtSampleTime).GetCredential()!;
        Dictionary<string, string> downloaded = new()
        {
            [TestData.SampleStatusList] = "inputs/status-list-revocation.json",
            ["https://issuer.example/api/status-list/ExampleMemberCredential/s0"] = "inputs/status-list-suspension.txt",
        };
        byte[] key = TestData.ReadBytes("inputs/status-keys.json");

        foreach (StatusEntry entry in credential.Status)
        {
            StatusListResult status = TwdiwVerifier.CheckStatusList(
                TestData.ReadBytes(downloaded[entry.List]),
                key,
                entry.List,
                entry.Index,
                entry.Purpose,
                new StatusListOptions { Now = TestData.SampleNow });

            Assert.True(status.Valid, status.ToString());
            Assert.False(status.IsSet);
        }
    }

    /// <summary>
    /// Checks that the key id is the one given, or the one the list names when none is given.
    /// </summary>
    [Fact]
    public void TakesTheKeyIdAsGivenOrFromTheList()
    {
        byte[] list = TestData.ReadBytes("inputs/status-list-revocation.json");
        byte[] keys = TestData.ReadBytes("inputs/status-keys.json");

        Assert.Equal("TWDIW_SUCCESS", Check(new StatusListOptions { Now = TestData.SampleNow }));
        Assert.Equal("TWDIW_SUCCESS", Check(new StatusListOptions { KeyId = "key-2", Now = TestData.SampleNow }));
        Assert.Equal("TWDIW_SUCCESS", Check(new StatusListOptions { KeyIdBytes = "key-2"u8.ToArray(), Now = TestData.SampleNow }));
        Assert.Equal("TWDIW_ERROR_ELEMENT_NOT_FOUND", Check(new StatusListOptions { KeyId = "no-such-key", Now = TestData.SampleNow }));
        Assert.Equal("TWDIW_ERROR_ELEMENT_NOT_FOUND", Check(new StatusListOptions { KeyId = string.Empty, Now = TestData.SampleNow }));

        string Check(StatusListOptions options)
        {
            return TwdiwVerifier.CheckStatusList(list, keys, TestData.SampleStatusList, "7", "revocation", options).ErrorName;
        }
    }

    /// <summary>
    /// Checks that the bit reads as set on every failure of every case of the shared test data, and as clear
    /// only when the check succeeded and says so.
    /// </summary>
    [Fact]
    public void FailsClosed()
    {
        int failures = 0;

        foreach (TestData.TestCase testCase in TestData.Cases.Where(testCase => testCase.Operation == "status_list"))
        {
            StatusListResult result = (StatusListResult)TestData.Run(testCase, true);

            if (!result.Valid)
            {
                failures++;
                Assert.True(result.IsSet, testCase.Name);
            }

            Assert.Equal(result.GetJsonText().EndsWith(",\"set\":true}", StringComparison.Ordinal), result.IsSet);
        }

        Assert.True(failures > 10);
    }

    /// <summary>
    /// Checks that the input limit is 1 MiB unless another is set, that a text of exactly the limit is taken
    /// and that a longer one is refused with an exception that says what the limit is and how to change it.
    /// </summary>
    [Fact]
    public void HasAnInputLimitOf1MiBUnlessAnotherIsSet()
    {
        byte[] atLimit = new byte[TwdiwVerifier.DefaultMaxInputLength];
        byte[] beyondLimit = new byte[TwdiwVerifier.DefaultMaxInputLength + 1];

        Array.Fill(atLimit, (byte)'a');
        Array.Fill(beyondLimit, (byte)'a');

        Assert.Equal(1048576, TwdiwVerifier.DefaultMaxInputLength);
        Assert.Equal(4194304, TwdiwVerifier.LargestMaxInputLength);
        Assert.Equal(TwdiwVerifier.DefaultMaxInputLength, new CredentialOptions().MaxInputLength);
        Assert.Equal(TwdiwVerifier.DefaultMaxInputLength, new PresentationOptions().MaxInputLength);
        Assert.Equal(TwdiwVerifier.DefaultMaxInputLength, new StatusListOptions().MaxInputLength);
        Assert.False(TwdiwVerifier.VerifyCredential(atLimit).Valid);
        Assert.False(TwdiwVerifier.VerifyCredential(new string('a', atLimit.Length)).Valid);

        ArgumentException fromBytes = Assert.Throws<ArgumentException>(() => TwdiwVerifier.VerifyCredential(beyondLimit));
        ArgumentException fromString = Assert.Throws<ArgumentException>(() => TwdiwVerifier.VerifyCredential(new string('a', beyondLimit.Length)));

        Assert.Equal("text", fromBytes.ParamName);
        Assert.Contains("1048576", fromBytes.Message, StringComparison.Ordinal);
        Assert.Contains("MaxInputLength", fromBytes.Message, StringComparison.Ordinal);
        Assert.Contains("4194304", fromBytes.Message, StringComparison.Ordinal);
        Assert.Equal(fromBytes.Message, fromString.Message);
    }

    /// <summary>
    /// Checks that the input limit can be lowered and raised, within its range.
    /// </summary>
    [Fact]
    public void HasAnInputLimitThatCanBeLoweredAndRaised()
    {
        byte[] credential = TestData.ReadBytes("inputs/credential.txt");
        byte[] large = new byte[TwdiwVerifier.DefaultMaxInputLength + 1];

        Assert.True(TwdiwVerifier.VerifyCredential(credential, new CredentialOptions { Now = TestData.SampleNow, MaxInputLength = credential.Length }).Valid);
        Assert.Contains(
            (credential.Length - 1).ToString(System.Globalization.CultureInfo.InvariantCulture),
            Assert.Throws<ArgumentException>(
                () => TwdiwVerifier.VerifyCredential(credential, new CredentialOptions { MaxInputLength = credential.Length - 1 })).Message,
            StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => TwdiwVerifier.VerifyCredential("a", new CredentialOptions { MaxInputLength = 0 }));
        Assert.False(TwdiwVerifier.VerifyCredential(string.Empty, new CredentialOptions { MaxInputLength = 0 }).Valid);
        Assert.False(TwdiwVerifier.VerifyCredential(large, new CredentialOptions { MaxInputLength = large.Length }).Valid);
        Assert.Equal(TwdiwVerifier.LargestMaxInputLength, new CredentialOptions { MaxInputLength = TwdiwVerifier.LargestMaxInputLength }.MaxInputLength);
        Assert.Throws<ArgumentOutOfRangeException>(() => new CredentialOptions { MaxInputLength = -1 });
        Assert.Throws<ArgumentOutOfRangeException>(() => new CredentialOptions { MaxInputLength = TwdiwVerifier.LargestMaxInputLength + 1 });
        Assert.Throws<ArgumentOutOfRangeException>(() => new PresentationOptions { MaxInputLength = int.MaxValue });
        Assert.Throws<ArgumentOutOfRangeException>(() => new StatusListOptions { MaxInputLength = int.MinValue });
    }

    /// <summary>
    /// Checks that the input limit counts UTF-8 bytes and not the characters of a string.
    /// </summary>
    [Fact]
    public void CountsBytesNotCharacters()
    {
        CredentialOptions nineBytes = new() { MaxInputLength = 9 };
        CredentialOptions eightBytes = new() { MaxInputLength = 8 };

        Assert.False(TwdiwVerifier.VerifyCredential("王小明", nineBytes).Valid);
        Assert.Throws<ArgumentException>(() => TwdiwVerifier.VerifyCredential("王小明", eightBytes));
        Assert.False(TwdiwVerifier.VerifyCredential("🙂🙂", eightBytes).Valid);
        Assert.Throws<ArgumentException>(() => TwdiwVerifier.VerifyCredential("🙂🙂a", eightBytes));
    }

    /// <summary>
    /// Checks that the input limit applies to every text of every method, each on its own, and that the
    /// exception names the text.
    /// </summary>
    [Fact]
    public void AppliesTheInputLimitToEveryTextOfEveryMethod()
    {
        const int Limit = 16;
        string within = new('a', Limit);
        string beyond = new('a', Limit + 1);
        byte[] withinBytes = Encoding.UTF8.GetBytes(within);
        byte[] beyondBytes = Encoding.UTF8.GetBytes(beyond);
        StatusListOptions statusOptions = new() { MaxInputLength = Limit };

        Assert.Equal("text", Refused(() => TwdiwVerifier.VerifyPresentation(beyond, Presentation(within, within))));
        Assert.Equal("text", Refused(() => TwdiwVerifier.VerifyPresentation(beyondBytes, Presentation(within, within))));
        Assert.Equal("Audience", Refused(() => TwdiwVerifier.VerifyPresentation(within, Presentation(beyond, within))));
        Assert.Equal("Nonce", Refused(() => TwdiwVerifier.VerifyPresentation(within, Presentation(within, beyond))));
        Assert.Equal(
            "Audience",
            Refused(() => TwdiwVerifier.VerifyPresentation(within, new PresentationOptions { AudienceBytes = beyondBytes, SkipAudienceCheck = true, SkipNonceCheck = true, MaxInputLength = Limit })));
        Assert.False(TwdiwVerifier.VerifyPresentation(within, Presentation(within, within)).Valid);

        Assert.Equal("text", Refused(() => TwdiwVerifier.CheckStatusList(beyond, within, within, within, within, statusOptions)));
        Assert.Equal("key", Refused(() => TwdiwVerifier.CheckStatusList(within, beyond, within, within, within, statusOptions)));
        Assert.Equal("statusList", Refused(() => TwdiwVerifier.CheckStatusList(within, within, beyond, within, within, statusOptions)));
        Assert.Equal("statusIndex", Refused(() => TwdiwVerifier.CheckStatusList(within, within, within, beyond, within, statusOptions)));
        Assert.Equal("statusPurpose", Refused(() => TwdiwVerifier.CheckStatusList(within, within, within, within, beyond, statusOptions)));
        Assert.Equal("text", Refused(() => TwdiwVerifier.CheckStatusList(beyondBytes, withinBytes, withinBytes, withinBytes, withinBytes, statusOptions)));
        Assert.Equal("key", Refused(() => TwdiwVerifier.CheckStatusList(withinBytes, beyondBytes, withinBytes, withinBytes, withinBytes, statusOptions)));
        Assert.Equal("statusList", Refused(() => TwdiwVerifier.CheckStatusList(withinBytes, withinBytes, beyondBytes, withinBytes, withinBytes, statusOptions)));
        Assert.Equal("statusIndex", Refused(() => TwdiwVerifier.CheckStatusList(withinBytes, withinBytes, withinBytes, beyondBytes, withinBytes, statusOptions)));
        Assert.Equal("statusPurpose", Refused(() => TwdiwVerifier.CheckStatusList(withinBytes, withinBytes, withinBytes, withinBytes, beyondBytes, statusOptions)));
        Assert.Equal("statusPurpose", Refused(() => TwdiwVerifier.CheckStatusList(withinBytes, withinBytes, within, within, beyond, statusOptions)));
        Assert.Equal(
            "KeyId",
            Refused(() => TwdiwVerifier.CheckStatusList(within, within, within, within, within, new StatusListOptions { KeyId = beyond, MaxInputLength = Limit })));
        Assert.True(TwdiwVerifier.CheckStatusList(within, within, within, within, within, statusOptions).IsSet);

        static PresentationOptions Presentation(string audience, string nonce)
        {
            return new PresentationOptions { Audience = audience, Nonce = nonce, MaxInputLength = Limit };
        }

        static string? Refused(Action call)
        {
            ArgumentException exception = Assert.Throws<ArgumentException>(call);

            Assert.Contains("16 bytes", exception.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("aaaa", exception.Message, StringComparison.Ordinal);

            return exception.ParamName;
        }
    }

    /// <summary>
    /// Checks that bytes that are not UTF-8 reach the library, which refuses them with a result.
    /// </summary>
    [Fact]
    public void HandsBytesThatAreNotUtf8ToTheLibraryUnchanged()
    {
        byte[] notUtf8 = { 0xff, 0xfe, 0xc0, 0x80, 0xed, 0xa0, 0x80 };
        byte[] presentation = TestData.ReadBytes("inputs/presentation.txt");

        Assert.False(TwdiwVerifier.VerifyCredential(notUtf8).Valid);
        Assert.Equal(
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
            TwdiwVerifier.VerifyPresentation(
                presentation,
                new PresentationOptions { AudienceBytes = notUtf8, Nonce = TestData.SampleNonce, Now = TestData.SampleNow }).ErrorName);
        Assert.Equal(
            "TWDIW_ERROR_NONCE_MISMATCH",
            TwdiwVerifier.VerifyPresentation(
                presentation,
                new PresentationOptions { Audience = TestData.SampleAudience, NonceBytes = notUtf8, Now = TestData.SampleNow }).ErrorName);
        Assert.True(TwdiwVerifier.CheckStatusList(notUtf8, notUtf8, notUtf8, notUtf8, notUtf8, new StatusListOptions { KeyIdBytes = notUtf8 }).IsSet);
    }

    /// <summary>
    /// Checks that a string with a surrogate without its pair is refused wherever a string is taken, with an
    /// exception that names the text and the index and holds nothing of the text.
    /// </summary>
    [Fact]
    public void RefusesAStringThatIsNotWellFormedUnicode()
    {
        const string Good = "good";
        PresentationOptions skipBoth = new() { SkipAudienceCheck = true, SkipNonceCheck = true };

        Assert.Equal("text", Refused(() => TwdiwVerifier.VerifyCredential(UnpairedSurrogate)));
        Assert.Equal("text", Refused(() => TwdiwVerifier.VerifyCredential("\udc00")));
        Assert.Equal("text", Refused(() => TwdiwVerifier.VerifyCredential("trailing\ud800")));
        Assert.Equal("text", Refused(() => TwdiwVerifier.VerifyPresentation(UnpairedSurrogate, skipBoth)));
        Assert.Equal("Audience", Refused(() => new PresentationOptions { Audience = UnpairedSurrogate }));
        Assert.Equal("Nonce", Refused(() => new PresentationOptions { Nonce = UnpairedSurrogate }));
        Assert.Equal("KeyId", Refused(() => new StatusListOptions { KeyId = UnpairedSurrogate }));
        Assert.Equal("text", Refused(() => TwdiwVerifier.CheckStatusList(UnpairedSurrogate, Good, Good, Good, Good)));
        Assert.Equal("key", Refused(() => TwdiwVerifier.CheckStatusList(Good, UnpairedSurrogate, Good, Good, Good)));
        Assert.Equal("statusList", Refused(() => TwdiwVerifier.CheckStatusList(Good, Good, UnpairedSurrogate, Good, Good)));
        Assert.Equal("statusIndex", Refused(() => TwdiwVerifier.CheckStatusList(Good, Good, Good, UnpairedSurrogate, Good)));
        Assert.Equal("statusPurpose", Refused(() => TwdiwVerifier.CheckStatusList(Good, Good, Good, Good, UnpairedSurrogate)));
        Assert.Equal("statusList", Refused(() => TwdiwVerifier.CheckStatusList("g"u8, "g"u8, UnpairedSurrogate, Good, Good)));
        Assert.False(TwdiwVerifier.VerifyCredential("a pair \ud83d\ude42 is well-formed").Valid);

        static string? Refused(Func<object> call)
        {
            ArgumentException exception = Assert.Throws<ArgumentException>(call);

            Assert.IsNotType<ArgumentNullException>(exception);
            Assert.Contains("surrogate", exception.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("abc", exception.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("xyz", exception.Message, StringComparison.Ordinal);

            return exception.ParamName;
        }
    }

    /// <summary>
    /// Checks that the index an exception gives for a surrogate without its pair is where it is.
    /// </summary>
    [Fact]
    public void SaysWhereTheSurrogateWithoutItsPairIs()
    {
        ArgumentException exception = Assert.Throws<ArgumentException>(() => TwdiwVerifier.VerifyCredential(UnpairedSurrogate));

        Assert.Contains("at index 3,", exception.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// Checks that a null argument is refused with the name of the argument.
    /// </summary>
    [Fact]
    public void RefusesNullArguments()
    {
        const string Good = "good";
        PresentationOptions skipBoth = new() { SkipAudienceCheck = true, SkipNonceCheck = true };

        Assert.Equal("text", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.VerifyCredential((string)null!)).ParamName);
        Assert.Equal("text", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.VerifyPresentation((string)null!, skipBoth)).ParamName);
        Assert.Equal("options", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.VerifyPresentation(Good, null!)).ParamName);
        Assert.Equal("options", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.VerifyPresentation("g"u8, null!)).ParamName);
        Assert.Equal("text", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.CheckStatusList(null!, Good, Good, Good, Good)).ParamName);
        Assert.Equal("key", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.CheckStatusList(Good, null!, Good, Good, Good)).ParamName);
        Assert.Equal("statusList", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.CheckStatusList(Good, Good, null!, Good, Good)).ParamName);
        Assert.Equal("statusIndex", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.CheckStatusList(Good, Good, Good, null!, Good)).ParamName);
        Assert.Equal("statusPurpose", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.CheckStatusList(Good, Good, Good, Good, null!)).ParamName);
        Assert.Equal("statusIndex", Assert.Throws<ArgumentNullException>(() => TwdiwVerifier.CheckStatusList("g"u8, "g"u8, Good, null!, Good)).ParamName);
    }

    /// <summary>
    /// Checks that a call changes none of the arrays it is given, and that the document a result gives is a
    /// copy each time.
    /// </summary>
    [Fact]
    public void DoesNotChangeWhatItIsGivenAndGivesCopies()
    {
        byte[] text = TestData.ReadBytes("inputs/credential.txt");
        byte[] before = (byte[])text.Clone();

        CredentialResult result = TwdiwVerifier.VerifyCredential(text, AtSampleTime);
        byte[] first = result.GetJson();
        byte[] second = result.GetJson();

        Assert.Equal(before, text);
        Assert.NotSame(first, second);

        Array.Clear(first);
        Array.Clear(text);

        Assert.Equal(second, result.GetJson());
        Assert.Equal(TestData.ReadBytes("expected/credential_valid.json"), result.GetJson());
        Assert.Equal("王小明", result.GetCredential()!.Claims[0].Value.GetString());
    }
}
