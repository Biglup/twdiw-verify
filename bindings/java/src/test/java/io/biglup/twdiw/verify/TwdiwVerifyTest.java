/*
 * \file TwdiwVerifyTest.java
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

import static io.biglup.twdiw.verify.TestData.AUDIENCE;
import static io.biglup.twdiw.verify.TestData.NONCE;
import static io.biglup.twdiw.verify.TestData.NOW;
import static io.biglup.twdiw.verify.TestData.readBytes;
import static io.biglup.twdiw.verify.TestData.readText;
import static io.biglup.twdiw.verify.TestData.utf8;
import static io.biglup.twdiw.verify.TwdiwVerify.checkStatusList;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalLong;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Tests the typed interface: the shape of the results, the time and the texts as they reach the library, the
 * input limit and misuse.
 */
class TwdiwVerifyTest {
    /** Creates the tests. The test framework does so once for each test. */
    TwdiwVerifyTest() {
    }

    /** The value of the claim of the shared test data that holds numbers no reader keeps exactly. */
    private static final String NUMBERS =
        "[1e999,-0,1.0E+2,0.10000000000000000000000000001,123456789012345678901234567890,-1E-400]";

    /** Bytes that are not UTF-8 or that an encoder that repairs would have changed. */
    private static final byte[][] NOT_TEXT = {
        {'n', '-', (byte) 0xed, (byte) 0xa0, (byte) 0x80},
        {'n', '-', (byte) 0xef, (byte) 0xbf, (byte) 0xbd},
        {(byte) 0xff, (byte) 0xfe, 0x00, (byte) 0xc0, (byte) 0x80},
        {},
    };

    /** Strings that are not well-formed Unicode: each holds a surrogate without its pair. */
    private static final String[] NOT_WELL_FORMED = {"n-\ud800", "\udc00", "a\ud83d", "\ude42\ud83d", "\ud800a"};

    /** The address of the revocation list of the shared test data. */
    private static final String REVOCATION_LIST = "https://issuer.example/api/status-list/ExampleMemberCredential/r0";

    /**
     * Makes the options a credential of the shared test data verifies with.
     *
     * @param now the current time
     * @return the options
     */
    private static CredentialOptions at(long now) {
        return CredentialOptions.builder().now(now).build();
    }

    /**
     * Starts the options the presentation of the shared test data verifies with.
     *
     * @return a builder with the audience, the nonce and the time set
     */
    private static PresentationOptions.Builder presentationOptions() {
        return PresentationOptions.builder().audience(AUDIENCE).nonce(NONCE).now(NOW);
    }

    /**
     * Starts the options the status list of the shared test data is checked with.
     *
     * @return a builder with the time set
     */
    private static StatusListOptions.Builder statusListOptions() {
        return StatusListOptions.builder().now(NOW);
    }

    /**
     * Checks the status list case whose bit is clear, with one of its five texts replaced.
     *
     * @param position which text is replaced: 0 the list, 1 the key, 2 the address, 3 the index, 4 the
     *     purpose, and any other number none
     * @param replacement the bytes of the replaced text
     * @param options the options of the call
     * @return the result
     */
    private static StatusListResult checkWith(int position, byte[] replacement, StatusListOptions options) {
        byte[][] texts = {
            readBytes("inputs/status-list-revocation.json"),
            readBytes("inputs/status-keys.json"),
            utf8(REVOCATION_LIST),
            utf8("7"),
            utf8("revocation"),
        };

        if (position >= 0 && position < texts.length) {
            texts[position] = replacement;
        }

        return TwdiwVerify.checkStatusList(texts[0], texts[1], texts[2], texts[3], texts[4], options);
    }

    /**
     * Repeats a string.
     *
     * @param text the string
     * @param count the number of times
     * @return the repeated string
     */
    private static String repeat(String text, int count) {
        return text.repeat(count);
    }

    /**
     * Gets the message of the exception a misused call throws.
     *
     * @param call the call
     * @return the message of its IllegalArgumentException
     */
    private static String misuse(Runnable call) {
        return assertThrows(IllegalArgumentException.class, call::run).getMessage();
    }

    /**
     * Makes the message of a text that is longer than the input limit.
     *
     * @param name the name of the text
     * @param limit the input limit
     * @return the message
     */
    private static String tooLong(String name, int limit) {
        return name + " is longer than the limit of " + limit
            + " bytes of UTF-8. Set maxInputLength to change the limit, up to 4194304.";
    }

    /** A valid credential gives every member of the credential and the document as the library wrote it. */
    @Test
    void givesWhatAValidCredentialSays() {
        CredentialResult result = TwdiwVerify.verifyCredential(readText("inputs/credential.txt"), at(NOW));
        Credential credential = result.credential().orElseThrow();
        List<String> claims = credential.claims().stream()
            .map(claim -> claim.name() + "=" + claim.value().asString().orElseThrow() + "=" + claim.rawValue())
            .collect(Collectors.toList());
        List<String> status = credential.status().stream()
            .map(entry -> entry.list() + " " + entry.index() + " " + entry.purpose())
            .collect(Collectors.toList());

        assertTrue(result.valid());
        assertEquals("TWDIW_SUCCESS", result.errorName());
        assertEquals(0, result.errorCode());
        assertEquals("Successful operation.", result.message());
        assertArrayEquals(readBytes("expected/credential_valid.json"), result.json());
        assertEquals(readText("expected/credential_valid.json"), result.jsonText());
        assertTrue(credential.issuer().startsWith("did:key:z"));
        assertTrue(credential.subject().startsWith("did:key:z"));
        assertEquals("https://issuer.example/api/credential/00000000-0000-4000-8000-000000000001", credential.id());
        assertEquals(1767225600L, credential.notBefore());
        assertEquals(1798761599L, credential.expiresAt());
        assertEquals(List.of("VerifiableCredential", "ExampleMemberCredential"), credential.types());
        assertEquals(
            Optional.of("https://issuer.example/api/schema/ExampleMemberCredential"), credential.schema());
        assertEquals(
            List.of(
                REVOCATION_LIST + " 7 revocation",
                "https://issuer.example/api/status-list/ExampleMemberCredential/s0 7 suspension"),
            status);
        assertTrue(credential.holderPublicKey().matches("[0-9a-f]{128}"));
        assertEquals(
            List.of("name=王小明=\"王小明\"", "memberId=A000000001=\"A000000001\"", "level=gold=\"gold\""),
            claims);
    }

    /** A credential that names no schema gives none, and one with no disclosures gives no claims. */
    @Test
    void givesNoSchemaAndNoClaimsWhenTheCredentialHasNone() {
        CredentialResult withoutSchema =
            TwdiwVerify.verifyCredential(readText("inputs/credential-no-schema.txt"), at(NOW));
        CredentialResult withoutClaims =
            TwdiwVerify.verifyCredential(readText("inputs/credential-no-disclosures.txt"), at(NOW));

        assertEquals(Optional.empty(), withoutSchema.credential().orElseThrow().schema());
        assertEquals(List.of(), withoutClaims.credential().orElseThrow().claims());
    }

    /** A credential that is refused gives a result that says why and holds nothing from the credential. */
    @Test
    void givesAResultWithNothingFromTheCredentialWhenItIsRefused() {
        CredentialResult result =
            TwdiwVerify.verifyCredential(readText("inputs/credential-tampered.txt"), at(NOW));

        assertFalse(result.valid());
        assertEquals("TWDIW_ERROR_INVALID_SIGNATURE", result.errorName());
        assertNotEquals(0, result.errorCode());
        assertFalse(result.message().isEmpty());
        assertEquals(Optional.empty(), result.credential());
        assertEquals(
            "{\"valid\":false,\"error\":\"" + result.errorName() + "\",\"error_code\":" + result.errorCode()
                + ",\"message\":\"" + result.message() + "\"}",
            result.jsonText());
    }

    /** Text that is no credential at all is refused with a result, not with an exception. */
    @Test
    void refusesTextThatIsNotACredentialWithAResultNotAnException() {
        for (String text : new String[] {"", "not a credential", "a.b.c", "~", "\u0000", "王小明"}) {
            CredentialResult result = TwdiwVerify.verifyCredential(text, at(NOW));

            assertFalse(result.valid(), text);
            assertEquals(Optional.empty(), result.credential(), text);
        }

        assertEquals("TWDIW_ERROR_DECODING", TwdiwVerify.verifyCredential("not a credential", at(NOW)).errorName());
    }

    /**
     * The value of a claim is given as the text the issuer wrote and as a value read from it: 1e999, 0.1 with
     * more digits than a double has, an integer of 30 digits and member names that are repeated all keep their
     * text.
     */
    @Test
    void keepsTheValueOfAClaimAsTextAsWellAsParsed() {
        CredentialResult result =
            TwdiwVerify.verifyCredential(readText("inputs/credential-claim-white-space.txt"), at(NOW));
        Credential credential = result.credential().orElseThrow();
        List<ClaimValue> numbers = claim(credential, "numbers").value().asArray().orElseThrow();
        List<ClaimValue.Member> repeated = claim(credential, "repeatedNames").value().asObject().orElseThrow();
        List<ClaimValue.Member> inner = repeated.get(2).value().asObject().orElseThrow();
        String written = credential.claims().stream()
            .map(claim -> "{\"name\":\"" + claim.name() + "\",\"value\":" + claim.rawValue() + "}")
            .collect(Collectors.joining(","));
        String document = result.jsonText();
        int claimsStart = document.indexOf("\"claims\":[") + 10;

        assertEquals(NUMBERS, claim(credential, "numbers").rawValue());
        assertEquals(ClaimValue.Kind.ARRAY, claim(credential, "numbers").value().kind());
        assertEquals(6, numbers.size());
        assertEquals(OptionalDouble.of(Double.POSITIVE_INFINITY), numbers.get(0).asDouble());
        assertEquals(OptionalLong.empty(), numbers.get(0).asLong());
        assertEquals(ClaimValue.Kind.FLOAT, numbers.get(0).kind());
        assertEquals(OptionalLong.of(0), numbers.get(1).asLong());
        assertEquals(OptionalDouble.of(0.0), numbers.get(1).asDouble());
        assertEquals(ClaimValue.Kind.INTEGER, numbers.get(1).kind());
        assertEquals(OptionalDouble.of(100.0), numbers.get(2).asDouble());
        assertEquals(OptionalLong.empty(), numbers.get(2).asLong());
        assertEquals(OptionalDouble.of(0.1), numbers.get(3).asDouble());
        assertEquals(OptionalDouble.of(1.2345678901234568e29), numbers.get(4).asDouble());
        assertEquals(OptionalLong.empty(), numbers.get(4).asLong());
        assertEquals(OptionalDouble.of(-0.0), numbers.get(5).asDouble());
        assertEquals(Optional.empty(), numbers.get(5).asString());
        assertEquals("{\"a\":1,\"a\":2,\"b\":{\"a\":3,\"a\":null}}", claim(credential, "repeatedNames").rawValue());
        assertEquals(
            List.of("a", "a", "b"), repeated.stream().map(ClaimValue.Member::name).collect(Collectors.toList()));
        assertEquals(OptionalLong.of(1), repeated.get(0).value().asLong());
        assertEquals(OptionalLong.of(2), repeated.get(1).value().asLong());
        assertEquals(OptionalLong.of(3), inner.get(0).value().asLong());
        assertEquals("a", inner.get(1).name());
        assertTrue(inner.get(1).value().isNull());
        assertEquals(ClaimValue.Kind.NULL, inner.get(1).value().kind());
        assertEquals("[]", claim(credential, "emptyArray").rawValue());
        assertEquals(Optional.of(List.of()), claim(credential, "emptyArray").value().asArray());
        assertEquals(Optional.of(true), claim(credential, "literal").value().asBoolean());
        assertEquals(Optional.empty(), claim(credential, "literal").value().asString());
        assertEquals(Optional.empty(), claim(credential, "literal").value().asObject());
        assertFalse(claim(credential, "literal").value().isNull());
        assertEquals(written, document.substring(claimsStart, document.length() - 2));
    }

    /**
     * Gets a claim of a credential by its name.
     *
     * @param credential the credential
     * @param name the name of the claim
     * @return the first claim with that name
     */
    private static Claim claim(Credential credential, String name) {
        return credential.claims().stream()
            .filter(candidate -> candidate.name().equals(name))
            .findFirst()
            .orElseThrow(() -> new AssertionError("The credential has no claim " + name + "."));
    }

    /** A time of a credential beyond 2 to the 53 is given in full. */
    @Test
    void givesATimeBeyond2ToThe53InFull() {
        CredentialResult result = (CredentialResult) TestData.getCase("credential_largest_expiry").run();
        Credential credential = result.credential().orElseThrow();

        assertEquals(Long.MAX_VALUE, credential.expiresAt());
        assertEquals(1767225600L, credential.notBefore());
    }

    /** A time beyond 32 bits reaches the library as the number it is. */
    @Test
    void handsATimeBeyond32BitsToTheLibraryUnchanged() {
        String text = readText("inputs/credential.txt");
        TestData.Case farFuture = TestData.getCase("credential_far_future_expired_but_for_clock_skew");

        assertTrue(TwdiwVerify.verifyCredential(text, at(NOW)).valid());

        for (long now : new long[] {NOW + (1L << 32), NOW + (1L << 62), Long.MAX_VALUE}) {
            assertEquals("TWDIW_ERROR_EXPIRED", TwdiwVerify.verifyCredential(text, at(now)).errorName(), "" + now);
        }

        assertTrue(farFuture.now > 1L << 40);
        assertTrue(farFuture.run().valid());
        assertEquals("TWDIW_ERROR_EXPIRED", farFuture.run(farFuture.now + 1, false).errorName());
        assertEquals("TWDIW_ERROR_EXPIRED", farFuture.run(farFuture.now + 1, true).errorName());
    }

    /** A negative time is handed to the library, which refuses it with a result. */
    @Test
    void handsANegativeTimeToTheLibraryWhichRefusesIt() {
        String text = readText("inputs/credential.txt");

        for (long now : new long[] {-1, NOW - (1L << 32), NOW - Long.MIN_VALUE, Long.MIN_VALUE}) {
            CredentialResult result = TwdiwVerify.verifyCredential(text, at(now));

            assertFalse(result.valid(), "" + now);
            assertEquals("TWDIW_ERROR_INVALID_ARGUMENT", result.errorName(), "" + now);
        }
    }

    /** Every clock skew up to one day reaches the library, and no other is taken. */
    @Test
    void takesEveryClockSkewUpToOneDayAndNoOther() {
        String text = readText("inputs/credential.txt");

        assertTrue(verifyWithClockSkew(text, 1767139200L, 86400).valid());
        assertEquals("TWDIW_ERROR_NOT_YET_VALID", verifyWithClockSkew(text, 1767139200L, 86399).errorName());
        assertTrue(verifyWithClockSkew(text, 1798847998L, 86400).valid());
        assertEquals("TWDIW_ERROR_NOT_YET_VALID", verifyWithClockSkew(text, 0, 1).errorName());
        assertTrue(verifyWithClockSkew(text, 1798761599L, 1).valid());
        assertEquals(
            "clockSkew must be from 0 to 86400, and is 86401.",
            misuse(() -> CredentialOptions.builder().clockSkew(86401)));
        assertEquals(
            "clockSkew must be from 0 to 86400, and is 4294967296.",
            misuse(() -> CredentialOptions.builder().clockSkew(4294967296L)));
        assertEquals(
            "clockSkew must be from 0 to 86400, and is -1.",
            misuse(() -> PresentationOptions.builder().clockSkew(-1)));
        misuse(() -> PresentationOptions.builder().clockSkew(86401));
        misuse(() -> StatusListOptions.builder().clockSkew(86401));
        misuse(() -> StatusListOptions.builder().clockSkew(Long.MAX_VALUE));
        misuse(() -> StatusListOptions.builder().clockSkew(Long.MIN_VALUE));
    }

    /**
     * Verifies a credential with a clock skew.
     *
     * @param text the credential
     * @param now the current time
     * @param clockSkew the clock skew
     * @return the result
     */
    private static CredentialResult verifyWithClockSkew(String text, long now, long clockSkew) {
        return TwdiwVerify.verifyCredential(text, CredentialOptions.builder().now(now).clockSkew(clockSkew).build());
    }

    /**
     * When no time is set the clock of the platform is read, in whole seconds, and a call gives what it gives
     * for that time. The samples are valid now only if the clock of the machine says so, so the results are
     * compared with the ones for the time read before and after.
     */
    @Test
    void readsTheClockWhenNoTimeIsSet() {
        String credential = readText("inputs/credential.txt");
        String presentation = readText("inputs/presentation.txt");
        boolean compared = false;

        for (int attempt = 0; attempt < 10 && !compared; attempt++) {
            long before = Math.floorDiv(System.currentTimeMillis(), 1000L);
            CredentialResult credentialResult =
                TwdiwVerify.verifyCredential(credential, CredentialOptions.builder().build());
            PresentationResult presentationResult = TwdiwVerify.verifyPresentation(
                presentation, PresentationOptions.builder().skipAudienceCheck(true).skipNonceCheck(true).build());
            StatusListResult statusListResult = checkWith(-1, null, StatusListOptions.builder().build());
            long after = Math.floorDiv(System.currentTimeMillis(), 1000L);

            if (before == after) {
                assertEquals(
                    TwdiwVerify.verifyCredential(credential, at(before)).jsonText(), credentialResult.jsonText());
                assertEquals(
                    TwdiwVerify.verifyPresentation(
                        presentation,
                        PresentationOptions.builder().skipAudienceCheck(true).skipNonceCheck(true).now(before).build())
                        .jsonText(),
                    presentationResult.jsonText());
                assertEquals(
                    checkWith(-1, null, StatusListOptions.builder().now(before).build()).jsonText(),
                    statusListResult.jsonText());
                compared = true;
            }
        }

        assertTrue(compared, "The clock moved to another second during every attempt.");
        assertEquals(OptionalLong.empty(), CredentialOptions.builder().build().now());
        assertEquals(1781000000L, Arguments.toSeconds(1781000000999L));
        assertEquals(0L, Arguments.toSeconds(999L));
        assertEquals(-1L, Arguments.toSeconds(-1L));
        assertEquals(-1L, Arguments.toSeconds(-1000L));
        assertEquals(-2L, Arguments.toSeconds(-1001L));
        assertEquals(5L, TwdiwVerify.toTime(OptionalLong.of(5L)));
        assertEquals(Long.MIN_VALUE, TwdiwVerify.toTime(OptionalLong.of(Long.MIN_VALUE)));
    }

    /** A valid presentation gives every member of the presentation and the document as the library wrote it. */
    @Test
    void givesWhatAValidPresentationSays() {
        PresentationResult result =
            TwdiwVerify.verifyPresentation(readText("inputs/presentation.txt"), presentationOptions().build());
        Presentation presentation = result.presentation().orElseThrow();

        assertTrue(result.valid());
        assertEquals("TWDIW_SUCCESS", result.errorName());
        assertEquals(0, result.errorCode());
        assertArrayEquals(readBytes("expected/presentation_valid.json"), result.json());
        assertEquals(readText("expected/presentation_valid.json"), result.jsonText());
        assertTrue(presentation.holder().startsWith("did:key:z"));
        assertEquals(AUDIENCE, presentation.audience());
        assertEquals(NONCE, presentation.nonce());
        assertEquals(
            "https://digitalwallet.moda:8443/vp/api/presentation/00000000-0000-4000-8000-000000000002",
            presentation.id());
        assertEquals(1780999940L, presentation.notBefore());
        assertEquals(1783591940L, presentation.expiresAt());
        assertTrue(presentation.holderPublicKey().matches("[0-9a-f]{128}"));
        assertEquals(1, presentation.credentials().size());
        assertEquals(presentation.holder(), presentation.credentials().get(0).subject());
        assertEquals(presentation.holderPublicKey(), presentation.credentials().get(0).holderPublicKey());
    }

    /** Every credential of a presentation is given, in order, each with its claims as text as well. */
    @Test
    void givesEveryCredentialOfAPresentationEachWithItsClaimsAsText() {
        PresentationResult two = (PresentationResult) TestData.getCase("presentation_two_credentials").run();
        PresentationResult most = (PresentationResult) TestData.getCase("presentation_most_credentials").run();
        PresentationResult whiteSpace = (PresentationResult) TestData.getCase("presentation_claim_white_space").run();
        PresentationResult refused = (PresentationResult) TestData.getCase("presentation_too_many_credentials").run();

        assertEquals(2, two.presentation().orElseThrow().credentials().size());
        assertEquals(16, most.presentation().orElseThrow().credentials().size());
        assertEquals(
            NUMBERS, claim(whiteSpace.presentation().orElseThrow().credentials().get(1), "numbers").rawValue());
        assertEquals("TWDIW_ERROR_UNSUPPORTED", refused.errorName());
        assertEquals(Optional.empty(), refused.presentation());
    }

    /**
     * An audience and a nonce outside ASCII are encoded as UTF-8 and compared byte for byte, with no
     * normalization.
     */
    @Test
    void comparesAnAudienceAndANonceOutsideAsciiByteForByte() {
        TestData.Case entry = TestData.getCase("presentation_audience_and_nonce_outside_ascii");
        String text = readText(entry.input);
        String decomposedAudience = entry.audience.replace("é", "é");
        byte[] audience = utf8(entry.audience);
        byte[] nonce = utf8(entry.nonce);
        Presentation presentation = TwdiwVerify.verifyPresentation(
            text, PresentationOptions.builder().audience(entry.audience).nonce(entry.nonce).now(entry.now).build())
            .presentation()
            .orElseThrow();

        assertNotEquals(audience.length, entry.audience.length());
        assertNotEquals(nonce.length, entry.nonce.length());
        assertNotEquals(nonce.length, entry.nonce.codePointCount(0, entry.nonce.length()));
        assertNotEquals(entry.audience, decomposedAudience);
        assertEquals(entry.audience, presentation.audience());
        assertEquals(entry.nonce, presentation.nonce());
        assertTrue(
            TwdiwVerify.verifyPresentation(
                utf8(text), PresentationOptions.builder().audience(audience).nonce(nonce).now(entry.now).build())
                .valid());
        assertEquals(
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
            verifyUnicode(entry, text, utf8(decomposedAudience), nonce).errorName());
        assertEquals(
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
            verifyUnicode(entry, text, Arrays.copyOf(audience, audience.length - 1), nonce).errorName());
        assertEquals(
            "TWDIW_ERROR_NONCE_MISMATCH",
            verifyUnicode(entry, text, audience, Arrays.copyOf(nonce, nonce.length - 1)).errorName());
        assertEquals(
            "TWDIW_ERROR_NONCE_MISMATCH", verifyUnicode(entry, text, audience, utf8(entry.nonce + "́")).errorName());
    }

    /**
     * Verifies the presentation of a case against an audience and a nonce given as bytes.
     *
     * @param entry the case
     * @param text the presentation
     * @param audience the expected audience
     * @param nonce the expected nonce
     * @return the result
     */
    private static PresentationResult verifyUnicode(TestData.Case entry, String text, byte[] audience, byte[] nonce) {
        return TwdiwVerify.verifyPresentation(
            text, PresentationOptions.builder().audience(audience).nonce(nonce).now(entry.now).build());
    }

    /** A check is skipped only when its option is set, and the other check stays on. */
    @Test
    void skipsACheckOnlyWhenAskedTo() {
        String text = readText("inputs/presentation.txt");

        assertEquals(
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
            verify(text, presentationOptions().audience("https://other.example")).errorName());
        assertEquals("TWDIW_ERROR_NONCE_MISMATCH", verify(text, presentationOptions().nonce("other")).errorName());
        assertEquals("TWDIW_ERROR_INVALID_ARGUMENT", verify(text, presentationOptions().nonce("")).errorName());
        assertEquals("TWDIW_ERROR_INVALID_ARGUMENT", verify(text, presentationOptions().audience("")).errorName());
        assertEquals(
            "TWDIW_ERROR_INVALID_ARGUMENT", verify(text, presentationOptions().audience(new byte[0])).errorName());
        assertEquals(Optional.empty(), verify(text, presentationOptions().audience("")).presentation());
        assertTrue(
            verify(text, PresentationOptions.builder().nonce(NONCE).now(NOW).skipAudienceCheck(true)).valid());
        assertTrue(
            verify(text, PresentationOptions.builder().audience(AUDIENCE).now(NOW).skipNonceCheck(true)).valid());
        assertTrue(
            verify(text, PresentationOptions.builder().skipAudienceCheck(true).skipNonceCheck(true).now(NOW))
                .valid());
        assertTrue(
            verify(text, presentationOptions().audience("https://other.example").skipAudienceCheck(true)).valid());
        assertTrue(verify(text, presentationOptions().nonce("other").skipNonceCheck(true)).valid());
        assertTrue(verify(text, presentationOptions().audience("").skipAudienceCheck(true)).valid());
        assertEquals(
            "TWDIW_ERROR_NONCE_MISMATCH",
            verify(text, presentationOptions().nonce("other").skipAudienceCheck(true)).errorName());
        assertEquals(
            "TWDIW_ERROR_AUDIENCE_MISMATCH",
            verify(text, presentationOptions().audience("https://other.example").skipNonceCheck(true)).errorName());
        assertTrue(verify(text, presentationOptions().skipAudienceCheck(true).skipAudienceCheck(false)).valid());
    }

    /**
     * Verifies a presentation with the options of a builder.
     *
     * @param text the presentation
     * @param builder the builder of the options
     * @return the result
     */
    private static PresentationResult verify(String text, PresentationOptions.Builder builder) {
        return TwdiwVerify.verifyPresentation(text, builder.build());
    }

    /** Options that name no audience or no nonce can be built only when its check is skipped. */
    @Test
    void takesNoAudienceAndNoNonceOnlyWhenTheCheckIsSkipped() {
        String noAudience = "audience must be set unless skipAudienceCheck is set.";
        String noNonce = "nonce must be set unless skipNonceCheck is set.";

        assertEquals(noAudience, misuse(() -> PresentationOptions.builder().build()));
        assertEquals(noAudience, misuse(() -> PresentationOptions.builder().nonce(NONCE).now(NOW).build()));
        assertEquals(noNonce, misuse(() -> PresentationOptions.builder().audience(AUDIENCE).now(NOW).build()));
        assertEquals(
            noAudience, misuse(() -> PresentationOptions.builder().nonce(NONCE).skipNonceCheck(true).build()));
        assertEquals(
            noNonce, misuse(() -> PresentationOptions.builder().audience(AUDIENCE).skipAudienceCheck(true).build()));
        assertEquals(noNonce, misuse(() -> PresentationOptions.builder().skipAudienceCheck(true).build()));
        assertEquals(
            noAudience,
            misuse(() -> PresentationOptions.builder().skipAudienceCheck(true).skipAudienceCheck(false).build()));
    }

    /** Big and negative times of a presentation and of a status list reach the library unchanged. */
    @Test
    void handsBigAndNegativeTimesOfAPresentationToTheLibraryUnchanged() {
        String text = readText("inputs/presentation.txt");

        assertEquals("TWDIW_ERROR_EXPIRED", verify(text, presentationOptions().now(NOW + (1L << 32))).errorName());
        assertEquals("TWDIW_ERROR_EXPIRED", verify(text, presentationOptions().now(Long.MAX_VALUE)).errorName());
        assertEquals("TWDIW_ERROR_INVALID_ARGUMENT", verify(text, presentationOptions().now(-1)).errorName());
        assertEquals(
            "TWDIW_ERROR_INVALID_ARGUMENT", verify(text, presentationOptions().now(NOW - (1L << 32))).errorName());
        assertEquals(
            "TWDIW_ERROR_INVALID_ARGUMENT", verify(text, presentationOptions().now(Long.MIN_VALUE)).errorName());
        assertTrue(TestData.getCase("presentation_far_future").run().valid());
    }

    /**
     * A result printed to a log says its type, whether it is valid and its result code, and nothing a
     * credential or a presentation discloses.
     */
    @Test
    void describesAResultWithoutWhatItDiscloses() {
        CredentialResult credentialResult = TwdiwVerify.verifyCredential(readText("inputs/credential.txt"), at(NOW));
        PresentationResult presentationResult =
            TwdiwVerify.verifyPresentation(readText("inputs/presentation.txt"), presentationOptions().build());
        CredentialResult refused = TwdiwVerify.verifyCredential(readText("inputs/credential-tampered.txt"), at(NOW));
        StatusListResult status = checkWith(-1, null, statusListOptions().build());
        Presentation presentation = presentationResult.presentation().orElseThrow();
        List<String> disclosed = new ArrayList<>(
            List.of(presentation.holder(), presentation.audience(), presentation.nonce(), presentation.id(),
                presentation.holderPublicKey(), "did:", "{"));
        List<Credential> credentials = new ArrayList<>(presentation.credentials());

        credentials.add(credentialResult.credential().orElseThrow());

        for (Credential credential : credentials) {
            disclosed.addAll(
                List.of(credential.issuer(), credential.subject(), credential.id(), credential.holderPublicKey()));
            disclosed.addAll(credential.types());

            for (StatusEntry entry : credential.status()) {
                disclosed.add(entry.list());
            }

            for (Claim claim : credential.claims()) {
                disclosed.addAll(List.of(claim.name(), claim.rawValue(), claim.value().asString().orElseThrow()));
            }
        }

        assertEquals("CredentialResult[valid=true, errorName=TWDIW_SUCCESS, errorCode=0]", credentialResult.toString());
        assertEquals(
            "PresentationResult[valid=true, errorName=TWDIW_SUCCESS, errorCode=0]", presentationResult.toString());
        assertEquals("StatusListResult[valid=true, errorName=TWDIW_SUCCESS, errorCode=0]", status.toString());
        assertEquals(
            "CredentialResult[valid=false, errorName=TWDIW_ERROR_INVALID_SIGNATURE, errorCode=" + refused.errorCode()
                + "]",
            refused.toString());
        assertTrue(disclosed.contains("王小明"));
        assertTrue(disclosed.contains("A000000001"));

        for (String text : disclosed) {
            assertFalse(text.isEmpty());
            assertFalse(credentialResult.toString().contains(text), text);
            assertFalse(presentationResult.toString().contains(text), text);
            assertFalse(status.toString().contains(text), text);
        }
    }

    /** The result of a status list check tells whether the bit of the entry is set. */
    @Test
    void tellsWhetherTheBitOfAStatusEntryIsSet() {
        StatusListResult clear = checkWith(-1, null, statusListOptions().build());
        StatusListResult set =
            checkWith(0, readBytes("inputs/status-list-revocation-set.json"), statusListOptions().build());

        assertTrue(clear.valid());
        assertFalse(clear.set());
        assertEquals("TWDIW_SUCCESS", clear.errorName());
        assertEquals(0, clear.errorCode());
        assertEquals("Successful operation.", clear.message());
        assertArrayEquals(readBytes("expected/status_list_clear.json"), clear.json());
        assertEquals(readText("expected/status_list_clear.json"), clear.jsonText());
        assertTrue(set.valid());
        assertTrue(set.set());
        assertArrayEquals(readBytes("expected/status_list_set.json"), set.json());
    }

    /**
     * A status entry of a verified credential is checked with the list and the key as the bytes that were
     * downloaded.
     */
    @Test
    void checksAStatusEntryOfAVerifiedCredential() {
        Credential credential = TwdiwVerify.verifyCredential(readBytes("inputs/credential.txt"), at(NOW))
            .credential()
            .orElseThrow();
        StatusEntry entry = credential.status().get(0);
        StatusListResult result = TwdiwVerify.checkStatusList(
            readBytes("inputs/status-list-revocation.json"),
            readBytes("inputs/status-keys.json"),
            entry.list(),
            entry.index(),
            entry.purpose(),
            statusListOptions().build());

        assertTrue(result.valid());
        assertFalse(result.set());
        assertArrayEquals(readBytes("expected/status_list_clear.json"), result.json());
    }

    /** The key id is taken as given or from the list, and an empty one is taken as given. */
    @Test
    void takesTheKeyIdAsGivenOrFromTheListAndAnEmptyOneAsGiven() {
        assertTrue(checkWith(-1, null, statusListOptions().keyId("key-2").build()).valid());
        assertTrue(checkWith(-1, null, statusListOptions().keyId(utf8("key-2")).build()).valid());
        assertTrue(checkWith(-1, null, statusListOptions().build()).valid());
        assertEquals(
            "TWDIW_ERROR_INVALID_SIGNATURE",
            checkWith(-1, null, statusListOptions().keyId("key-1").build()).errorName());
        assertFalse(checkWith(-1, null, statusListOptions().keyId("").build()).valid());
        assertFalse(checkWith(-1, null, statusListOptions().keyId(new byte[0]).build()).valid());
        assertEquals(
            "TWDIW_ERROR_ELEMENT_NOT_FOUND",
            checkWith(-1, null, statusListOptions().keyId("鑰匙").build()).errorName());
        assertEquals(
            "TWDIW_ERROR_ELEMENT_NOT_FOUND",
            checkWith(-1, null, statusListOptions().keyId(NOT_TEXT[2]).build()).errorName());
    }

    /** Every check of a status list that fails says the bit is set. */
    @Test
    void failsClosed() {
        StatusListOptions options = statusListOptions().build();
        List<StatusListResult> refused = List.of(
            checkWith(4, utf8("suspension"), options),
            checkWith(3, utf8(""), options),
            checkWith(3, utf8("seven"), options),
            checkWith(2, utf8(""), options),
            checkWith(0, utf8(""), options),
            checkWith(1, utf8(""), options),
            checkWith(-1, null, statusListOptions().now(-1).build()),
            checkWith(-1, null, statusListOptions().now(NOW + (1L << 32)).build()),
            checkWith(-1, null, statusListOptions().now(Long.MAX_VALUE).build()));

        for (StatusListResult result : refused) {
            assertFalse(result.valid());
            assertTrue(result.set());
            assertEquals(
                "{\"valid\":false,\"error\":\"" + result.errorName() + "\",\"error_code\":" + result.errorCode()
                    + ",\"message\":\"" + result.message() + "\",\"set\":true}",
                result.jsonText());
        }

        assertEquals("TWDIW_ERROR_INVALID_ARGUMENT", refused.get(6).errorName());
        assertEquals("TWDIW_ERROR_EXPIRED", refused.get(7).errorName());
        assertEquals("TWDIW_ERROR_EXPIRED", refused.get(8).errorName());
    }

    /** Each text may have 1 MiB unless the options set another limit. */
    @Test
    void hasAnInputLimitOf1MibForEachTextUnlessAnotherIsSet() {
        String atLimit = repeat("a", TwdiwVerify.DEFAULT_MAX_INPUT_LENGTH);
        String beyond = atLimit + "a";
        CredentialOptions raised =
            CredentialOptions.builder().now(NOW).maxInputLength(TwdiwVerify.DEFAULT_MAX_INPUT_LENGTH + 1).build();

        assertEquals(1024 * 1024, TwdiwVerify.DEFAULT_MAX_INPUT_LENGTH);
        assertEquals(4 * 1024 * 1024, TwdiwVerify.LARGEST_MAX_INPUT_LENGTH);
        assertEquals(TwdiwVerify.DEFAULT_MAX_INPUT_LENGTH, at(NOW).maxInputLength());
        assertFalse(TwdiwVerify.verifyCredential(atLimit, at(NOW)).valid());
        assertFalse(TwdiwVerify.verifyCredential(utf8(atLimit), at(NOW)).valid());
        assertEquals(tooLong("text", 1048576), misuse(() -> TwdiwVerify.verifyCredential(beyond, at(NOW))));
        assertEquals(tooLong("text", 1048576), misuse(() -> TwdiwVerify.verifyCredential(utf8(beyond), at(NOW))));
        assertFalse(TwdiwVerify.verifyCredential(beyond, raised).valid());
        assertFalse(TwdiwVerify.verifyCredential(utf8(beyond), raised).valid());
    }

    /** The limit counts the bytes of the UTF-8 encoding, not the characters of a string. */
    @Test
    void countsBytesNotTheCharactersOfAString() {
        String text = repeat("王", 4);

        assertFalse(verifyWithLimit(text, 12).valid());

        for (int limit : new int[] {11, 4, 3}) {
            assertEquals(tooLong("text", limit), misuse(() -> verifyWithLimit(text, limit)));
        }

        assertFalse(verifyWithLimit("🙂", 4).valid());
        assertEquals(tooLong("text", 3), misuse(() -> verifyWithLimit("🙂", 3)));
        assertEquals(tooLong("text", 2), misuse(() -> verifyWithLimit("🙂", 2)));
        assertFalse(verifyWithLimit("é", 2).valid());
        assertEquals(tooLong("text", 1), misuse(() -> verifyWithLimit("é", 1)));
        misuse(() -> TwdiwVerify.verifyCredential(repeat("é", TwdiwVerify.DEFAULT_MAX_INPUT_LENGTH / 2 + 1), at(NOW)));
        assertFalse(
            TwdiwVerify.verifyCredential(repeat("é", TwdiwVerify.DEFAULT_MAX_INPUT_LENGTH / 2), at(NOW)).valid());
        assertEquals(0L, Arguments.countUtf8("", "text"));
        assertEquals(1L + 2L + 3L + 4L, Arguments.countUtf8("aé王🙂", "text"));
        assertEquals(3L, Arguments.countUtf8("￿", "text"));
        assertEquals(2L, Arguments.countUtf8("߿", "text"));
        assertEquals(1L, Arguments.countUtf8("\u007f", "text"));
        assertEquals(1L, Arguments.countUtf8("\u0000", "text"));
    }

    /**
     * Verifies a text as a credential with an input limit.
     *
     * @param text the text
     * @param limit the input limit
     * @return the result
     */
    private static CredentialResult verifyWithLimit(String text, int limit) {
        return TwdiwVerify.verifyCredential(text, CredentialOptions.builder().now(NOW).maxInputLength(limit).build());
    }

    /** The limit can be lowered to nothing, and the exception says what it is and how to change it. */
    @Test
    void hasAnInputLimitThatCanBeLoweredToNothingAndSaysWhatItIs() {
        String text = readText("inputs/credential.txt");

        assertFalse(verifyWithLimit("", 0).valid());
        assertTrue(verifyWithLimit(text, text.length()).valid());
        assertEquals(tooLong("text", 0), misuse(() -> verifyWithLimit("a", 0)));
        assertEquals(tooLong("text", text.length() - 1), misuse(() -> verifyWithLimit(text, text.length() - 1)));
    }

    /** The limit applies to every text of every function, each on its own. */
    @Test
    void appliesTheInputLimitToEveryTextOfEveryFunction() {
        String long5 = "aaaaa";
        String[] names = {"text", "key", "statusList", "statusIndex", "statusPurpose"};
        StatusListOptions four = StatusListOptions.builder().now(NOW).maxInputLength(4).build();
        PresentationOptions presentationFour = presentationOptions().audience("a").nonce("a").maxInputLength(4).build();

        assertEquals(
            tooLong("text", 4),
            misuse(() -> TwdiwVerify.verifyPresentation(long5, presentationFour)));
        assertEquals(
            tooLong("text", 4),
            misuse(() -> TwdiwVerify.verifyPresentation(utf8(long5), presentationFour)));
        assertEquals(
            tooLong("audience", 4),
            misuse(() -> presentationOptions().audience(long5).nonce("a").maxInputLength(4).build()));
        assertEquals(
            tooLong("audience", 4),
            misuse(() -> presentationOptions().audience(utf8(long5)).nonce("a").maxInputLength(4).build()));
        assertEquals(
            tooLong("nonce", 4),
            misuse(() -> presentationOptions().audience("a").nonce(long5).maxInputLength(4).build()));
        assertEquals(
            tooLong("nonce", 4),
            misuse(() -> presentationOptions().audience("a").nonce(utf8(long5)).maxInputLength(4).build()));
        assertEquals(tooLong("keyId", 4), misuse(() -> statusListOptions().keyId(long5).maxInputLength(4).build()));
        assertEquals(
            tooLong("keyId", 4), misuse(() -> statusListOptions().keyId(utf8(long5)).maxInputLength(4).build()));
        assertEquals(tooLong("nonce", 0), misuse(() -> presentationOptions().audience("").maxInputLength(0).build()));

        for (int position = 0; position < names.length; position++) {
            String[] texts = {"a", "a", "a", "a", "a"};
            byte[][] bytes = {utf8("a"), utf8("a"), utf8("a"), utf8("a"), utf8("a")};

            texts[position] = long5;
            bytes[position] = utf8(long5);

            assertEquals(
                tooLong(names[position], 4),
                misuse(() -> TwdiwVerify.checkStatusList(texts[0], texts[1], texts[2], texts[3], texts[4], four)));
            assertEquals(
                tooLong(names[position], 4),
                misuse(() -> TwdiwVerify.checkStatusList(bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], four)));
            assertEquals(
                tooLong(names[position], 4),
                misuse(() -> TwdiwVerify.checkStatusList(bytes[0], bytes[1], texts[2], texts[3], texts[4], four)));
        }

        assertFalse(TwdiwVerify.checkStatusList("aaaa", "aaaa", "aaaa", "aaaa", "aaaa", four).valid());
    }

    /** The largest limit lets the largest texts through, and no larger limit can be set. */
    @Test
    void takesTheLargestTextsTheInputLimitCanAllowAndNoLargerLimit() {
        int limit = TwdiwVerify.LARGEST_MAX_INPUT_LENGTH;
        String largest = repeat("a", limit);

        assertFalse(
            TwdiwVerify.verifyCredential(largest, CredentialOptions.builder().now(NOW).maxInputLength(limit).build())
                .valid());
        assertFalse(
            TwdiwVerify.verifyPresentation(
                largest,
                PresentationOptions.builder().audience(largest).nonce(largest).now(NOW).maxInputLength(limit).build())
                .valid());
        assertFalse(
            TwdiwVerify.checkStatusList(
                largest,
                largest,
                largest,
                largest,
                largest,
                StatusListOptions.builder().keyId(largest).now(NOW).maxInputLength(limit).build())
                .valid());
        assertEquals(
            "maxInputLength must be from 0 to 4194304, and is 4194305.",
            misuse(() -> CredentialOptions.builder().maxInputLength(limit + 1)));
        assertEquals(
            "maxInputLength must be from 0 to 4194304, and is -1.",
            misuse(() -> PresentationOptions.builder().maxInputLength(-1)));
        misuse(() -> StatusListOptions.builder().maxInputLength(Integer.MAX_VALUE));
        misuse(() -> StatusListOptions.builder().maxInputLength(Integer.MIN_VALUE));
        assertTrue(TwdiwVerify.verifyCredential(readText("inputs/credential.txt"), at(NOW)).valid());
    }

    /** A text gives the same document as a string and as bytes, and bytes are taken whole. */
    @Test
    void givesTheSameDocumentForAStringAndForBytes() {
        byte[] credential = readBytes("inputs/credential.txt");
        byte[] expected = readBytes("expected/credential_valid.json");
        byte[] terminated = Arrays.copyOf(credential, credential.length + 1);
        byte[] cut = Arrays.copyOf(credential, credential.length - 1);

        assertArrayEquals(expected, TwdiwVerify.verifyCredential(readText("inputs/credential.txt"), at(NOW)).json());
        assertArrayEquals(expected, TwdiwVerify.verifyCredential(credential, at(NOW)).json());
        assertFalse(TwdiwVerify.verifyCredential(terminated, at(NOW)).valid());
        assertFalse(TwdiwVerify.verifyCredential(cut, at(NOW)).valid());
    }

    /** Bytes reach the library unchanged, so bytes that are not UTF-8 are for it to refuse, with a result. */
    @Test
    void handsBytesToTheLibraryUnchangedSoBytesThatAreNotUtf8AreForItToRefuse() {
        byte[] presentation = readBytes("inputs/presentation.txt");

        for (byte[] bytes : NOT_TEXT) {
            assertFalse(TwdiwVerify.verifyCredential(bytes, at(NOW)).valid());
            assertFalse(TwdiwVerify.verifyPresentation(bytes, presentationOptions().build()).valid());
            assertFalse(
                TwdiwVerify.verifyPresentation(presentation, presentationOptions().audience(bytes).build()).valid());
            assertFalse(
                TwdiwVerify.verifyPresentation(presentation, presentationOptions().nonce(bytes).build()).valid());

            for (int position = 0; position < 5; position++) {
                StatusListResult result = checkWith(position, bytes, statusListOptions().build());

                assertFalse(result.valid());
                assertTrue(result.set());
            }
        }

        assertEquals(
            "TWDIW_ERROR_NONCE_MISMATCH",
            TwdiwVerify.verifyPresentation(presentation, presentationOptions().nonce(NOT_TEXT[0]).build()).errorName());
        assertEquals(
            "TWDIW_ERROR_NONCE_MISMATCH",
            TwdiwVerify.verifyPresentation(presentation, presentationOptions().nonce(NOT_TEXT[1]).build()).errorName());
        assertTrue(
            TwdiwVerify.verifyPresentation(presentation, presentationOptions().nonce(utf8(NONCE)).build()).valid());
    }

    /**
     * A string that holds a surrogate without its pair is refused as misuse wherever a text is taken. It is
     * never repaired: an encoder that replaces the surrogate would make two different texts equal.
     */
    @Test
    void refusesAStringWithASurrogateWithoutItsPairAndNeverRepairsIt() {
        StatusListOptions options = statusListOptions().build();
        byte[] list = readBytes("inputs/status-list-revocation.json");
        byte[] key = readBytes("inputs/status-keys.json");

        for (String text : NOT_WELL_FORMED) {
            List<String> messages = new ArrayList<>();

            messages.add(misuse(() -> TwdiwVerify.verifyCredential(text, at(NOW))));
            messages.add(misuse(() -> TwdiwVerify.verifyPresentation(text, presentationOptions().build())));
            messages.add(misuse(() -> presentationOptions().audience(text).build()));
            messages.add(misuse(() -> presentationOptions().nonce(text).build()));
            messages.add(misuse(() -> presentationOptions().nonce(text).skipNonceCheck(true).build()));
            messages.add(misuse(() -> statusListOptions().keyId(text).build()));
            messages.add(misuse(() -> TwdiwVerify.checkStatusList(text, "{}", "a", "7", "revocation", options)));
            messages.add(misuse(() -> TwdiwVerify.checkStatusList("a", text, "a", "7", "revocation", options)));
            messages.add(misuse(() -> TwdiwVerify.checkStatusList("a", "{}", text, "7", "revocation", options)));
            messages.add(misuse(() -> TwdiwVerify.checkStatusList("a", "{}", "a", text, "revocation", options)));
            messages.add(misuse(() -> TwdiwVerify.checkStatusList("a", "{}", "a", "7", text, options)));
            messages.add(misuse(() -> TwdiwVerify.checkStatusList(list, key, text, "7", "revocation", options)));
            messages.add(misuse(() -> TwdiwVerify.checkStatusList(list, key, "a", text, "revocation", options)));
            messages.add(misuse(() -> TwdiwVerify.checkStatusList(list, key, "a", "7", text, options)));

            for (String message : messages) {
                assertTrue(message.contains("holds a surrogate without its pair at index"), message);
                assertFalse(message.contains(text), message);
            }
        }

        assertEquals(
            "nonce holds a surrogate without its pair at index 2, so it is not well-formed Unicode. Hand over a"
                + " well-formed String or the bytes.",
            misuse(() -> presentationOptions().nonce("n-\ud800").build()));
        assertEquals(
            "TWDIW_ERROR_NONCE_MISMATCH",
            TwdiwVerify.verifyPresentation(
                readText("inputs/presentation.txt"), presentationOptions().nonce(utf8("n-?")).build())
                .errorName());
        assertFalse(TwdiwVerify.verifyCredential("🙂", at(NOW)).valid());
        assertArrayEquals(
            new byte[] {(byte) 0xf0, (byte) 0x9f, (byte) 0x99, (byte) 0x82},
            PresentationOptions.builder().audience("🙂").skipNonceCheck(true).build().audience().orElseThrow());
    }

    /** An argument that is null is refused with a NullPointerException that names it. */
    @Test
    void refusesAnArgumentThatIsNull() {
        CredentialOptions credentialOptions = at(NOW);
        PresentationOptions presentationOptions = presentationOptions().build();
        StatusListOptions options = statusListOptions().build();
        String text = "a";
        byte[] bytes = utf8("a");

        assertRefusesNull("text", () -> TwdiwVerify.verifyCredential((String) null, credentialOptions));
        assertRefusesNull("text", () -> TwdiwVerify.verifyCredential((byte[]) null, credentialOptions));
        assertRefusesNull("options", () -> TwdiwVerify.verifyCredential(text, null));
        assertRefusesNull("options", () -> TwdiwVerify.verifyCredential(bytes, null));
        assertRefusesNull("text", () -> TwdiwVerify.verifyPresentation((String) null, presentationOptions));
        assertRefusesNull("text", () -> TwdiwVerify.verifyPresentation((byte[]) null, presentationOptions));
        assertRefusesNull("options", () -> TwdiwVerify.verifyPresentation(text, null));
        assertRefusesNull("options", () -> TwdiwVerify.verifyPresentation(bytes, null));
        assertRefusesNull("text", () -> checkStatusList(null, text, text, text, text, options));
        assertRefusesNull("key", () -> checkStatusList(text, null, text, text, text, options));
        assertRefusesNull("statusList", () -> checkStatusList(text, text, null, text, text, options));
        assertRefusesNull("statusIndex", () -> checkStatusList(text, text, text, null, text, options));
        assertRefusesNull("statusPurpose", () -> checkStatusList(text, text, text, text, null, options));
        assertRefusesNull("options", () -> checkStatusList(text, text, text, text, text, null));
        assertRefusesNull("text", () -> checkStatusList(null, bytes, bytes, bytes, bytes, options));
        assertRefusesNull("key", () -> checkStatusList(bytes, null, bytes, bytes, bytes, options));
        assertRefusesNull("statusList", () -> checkStatusList(bytes, bytes, null, bytes, bytes, options));
        assertRefusesNull("statusIndex", () -> checkStatusList(bytes, bytes, bytes, null, bytes, options));
        assertRefusesNull("statusPurpose", () -> checkStatusList(bytes, bytes, bytes, bytes, null, options));
        assertRefusesNull("options", () -> checkStatusList(bytes, bytes, bytes, bytes, bytes, null));
        assertRefusesNull("text", () -> checkStatusList(null, bytes, text, text, text, options));
        assertRefusesNull("key", () -> checkStatusList(bytes, null, text, text, text, options));
        assertRefusesNull("statusList", () -> checkStatusList(bytes, bytes, null, text, text, options));
        assertRefusesNull("statusIndex", () -> checkStatusList(bytes, bytes, text, null, text, options));
        assertRefusesNull("statusPurpose", () -> checkStatusList(bytes, bytes, text, text, null, options));
        assertRefusesNull("options", () -> checkStatusList(bytes, bytes, text, text, text, null));
        assertRefusesNull("audience", () -> PresentationOptions.builder().audience((String) null));
        assertRefusesNull("audience", () -> PresentationOptions.builder().audience((byte[]) null));
        assertRefusesNull("nonce", () -> PresentationOptions.builder().nonce((String) null));
        assertRefusesNull("nonce", () -> PresentationOptions.builder().nonce((byte[]) null));
        assertRefusesNull("keyId", () -> StatusListOptions.builder().keyId((String) null));
        assertRefusesNull("keyId", () -> StatusListOptions.builder().keyId((byte[]) null));
    }

    /**
     * Checks that a call throws a NullPointerException that names the argument.
     *
     * @param name the name of the argument that is null
     * @param call the call
     */
    private static void assertRefusesNull(String name, Runnable call) {
        assertEquals(name, assertThrows(NullPointerException.class, call::run).getMessage());
    }

    /**
     * What a caller hands in is copied and what it gets cannot change a result: an array that is changed after
     * the options were built or while a result is held changes neither.
     */
    @Test
    void keepsItsOptionsAndItsResultsFromBeingChanged() {
        byte[] audience = utf8(AUDIENCE);
        byte[] nonce = utf8(NONCE);
        byte[] keyId = utf8("key-2");
        byte[] credential = readBytes("inputs/credential.txt");
        PresentationOptions presentationOptions =
            PresentationOptions.builder().audience(audience).nonce(nonce).now(NOW).build();
        StatusListOptions statusListOptions = StatusListOptions.builder().keyId(keyId).now(NOW).build();
        CredentialResult result = TwdiwVerify.verifyCredential(credential, at(NOW));
        byte[] json = result.json();

        Arrays.fill(audience, (byte) 'x');
        Arrays.fill(nonce, (byte) 'x');
        Arrays.fill(keyId, (byte) 'x');
        Arrays.fill(credential, (byte) 'x');
        Arrays.fill(json, (byte) 'x');
        Arrays.fill(presentationOptions.audience().orElseThrow(), (byte) 'y');
        Arrays.fill(presentationOptions.nonce().orElseThrow(), (byte) 'y');
        Arrays.fill(statusListOptions.keyId().orElseThrow(), (byte) 'y');

        assertTrue(TwdiwVerify.verifyPresentation(readText("inputs/presentation.txt"), presentationOptions).valid());
        assertTrue(checkWith(-1, null, statusListOptions).valid());
        assertArrayEquals(utf8(AUDIENCE), presentationOptions.audience().orElseThrow());
        assertArrayEquals(utf8(NONCE), presentationOptions.nonce().orElseThrow());
        assertArrayEquals(utf8("key-2"), statusListOptions.keyId().orElseThrow());
        assertArrayEquals(readBytes("expected/credential_valid.json"), result.json());
        assertEquals(new String(result.json(), StandardCharsets.UTF_8), result.jsonText());
        assertThrows(UnsupportedOperationException.class, () -> result.credential().orElseThrow().claims().clear());
        assertThrows(UnsupportedOperationException.class, () -> result.credential().orElseThrow().types().add("a"));
        assertThrows(UnsupportedOperationException.class, () -> result.credential().orElseThrow().status().remove(0));
    }

    /** Options give back what was set, and what a call applies when nothing was set. */
    @Test
    void givesTheOptionsAsTheyWereBuilt() {
        CredentialOptions credentialOptions =
            CredentialOptions.builder().now(-5).clockSkew(86400).maxInputLength(0).build();
        PresentationOptions presentationOptions = PresentationOptions.builder()
            .audience("é")
            .nonce(new byte[] {1, 2})
            .skipNonceCheck(true)
            .now(Long.MAX_VALUE)
            .clockSkew(30)
            .maxInputLength(64)
            .build();
        PresentationOptions skipped =
            PresentationOptions.builder().skipAudienceCheck(true).skipNonceCheck(true).build();
        StatusListOptions statusListOptions = StatusListOptions.builder().build();

        assertEquals(OptionalLong.of(-5), credentialOptions.now());
        assertEquals(86400L, credentialOptions.clockSkew());
        assertEquals(0, credentialOptions.maxInputLength());
        assertEquals(0L, CredentialOptions.builder().build().clockSkew());
        assertArrayEquals(new byte[] {(byte) 0xc3, (byte) 0xa9}, presentationOptions.audience().orElseThrow());
        assertArrayEquals(new byte[] {1, 2}, presentationOptions.nonce().orElseThrow());
        assertFalse(presentationOptions.skipAudienceCheck());
        assertTrue(presentationOptions.skipNonceCheck());
        assertEquals(OptionalLong.of(Long.MAX_VALUE), presentationOptions.now());
        assertEquals(30L, presentationOptions.clockSkew());
        assertEquals(64, presentationOptions.maxInputLength());
        assertEquals(Optional.empty(), skipped.audience());
        assertEquals(Optional.empty(), skipped.nonce());
        assertEquals(OptionalLong.empty(), skipped.now());
        assertTrue(skipped.skipAudienceCheck());
        assertEquals(Optional.empty(), statusListOptions.keyId());
        assertEquals(OptionalLong.empty(), statusListOptions.now());
        assertEquals(0L, statusListOptions.clockSkew());
        assertEquals(TwdiwVerify.DEFAULT_MAX_INPUT_LENGTH, statusListOptions.maxInputLength());
        assertEquals(
            OptionalLong.of(7), StatusListOptions.builder().now(7).keyId("a").keyId(new byte[] {3}).build().now());
        assertArrayEquals(
            new byte[] {3}, StatusListOptions.builder().keyId("a").keyId(new byte[] {3}).build().keyId().orElseThrow());
        assertArrayEquals(
            utf8("a"), StatusListOptions.builder().keyId(new byte[] {3}).keyId("a").build().keyId().orElseThrow());
    }
}
