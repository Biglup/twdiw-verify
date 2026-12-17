/*
 * \file RedactionTest.java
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
import static io.biglup.twdiw.verify.TestData.readText;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.PropertyAccessor;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.NotSerializableException;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * Tests that a result is safe to print and to serialize: that nothing a credential discloses is written,
 * however the result is held and whatever writes it.
 *
 * <p>The tools that write are the ones a Java program prints and logs with, a walk over every instance field
 * by reflection, Java serialization, Gson and Jackson. None of them follows static fields, and none calls the
 * methods of a result that give the document and the verified data. A tool that does either is outside what
 * is tested, and one test shows that it finds what a result discloses.
 */
class RedactionTest {
    /** The address of the revocation list of the shared test data. */
    private static final String REVOCATION_LIST = "https://issuer.example/api/status-list/ExampleMemberCredential/r0";

    /** The length in UTF-8 bytes of the shortest value or name of a claim that is searched for. */
    private static final int SHORTEST = 8;

    /** Gson as a program has it when it sets nothing. */
    private static final Gson GSON = new Gson();

    /**
     * Gson set to write everything it can from the fields of an object: fields that are null, fields that are
     * transient, numbers that JSON does not have and the keys of a map as objects. Static fields stay left out.
     */
    private static final Gson GSON_WITH_EVERYTHING = new GsonBuilder()
        .serializeNulls()
        .enableComplexMapKeySerialization()
        .serializeSpecialFloatingPointValues()
        .disableHtmlEscaping()
        .excludeFieldsWithModifiers(Modifier.STATIC)
        .create();

    /** Jackson as a program has it when it sets nothing. */
    private static final ObjectMapper JACKSON = new ObjectMapper();

    /** Jackson set to write an object that has no property as an empty object and not to refuse it. */
    private static final ObjectMapper JACKSON_WITH_EMPTY_BEANS =
        JsonMapper.builder().disable(SerializationFeature.FAIL_ON_EMPTY_BEANS).build();

    /** Jackson set to write every field of an object, whatever its visibility. */
    private static final ObjectMapper JACKSON_WITH_FIELDS = JsonMapper.builder()
        .visibility(PropertyAccessor.FIELD, JsonAutoDetect.Visibility.ANY)
        .disable(SerializationFeature.FAIL_ON_EMPTY_BEANS)
        .build();

    /** Creates the tests. The test framework does so once for each test. */
    RedactionTest() {
    }

    /**
     * Gives the ways a value is written, each with a name. A way that refuses a value gives what it wrote
     * before and the text of its refusal.
     *
     * @return the ways, in a fixed order
     */
    private static Map<String, Function<Object, String>> renderings() {
        Map<String, Function<Object, String>> renderings = new LinkedHashMap<>();

        renderings.put("toString", Object::toString);
        renderings.put("String.valueOf", String::valueOf);
        renderings.put("string concatenation", held -> "held: " + held);
        renderings.put("String.format with %s", held -> String.format("%s", held));
        renderings.put("Objects.toString", Objects::toString);
        renderings.put("StringBuilder.append", held -> new StringBuilder().append(held).toString());
        renderings.put("MessageFormat.format", held -> MessageFormat.format("{0}", held));
        renderings.put("Arrays.deepToString", held -> Arrays.deepToString(new Object[] {held}));
        renderings.put("a walk over every instance field", ObjectWalker::render);
        renderings.put("Java serialization", RedactionTest::serialize);
        renderings.put("Gson", held -> withGson(GSON, held));
        renderings.put("Gson set to write everything", held -> withGson(GSON_WITH_EVERYTHING, held));
        renderings.put("Jackson", held -> withJackson(JACKSON, held));
        renderings.put("Jackson with empty beans", held -> withJackson(JACKSON_WITH_EMPTY_BEANS, held));
        renderings.put("Jackson set to write every field", held -> withJackson(JACKSON_WITH_FIELDS, held));

        return renderings;
    }

    /**
     * Gives the ways that read the fields of an object, which are the ones that write what the verified data
     * holds.
     *
     * @return the names of the ways
     */
    private static List<String> fieldReaders() {
        return List.of(
            "a walk over every instance field",
            "Gson",
            "Gson set to write everything",
            "Jackson set to write every field");
    }

    /**
     * Writes a value with Java serialization.
     *
     * @param held the value
     * @return the bytes that were written, read as text, and the refusal when there was one
     */
    private static String serialize(Object held) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        String refusal = "";

        try (ObjectOutputStream stream = new ObjectOutputStream(bytes)) {
            stream.writeObject(held);
        } catch (IOException refused) {
            refusal = refused.toString();
        }

        return new String(bytes.toByteArray(), StandardCharsets.UTF_8) + " " + refusal;
    }

    /**
     * Writes a value with Gson.
     *
     * @param gson the Gson to write with
     * @param held the value
     * @return the JSON text, or the refusal when Gson does not write the value
     */
    private static String withGson(Gson gson, Object held) {
        try {
            return gson.toJson(held);
        } catch (RuntimeException refused) {
            return "refused: " + refused;
        }
    }

    /**
     * Writes a value with Jackson.
     *
     * @param mapper the mapper to write with
     * @param held the value
     * @return the JSON text, or the refusal when Jackson does not write the value
     */
    private static String withJackson(ObjectMapper mapper, Object held) {
        try {
            return mapper.writeValueAsString(held);
        } catch (JsonProcessingException | RuntimeException refused) {
            return "refused: " + refused;
        }
    }

    /**
     * Verifies the credential of the shared test data.
     *
     * @return the result, which is valid
     */
    private static CredentialResult credentialResult() {
        return TwdiwVerify.verifyCredential(
            readText("inputs/credential.txt"), CredentialOptions.builder().now(NOW).build());
    }

    /**
     * Verifies the presentation of the shared test data.
     *
     * @return the result, which is valid
     */
    private static PresentationResult presentationResult() {
        return TwdiwVerify.verifyPresentation(
            readText("inputs/presentation.txt"),
            PresentationOptions.builder().audience(AUDIENCE).nonce(NONCE).now(NOW).build());
    }

    /**
     * Checks the status list of the shared test data whose bit is set.
     *
     * @return the result, which is valid
     */
    private static StatusListResult statusListResult() {
        return TwdiwVerify.checkStatusList(
            readText("inputs/status-list-revocation-set.json"),
            readText("inputs/status-keys.json"),
            REVOCATION_LIST,
            "7",
            "revocation",
            StatusListOptions.builder().now(NOW).build());
    }

    /**
     * Gives what a credential discloses: the values and the names of its claims, the issuer, the holder, the
     * key of the holder and the identifier of the credential. A value or a name of fewer than eight bytes is
     * left out, because a text that short is found by chance, in the name of a field for one.
     *
     * @param credential the credential
     * @return the texts to search for
     */
    private static List<Needles> needlesOf(Credential credential) {
        List<Needles> needles = new ArrayList<>();

        for (Claim claim : credential.claims()) {
            String value = claim.value().asString().orElseThrow();

            if (TestData.utf8(value).length >= SHORTEST) {
                needles.add(new Needles("the value of the claim " + claim.name(), value));
            }

            if (TestData.utf8(claim.name()).length >= SHORTEST) {
                needles.add(new Needles("the name of the claim " + claim.name(), claim.name()));
            }
        }

        needles.add(new Needles("the issuer", credential.issuer()));
        needles.add(new Needles("the holder", credential.subject()));
        needles.add(new Needles("the key of the holder", credential.holderPublicKey()));
        needles.add(new Needles("the identifier of the credential", credential.id()));

        return needles;
    }

    /**
     * Gives what a presentation discloses: its holder, the key of the holder, its identifier and what each of
     * its credentials discloses.
     *
     * @param presentation the presentation
     * @return the texts to search for
     */
    private static List<Needles> needlesOf(Presentation presentation) {
        List<Needles> needles = new ArrayList<>();

        needles.add(new Needles("the holder of the presentation", presentation.holder()));
        needles.add(new Needles("the key of the holder of the presentation", presentation.holderPublicKey()));
        needles.add(new Needles("the identifier of the presentation", presentation.id()));

        for (Credential credential : presentation.credentials()) {
            needles.addAll(needlesOf(credential));
        }

        return needles;
    }

    /**
     * Gives a valid result of each kind with what it must not write. A status list result discloses no claim,
     * and what it must not write is its document.
     *
     * @return the results, each with the texts to search for
     */
    private static Map<VerificationResult, List<Needles>> subjects() {
        Map<VerificationResult, List<Needles>> subjects = new LinkedHashMap<>();
        CredentialResult credential = credentialResult();
        PresentationResult presentation = presentationResult();
        StatusListResult status = statusListResult();
        List<Needles> ofCredential = needlesOf(credential.credential().orElseThrow());
        List<Needles> ofPresentation = needlesOf(presentation.presentation().orElseThrow());

        ofCredential.add(new Needles("the document", credential.jsonText()));
        ofPresentation.add(new Needles("the document", presentation.jsonText()));

        subjects.put(credential, ofCredential);
        subjects.put(presentation, ofPresentation);
        subjects.put(status, List.of(new Needles("the document", status.jsonText())));

        return subjects;
    }

    /**
     * Finds what a text holds of what must not be written.
     *
     * @param needles the texts to search for
     * @param written what was written
     * @return a description of the first text that was found, or null when none is there
     */
    private static String find(List<Needles> needles, String written) {
        for (Needles needle : needles) {
            String form = needle.findIn(written);

            if (form != null) {
                return needle.name() + " as " + form.substring(0, Math.min(form.length(), 60));
            }
        }

        return null;
    }

    /**
     * No way of writing a value writes a claim, an identifier, a key or the document of a result the value
     * holds, as text, as hexadecimal digits, as numbers or as Base64, for any kind of result and any way of
     * holding it.
     */
    @Test
    void disclosesNothingHoweverAResultIsHeldAndWritten() {
        Map<String, Function<Object, String>> renderings = renderings();
        List<String> leaks = new ArrayList<>();
        int combinations = 0;
        int holds = 0;

        for (Map.Entry<VerificationResult, List<Needles>> subject : subjects().entrySet()) {
            Map<String, Object> held = Holders.hold(subject.getKey());

            holds = held.size();

            for (Map.Entry<String, Object> hold : held.entrySet()) {
                for (Map.Entry<String, Function<Object, String>> rendering : renderings.entrySet()) {
                    String written = rendering.getValue().apply(hold.getValue());
                    String found = find(subject.getValue(), written);

                    assertFalse(written.isEmpty());

                    if (found != null) {
                        leaks.add(
                            subject.getKey().getClass().getSimpleName() + " held as " + hold.getKey() + ", written by "
                                + rendering.getKey() + ": " + found);
                    }

                    combinations++;
                }
            }
        }

        assertEquals(16, holds);
        assertEquals(15, renderings.size());
        assertEquals(3 * 16 * 15, combinations);
        assertEquals(List.of(), leaks, leaks.size() + " of " + combinations + " combinations disclose something");
    }

    /**
     * The search the other tests rely on finds every text in what each way writes for a value that hides
     * nothing: a list of the texts themselves.
     */
    @Test
    void findsEveryTextInWhatIsWrittenForAValueThatHidesNothing() {
        for (Map.Entry<VerificationResult, List<Needles>> subject : subjects().entrySet()) {
            List<String> open = new ArrayList<>();

            for (Needles needle : subject.getValue()) {
                open.add(needle.forms().get(0));
            }

            for (Map.Entry<String, Function<Object, String>> rendering : renderings().entrySet()) {
                String written = rendering.getValue().apply(open);

                for (Needles needle : subject.getValue()) {
                    assertNotNull(needle.findIn(written), rendering.getKey() + " for " + needle.name());
                }
            }
        }
    }

    /**
     * The verified data is not safe to hand to a tool that reads fields, and the search finds that: when a
     * credential or a presentation is written itself, on its own or held by another object, every text it
     * discloses is found in what each such tool writes.
     */
    @Test
    void findsWhatTheVerifiedDataDisclosesWhenItIsWritten() {
        Credential credential = credentialResult().credential().orElseThrow();
        Presentation presentation = presentationResult().presentation().orElseThrow();
        Map<Object, List<Needles>> open = new LinkedHashMap<>();

        open.put(credential, needlesOf(credential));
        open.put(new Holders.PrivateObjectField(credential), needlesOf(credential));
        open.put(new Object[] {credential}, needlesOf(credential));
        open.put(presentation, needlesOf(presentation));
        open.put(new Holders.Box<>(presentation), needlesOf(presentation));

        for (Map.Entry<Object, List<Needles>> entry : open.entrySet()) {
            for (String name : fieldReaders()) {
                String written = renderings().get(name).apply(entry.getKey());

                for (Needles needle : entry.getValue()) {
                    assertNotNull(needle.findIn(written), name + " for " + needle.name() + ": " + written);
                }
            }
        }

        assertEquals(7, needlesOf(credential).size());
        assertEquals(8, needlesOf(presentation).size());
        assertFalse(credential.toString().contains(credential.issuer()));
        assertFalse(presentation.toString().contains(presentation.holder()));
    }

    /**
     * The search finds the document in every form its bytes are written in: as numbers by {@code Arrays} and
     * by Gson, as Base64 by Jackson and by the encoders of Java, also in the middle of a longer buffer, and as
     * hexadecimal digits.
     */
    @Test
    void findsEveryFormBytesAreWrittenIn() {
        CredentialResult result = credentialResult();
        Needles document = new Needles("the document", result.jsonText());
        byte[] bytes = result.json();
        List<String> written = new ArrayList<>();
        StringBuilder hexadecimal = new StringBuilder();
        StringBuilder unsigned = new StringBuilder();

        for (byte value : bytes) {
            hexadecimal.append(String.format("%02X:", value & 0xff));
            unsigned.append(value & 0xff).append(' ');
        }

        written.add(Arrays.toString(bytes));
        written.add(hexadecimal.toString());
        written.add(unsigned.toString());
        written.add(Base64.getEncoder().encodeToString(bytes));
        written.add(Base64.getUrlEncoder().encodeToString(bytes));

        for (int offset = 1; offset < 3; offset++) {
            byte[] longer = new byte[bytes.length + offset + 5];

            Arrays.fill(longer, (byte) 0xfb);
            System.arraycopy(bytes, 0, longer, offset, bytes.length);
            written.add(Base64.getEncoder().encodeToString(longer));
            written.add(Base64.getUrlEncoder().encodeToString(longer));
        }

        for (String name : List.of("Gson", "Jackson", "a walk over every instance field", "Java serialization")) {
            assertNotNull(document.findIn(renderings().get(name).apply(bytes)), name);
        }

        assertEquals(9, written.size());

        for (String text : written) {
            assertNotNull(document.findIn(text), text);
        }

        assertTrue(new String(bytes, StandardCharsets.UTF_8).contains("王小明"));
        assertNotNull(new Needles("a name", "王小明").findIn("{\"value\":\"\\u738b\\u5c0f\\u660e\"}"));
        assertNotNull(new Needles("a name", "王小明").findIn("{\"value\":\"\\u738B\\u5C0F\\u660E\"}"));
        assertNull(new Needles("a name", "王小明").findIn(result.toString()));
    }

    /**
     * The stated limit: a walk that also follows static fields reaches the table the binding keeps the
     * document and the verified data in, and writes what every result discloses. A result is safe with tools
     * that write an object, not with tools that write the static state of its classes.
     */
    @Test
    void findsWhatAResultDisclosesWhenStaticFieldsAreFollowed() {
        for (Map.Entry<VerificationResult, List<Needles>> subject : subjects().entrySet()) {
            String followed = new ObjectWalker(subject.getKey(), true).text();

            for (Needles needle : subject.getValue()) {
                assertNotNull(needle.findIn(followed), needle.name());
                assertNull(needle.findIn(ObjectWalker.render(subject.getKey())), needle.name());
            }
        }
    }

    /**
     * The instance fields of a result are the validity, the name of the result code, the result code and the
     * message, and whether the bit is set for a status list. The only static field is the table, and no
     * instance field has the type the table holds.
     */
    @Test
    void hasNoInstanceFieldForWhatItDiscloses() {
        Set<String> instanceFields = new TreeSet<>();
        Set<String> staticFields = new TreeSet<>();
        List<Class<?>> types = List.of(
            VerificationResult.class, CredentialResult.class, PresentationResult.class, StatusListResult.class);

        for (Class<?> type : types) {
            for (Field field : type.getDeclaredFields()) {
                boolean isStatic = Modifier.isStatic(field.getModifiers());

                (isStatic ? staticFields : instanceFields).add(type.getSimpleName() + "." + field.getName());

                assertFalse(Modifier.isPublic(field.getModifiers()), field.getName());
                assertTrue(
                    isStatic || field.getType().isPrimitive() || field.getType() == String.class, field.getName());
            }
        }

        assertEquals(
            Set.of(
                "VerificationResult.valid",
                "VerificationResult.errorName",
                "VerificationResult.errorCode",
                "VerificationResult.message",
                "StatusListResult.set"),
            instanceFields);
        assertEquals(Set.of("VerificationResult.VAULT"), staticFields);
    }

    /**
     * A serializer that reads fields writes the validity, the name of the result code, the result code and
     * the message of a result, and whether the bit is set for a status list, and nothing else.
     */
    @Test
    void writesTheFieldsOfAResultAndNothingElse() {
        String common = "\"valid\":true,\"errorName\":\"TWDIW_SUCCESS\",\"errorCode\":0,"
            + "\"message\":\"Successful operation.\"";

        assertEquals("{" + common + "}", GSON.toJson(credentialResult()));
        assertEquals("{" + common + "}", GSON_WITH_EVERYTHING.toJson(presentationResult()));
        assertEquals("{\"set\":true," + common + "}", GSON.toJson(statusListResult()));
        assertEquals("{" + common + "}", withJackson(JACKSON_WITH_FIELDS, credentialResult()));
        assertEquals("{" + common + ",\"set\":true}", withJackson(JACKSON_WITH_FIELDS, statusListResult()));
        assertEquals("{}", withJackson(JACKSON_WITH_EMPTY_BEANS, presentationResult()));
        assertTrue(withJackson(JACKSON, credentialResult()).startsWith("refused: "));
        assertEquals("{\"result\":{}}", withJackson(JACKSON_WITH_EMPTY_BEANS, new Holders.Bean(credentialResult())));
    }

    /** A result is not written by Java serialization: no result class is serializable. */
    @Test
    void isNotSerializable() {
        for (VerificationResult result : subjects().keySet()) {
            assertFalse(result instanceof Serializable);
            assertThrows(
                NotSerializableException.class,
                () -> new ObjectOutputStream(new ByteArrayOutputStream()).writeObject(result));
        }

        assertFalse(Serializable.class.isAssignableFrom(VerificationResult.class));
    }
}
