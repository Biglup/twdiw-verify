/*
 * \file TwdiwVerify.java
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

import java.util.Objects;
import java.util.OptionalLong;

/**
 * The functions of the binding: each hands its arguments to the C library and reads its answer.
 *
 * <p>Every text is taken as a {@link String} or as bytes. A string is encoded as UTF-8, and one that holds a
 * surrogate without its pair is refused with an {@link IllegalArgumentException}: it is never repaired. Bytes
 * reach the library unchanged, which is the way to verify a text exactly as it was received. They are copied
 * before the library reads them, so an array that is changed during or after a call does not change what was
 * verified.
 *
 * <p>A credential, a presentation or a status list that is refused is a result that says why, with
 * {@code valid()} false. An exception means the call was misused, there was no memory for it, or the library
 * has a defect:
 *
 * <ul>
 *   <li>{@link NullPointerException} for an argument that is null.</li>
 *   <li>{@link IllegalArgumentException} for a text that is longer than the input limit of the options and
 *       for a string that is not well-formed Unicode. Nothing is allocated for such a text.</li>
 *   <li>{@link OutOfMemoryError} when there is no memory for the buffers of the call.</li>
 *   <li>{@link TwdiwInternalException} when the C library did what it never does. It carries the result code
 *       of the library and nothing from the input.</li>
 *   <li>{@link UnsatisfiedLinkError} when the native library could not be loaded.</li>
 * </ul>
 *
 * <p>Every function can be called from several threads at the same time.
 */
public final class TwdiwVerify {
    /**
     * The largest number of UTF-8 bytes a text handed to a call may have when the options set no
     * {@code maxInputLength}: 1 MiB, which is far more than a wallet credential, a presentation or a status
     * list takes.
     */
    public static final int DEFAULT_MAX_INPUT_LENGTH = 1048576;

    /**
     * The largest value {@code maxInputLength} takes: 4 MiB. The heaviest call, a presentation of that length,
     * then asks for about 572 MiB of buffers on a 64 bit platform for the time it runs.
     */
    public static final int LARGEST_MAX_INPUT_LENGTH = 4194304;

    /** This class has only static members. */
    private TwdiwVerify() {
    }

    /**
     * Gets the version of the C library the binding was built from, such as {@code 0.1.0}. It is also the
     * version of the binding.
     *
     * @return the version, never null
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     */
    public static String version() {
        return NativeLibrary.libraryVersion();
    }

    /**
     * Verifies a wallet credential.
     *
     * <p>The checks are the issuer signature, the validity period, that {@code sub} and {@code cnf.jwk} name
     * the same key, and the disclosures. Only a presentation proves that the presenter holds that key.
     * Issuer trust, revocation, suspension and the schema are not checked and stay with the caller.
     *
     * <p>A credential that does not verify is a result with {@code valid()} false, not an exception.
     *
     * @param text the credential in SD-JWT compact form, not null. It is encoded as UTF-8.
     * @param options the time, the clock skew and the input limit, not null
     * @return the result, never null
     * @throws NullPointerException when an argument is null
     * @throws IllegalArgumentException when the text is longer than the input limit, or holds a surrogate
     *     without its pair
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     * @throws TwdiwInternalException when the library has a defect, which no input is meant to cause
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     */
    public static CredentialResult verifyCredential(String text, CredentialOptions options) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(options, "options");

        return verifyCredentialBytes(Arguments.encode(text, "text", options.maxInputLength()), options);
    }

    /**
     * Verifies a wallet credential given as bytes, which reach the library unchanged: nothing is decoded,
     * normalized or repaired. Bytes that are not UTF-8 are for the library to refuse, with a result.
     *
     * @param text the credential in SD-JWT compact form, as bytes, not null
     * @param options the time, the clock skew and the input limit, not null
     * @return the result, never null
     * @throws NullPointerException when an argument is null
     * @throws IllegalArgumentException when the text is longer than the input limit
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     * @throws TwdiwInternalException when the library has a defect, which no input is meant to cause
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     * @see #verifyCredential(String, CredentialOptions)
     */
    public static CredentialResult verifyCredential(byte[] text, CredentialOptions options) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(options, "options");

        return verifyCredentialBytes(Arguments.check(text, "text", options.maxInputLength()), options);
    }

    /**
     * Verifies a wallet presentation and every credential it carries.
     *
     * <p>The checks are the holder signature, the audience, the nonce, the validity period and each credential
     * as {@link #verifyCredential(String, CredentialOptions)} does. The audience and the nonce the
     * presentation is checked against are set in the options, and so is skipping either check.
     *
     * <p>A presentation that does not verify is a result with {@code valid()} false, not an exception.
     *
     * @param text the presentation JWT, not null. It is encoded as UTF-8.
     * @param options what the presentation is checked against, the time, the clock skew and the input limit,
     *     not null
     * @return the result, never null
     * @throws NullPointerException when an argument is null
     * @throws IllegalArgumentException when the text is longer than the input limit, or holds a surrogate
     *     without its pair
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     * @throws TwdiwInternalException when the library has a defect, which no input is meant to cause
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     */
    public static PresentationResult verifyPresentation(String text, PresentationOptions options) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(options, "options");

        return verifyPresentationBytes(Arguments.encode(text, "text", options.maxInputLength()), options);
    }

    /**
     * Verifies a wallet presentation given as bytes, which reach the library unchanged.
     *
     * @param text the presentation JWT, as bytes, not null
     * @param options what the presentation is checked against, the time, the clock skew and the input limit,
     *     not null
     * @return the result, never null
     * @throws NullPointerException when an argument is null
     * @throws IllegalArgumentException when the text is longer than the input limit
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     * @throws TwdiwInternalException when the library has a defect, which no input is meant to cause
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     * @see #verifyPresentation(String, PresentationOptions)
     */
    public static PresentationResult verifyPresentation(byte[] text, PresentationOptions options) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(options, "options");

        return verifyPresentationBytes(Arguments.check(text, "text", options.maxInputLength()), options);
    }

    /**
     * Verifies a status list and reads the bit of one status entry in it.
     *
     * <p>This is the offline half of the revocation and suspension check: the caller downloads the list and
     * obtains the key, and decides whether the key is to be trusted.
     *
     * <p>A check that fails is a result with {@code valid()} false and {@code set()} true, not an exception.
     *
     * @param text the status list as it was downloaded, not null: the answer of the issuer, which is a JSON
     *     object whose {@code statusList} member is the token, or the token on its own
     * @param key the key the list must be signed with, not null: the JSON text of one JSON Web Key or of a
     *     JSON Web Key Set. With a set, the key id of the options chooses the key.
     * @param statusList the {@code list} of a status entry of a verified credential, not null
     * @param statusIndex the {@code index} of that status entry, not null
     * @param statusPurpose the {@code purpose} of that status entry, not null
     * @param options the key id, the time, the clock skew and the input limit, not null
     * @return the result, never null
     * @throws NullPointerException when an argument is null
     * @throws IllegalArgumentException when a text is longer than the input limit, or holds a surrogate
     *     without its pair
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     * @throws TwdiwInternalException when the library has a defect, which no input is meant to cause
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     */
    public static StatusListResult checkStatusList(
        String text,
        String key,
        String statusList,
        String statusIndex,
        String statusPurpose,
        StatusListOptions options) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(statusList, "statusList");
        Objects.requireNonNull(statusIndex, "statusIndex");
        Objects.requireNonNull(statusPurpose, "statusPurpose");
        Objects.requireNonNull(options, "options");

        int limit = options.maxInputLength();

        return checkStatusListBytes(
            Arguments.encode(text, "text", limit),
            Arguments.encode(key, "key", limit),
            Arguments.encode(statusList, "statusList", limit),
            Arguments.encode(statusIndex, "statusIndex", limit),
            Arguments.encode(statusPurpose, "statusPurpose", limit),
            options);
    }

    /**
     * Verifies a status list and reads the bit of one status entry in it, with the list and the key as the
     * bytes that were downloaded and the status entry as the strings a verified credential gives.
     *
     * @param text the status list as it was downloaded, as bytes, not null
     * @param key the key the list must be signed with, as bytes, not null
     * @param statusList the {@code list} of a status entry of a verified credential, not null
     * @param statusIndex the {@code index} of that status entry, not null
     * @param statusPurpose the {@code purpose} of that status entry, not null
     * @param options the key id, the time, the clock skew and the input limit, not null
     * @return the result, never null
     * @throws NullPointerException when an argument is null
     * @throws IllegalArgumentException when a text is longer than the input limit, or a string holds a
     *     surrogate without its pair
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     * @throws TwdiwInternalException when the library has a defect, which no input is meant to cause
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     * @see #checkStatusList(String, String, String, String, String, StatusListOptions)
     */
    public static StatusListResult checkStatusList(
        byte[] text,
        byte[] key,
        String statusList,
        String statusIndex,
        String statusPurpose,
        StatusListOptions options) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(statusList, "statusList");
        Objects.requireNonNull(statusIndex, "statusIndex");
        Objects.requireNonNull(statusPurpose, "statusPurpose");
        Objects.requireNonNull(options, "options");

        int limit = options.maxInputLength();

        return checkStatusListBytes(
            Arguments.check(text, "text", limit),
            Arguments.check(key, "key", limit),
            Arguments.encode(statusList, "statusList", limit),
            Arguments.encode(statusIndex, "statusIndex", limit),
            Arguments.encode(statusPurpose, "statusPurpose", limit),
            options);
    }

    /**
     * Verifies a status list and reads the bit of one status entry in it, with every text as bytes, which
     * reach the library unchanged.
     *
     * @param text the status list as it was downloaded, as bytes, not null
     * @param key the key the list must be signed with, as bytes, not null
     * @param statusList the {@code list} of a status entry of a verified credential, as bytes, not null
     * @param statusIndex the {@code index} of that status entry, as bytes, not null
     * @param statusPurpose the {@code purpose} of that status entry, as bytes, not null
     * @param options the key id, the time, the clock skew and the input limit, not null
     * @return the result, never null
     * @throws NullPointerException when an argument is null
     * @throws IllegalArgumentException when a text is longer than the input limit
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     * @throws TwdiwInternalException when the library has a defect, which no input is meant to cause
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     * @see #checkStatusList(String, String, String, String, String, StatusListOptions)
     */
    public static StatusListResult checkStatusList(
        byte[] text,
        byte[] key,
        byte[] statusList,
        byte[] statusIndex,
        byte[] statusPurpose,
        StatusListOptions options) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(statusList, "statusList");
        Objects.requireNonNull(statusIndex, "statusIndex");
        Objects.requireNonNull(statusPurpose, "statusPurpose");
        Objects.requireNonNull(options, "options");

        int limit = options.maxInputLength();

        return checkStatusListBytes(
            Arguments.check(text, "text", limit),
            Arguments.check(key, "key", limit),
            Arguments.check(statusList, "statusList", limit),
            Arguments.check(statusIndex, "statusIndex", limit),
            Arguments.check(statusPurpose, "statusPurpose", limit),
            options);
    }

    /**
     * Gives the time of a call: the one the options set, or the clock of the platform in whole seconds when
     * they set none.
     *
     * @param now the time the options set, or empty
     * @return the time in seconds since the Unix epoch
     */
    static long toTime(OptionalLong now) {
        return now.isPresent() ? now.getAsLong() : Arguments.toSeconds(System.currentTimeMillis());
    }

    /**
     * Hands a credential that is within the input limit to the library and reads its document.
     *
     * @param text the credential as UTF-8 bytes
     * @param options the time and the clock skew
     * @return the result
     */
    private static CredentialResult verifyCredentialBytes(byte[] text, CredentialOptions options) {
        int[] code = new int[1];

        NativeLibrary.prepare();

        byte[] json = NativeLibrary.credentialVerify(text, toTime(options.now()), (int) options.clockSkew(), code);

        return DocumentReader.readCredential(json, code[0]);
    }

    /**
     * Hands a presentation that is within the input limit to the library and reads its document.
     *
     * @param text the presentation as UTF-8 bytes
     * @param options what the presentation is checked against, the time and the clock skew
     * @return the result
     */
    private static PresentationResult verifyPresentationBytes(byte[] text, PresentationOptions options) {
        int[] code = new int[1];
        int flags = (options.skipAudienceCheck() ? NativeLibrary.SKIP_AUDIENCE_CHECK : 0)
            | (options.skipNonceCheck() ? NativeLibrary.SKIP_NONCE_CHECK : 0);

        NativeLibrary.prepare();

        byte[] json = NativeLibrary.presentationVerify(
            text,
            options.audienceBytes(),
            options.nonceBytes(),
            flags,
            toTime(options.now()),
            (int) options.clockSkew(),
            code);

        return DocumentReader.readPresentation(json, code[0]);
    }

    /**
     * Hands a status list and a status entry that are within the input limit to the library and reads its
     * document.
     *
     * @param text the status list as UTF-8 bytes
     * @param key the key as UTF-8 bytes
     * @param statusList the address of the list as UTF-8 bytes
     * @param statusIndex the index of the status entry as UTF-8 bytes
     * @param statusPurpose the purpose of the status entry as UTF-8 bytes
     * @param options the key id, the time and the clock skew
     * @return the result
     */
    private static StatusListResult checkStatusListBytes(
        byte[] text,
        byte[] key,
        byte[] statusList,
        byte[] statusIndex,
        byte[] statusPurpose,
        StatusListOptions options) {
        int[] code = new int[1];

        NativeLibrary.prepare();

        byte[] json = NativeLibrary.statusListCheck(
            text,
            key,
            options.keyIdBytes(),
            statusList,
            statusIndex,
            statusPurpose,
            toTime(options.now()),
            (int) options.clockSkew(),
            code);

        return DocumentReader.readStatusList(json, code[0]);
    }
}
