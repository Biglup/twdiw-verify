/*
 * \file TwdiwVerifier.cs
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

namespace Biglup.TwdiwVerify;

/// <summary>
/// Verifies Taiwan Digital Identity Wallet credentials, presentations and status lists with the twdiw-verify C
/// library.
/// </summary>
/// <remarks>
/// <para>
/// Every method is synchronous, opens no connection and can be called from several threads at the same time.
/// A credential, a presentation or a status list that is refused is a result whose
/// <see cref="VerificationResult.Valid"/> is false, never an exception. Exceptions are for misuse, for a text
/// beyond the input limit, for running out of memory, for a native library that is not found and for a defect.
/// </para>
/// <para>
/// A valid result is not a decision to accept. Whether an issuer is one to trust, whether the key of a status
/// list is one to trust, the download of status lists and the schema of a credential are left to the caller.
/// </para>
/// <para>
/// Every text is taken as a string or as bytes. A string is encoded as UTF-8 and refused when it is not
/// well-formed Unicode. Bytes reach the library unchanged, which is the way to verify a text exactly as it was
/// received. The library reads a copy of the bytes, so an array that changes during the call does not change
/// what is verified. An array that is null is a text of no bytes.
/// </para>
/// </remarks>
public static class TwdiwVerifier
{
    /// <summary>The largest number of UTF-8 bytes each text of a call may have unless the options say otherwise: 1 MiB.</summary>
    public const int DefaultMaxInputLength = 1048576;

    /// <summary>The largest input limit the options take: 4 MiB.</summary>
    public const int LargestMaxInputLength = 4194304;

    /// <summary>The largest clock skew the options take, in seconds: 86400, which is one day.</summary>
    public const uint MaxClockSkew = 86400;

    /// <summary>The options of a call that gives none.</summary>
    private static readonly CredentialOptions DefaultCredentialOptions = new();

    /// <summary>The options of a status list check that gives none.</summary>
    private static readonly StatusListOptions DefaultStatusListOptions = new();

    /// <summary>
    /// Gets the version of the C library the binding was built from, such as <c>0.1.0</c>. It is the version of
    /// the package as well.
    /// </summary>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    public static string Version => NativeVerifier.GetVersion();

    /// <summary>
    /// Verifies a credential given as bytes.
    /// </summary>
    /// <param name="text">The credential in SD-JWT compact form, as it was received.</param>
    /// <param name="options">The time, the clock skew and the input limit, or null for the defaults.</param>
    /// <returns>
    /// The result. It is valid when the issuer signature, the validity period and the digest of every
    /// disclosure hold, and <c>sub</c> and <c>cnf.jwk</c> name the same key. Only a presentation proves that
    /// the presenter holds that key. Issuer trust, revocation, suspension and the schema are not checked.
    /// </returns>
    /// <exception cref="ArgumentException">The text is longer than the input limit.</exception>
    /// <exception cref="OutOfMemoryException">There is no memory for the buffers of the call.</exception>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    /// <exception cref="TwdiwInternalException">The library or the binding has a defect.</exception>
    public static CredentialResult VerifyCredential(ReadOnlySpan<byte> text, CredentialOptions? options = null)
    {
        options ??= DefaultCredentialOptions;

        Utf8Text.CheckLength(text.Length, nameof(text), options.MaxInputLength);

        return DocumentReader.ReadCredential(
            NativeVerifier.VerifyCredential(text, options.ResolveNow(), options.ClockSkew));
    }

    /// <summary>
    /// Verifies a credential given as a string.
    /// </summary>
    /// <param name="text">The credential in SD-JWT compact form.</param>
    /// <param name="options">The time, the clock skew and the input limit, or null for the defaults.</param>
    /// <returns>The result, see <see cref="VerifyCredential(ReadOnlySpan{byte}, CredentialOptions?)"/>.</returns>
    /// <exception cref="ArgumentNullException">The text is null.</exception>
    /// <exception cref="ArgumentException">
    /// The text holds a surrogate without its pair, or its UTF-8 form is longer than the input limit.
    /// </exception>
    /// <exception cref="OutOfMemoryException">There is no memory for the buffers of the call.</exception>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    /// <exception cref="TwdiwInternalException">The library or the binding has a defect.</exception>
    public static CredentialResult VerifyCredential(string text, CredentialOptions? options = null)
    {
        options ??= DefaultCredentialOptions;

        return VerifyCredential(
            new ReadOnlySpan<byte>(Utf8Text.Encode(text, nameof(text), options.MaxInputLength)),
            options);
    }

    /// <summary>
    /// Verifies a presentation given as bytes, with every credential it carries.
    /// </summary>
    /// <param name="text">The presentation JWT, as it was received.</param>
    /// <param name="options">
    /// What the presentation is checked against: the audience and the nonce of the request, unless their checks
    /// are skipped, and the time, the clock skew and the input limit.
    /// </param>
    /// <returns>
    /// The result. It is valid when the holder signature, the audience, the nonce and the validity period hold
    /// and every credential of the presentation verifies.
    /// </returns>
    /// <exception cref="ArgumentNullException">The options are null.</exception>
    /// <exception cref="ArgumentException">
    /// The text, the audience or the nonce is longer than the input limit, or the options set no audience or no
    /// nonce while its check is not skipped.
    /// </exception>
    /// <exception cref="OutOfMemoryException">There is no memory for the buffers of the call.</exception>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    /// <exception cref="TwdiwInternalException">The library or the binding has a defect.</exception>
    public static PresentationResult VerifyPresentation(ReadOnlySpan<byte> text, PresentationOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        int limit = options.MaxInputLength;
        byte[]? audience = options.AudienceUtf8;
        byte[]? nonce = options.NonceUtf8;
        uint flags = 0;

        Utf8Text.CheckLength(text.Length, nameof(text), limit);
        Utf8Text.CheckLength(audience?.Length ?? 0, nameof(PresentationOptions.Audience), limit);
        Utf8Text.CheckLength(nonce?.Length ?? 0, nameof(PresentationOptions.Nonce), limit);

        if (options.SkipAudienceCheck)
        {
            flags |= NativeMethods.SkipAudienceCheck;
        }
        else if (audience is null)
        {
            throw new ArgumentException(
                "The options name no audience. Set Audience or AudienceBytes, or set SkipAudienceCheck to accept " +
                "a presentation made for any audience.",
                nameof(options));
        }

        if (options.SkipNonceCheck)
        {
            flags |= NativeMethods.SkipNonceCheck;
        }
        else if (nonce is null)
        {
            throw new ArgumentException(
                "The options name no nonce. Set Nonce or NonceBytes, or set SkipNonceCheck to accept a " +
                "presentation with any nonce.",
                nameof(options));
        }

        return DocumentReader.ReadPresentation(
            NativeVerifier.VerifyPresentation(text, audience, nonce, flags, options.ResolveNow(), options.ClockSkew));
    }

    /// <summary>
    /// Verifies a presentation given as a string, with every credential it carries.
    /// </summary>
    /// <param name="text">The presentation JWT.</param>
    /// <param name="options">What the presentation is checked against, see <see cref="PresentationOptions"/>.</param>
    /// <returns>The result, see <see cref="VerifyPresentation(ReadOnlySpan{byte}, PresentationOptions)"/>.</returns>
    /// <exception cref="ArgumentNullException">The text or the options are null.</exception>
    /// <exception cref="ArgumentException">
    /// The text holds a surrogate without its pair, a text is longer than the input limit, or the options set
    /// no audience or no nonce while its check is not skipped.
    /// </exception>
    /// <exception cref="OutOfMemoryException">There is no memory for the buffers of the call.</exception>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    /// <exception cref="TwdiwInternalException">The library or the binding has a defect.</exception>
    public static PresentationResult VerifyPresentation(string text, PresentationOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        return VerifyPresentation(
            new ReadOnlySpan<byte>(Utf8Text.Encode(text, nameof(text), options.MaxInputLength)),
            options);
    }

    /// <summary>
    /// Checks one status entry of a credential in a status list, with every text given as bytes.
    /// </summary>
    /// <param name="text">
    /// The status list as it was downloaded: the answer of the issuer, which is a JSON object whose
    /// <c>statusList</c> member is the token, or the token on its own.
    /// </param>
    /// <param name="key">
    /// The key the list must be signed with, as the JSON text of one JSON Web Key or of a JSON Web Key Set.
    /// Whether the key is one to trust is for the caller to decide.
    /// </param>
    /// <param name="statusList">The address of the list, which is <see cref="StatusEntry.List"/> of the entry.</param>
    /// <param name="statusIndex">The index of the entry, which is <see cref="StatusEntry.Index"/>.</param>
    /// <param name="statusPurpose">The purpose of the entry, which is <see cref="StatusEntry.Purpose"/>.</param>
    /// <param name="options">The key id, the time, the clock skew and the input limit, or null for the defaults.</param>
    /// <returns>
    /// The result. <see cref="StatusListResult.IsSet"/> is false only when the check succeeded and the bit of
    /// the entry is 0, and true on every failure.
    /// </returns>
    /// <exception cref="ArgumentException">A text is longer than the input limit.</exception>
    /// <exception cref="OutOfMemoryException">There is no memory for the buffers of the call.</exception>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    /// <exception cref="TwdiwInternalException">The library or the binding has a defect.</exception>
    public static StatusListResult CheckStatusList(
        ReadOnlySpan<byte> text,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> statusList,
        ReadOnlySpan<byte> statusIndex,
        ReadOnlySpan<byte> statusPurpose,
        StatusListOptions? options = null)
    {
        options ??= DefaultStatusListOptions;

        int limit = options.MaxInputLength;
        byte[]? keyId = options.KeyIdUtf8;

        Utf8Text.CheckLength(text.Length, nameof(text), limit);
        Utf8Text.CheckLength(key.Length, nameof(key), limit);
        Utf8Text.CheckLength(keyId?.Length ?? 0, nameof(StatusListOptions.KeyId), limit);
        Utf8Text.CheckLength(statusList.Length, nameof(statusList), limit);
        Utf8Text.CheckLength(statusIndex.Length, nameof(statusIndex), limit);
        Utf8Text.CheckLength(statusPurpose.Length, nameof(statusPurpose), limit);

        return DocumentReader.ReadStatusList(
            NativeVerifier.CheckStatusList(
                text,
                key,
                keyId,
                statusList,
                statusIndex,
                statusPurpose,
                options.ResolveNow(),
                options.ClockSkew));
    }

    /// <summary>
    /// Checks one status entry of a credential in a status list, with the list and the key as bytes and the
    /// members of the status entry as strings.
    /// </summary>
    /// <remarks>
    /// This is what a caller has who downloaded the list and the key and read the entry from a verified
    /// credential.
    /// </remarks>
    /// <param name="text">The status list as it was downloaded.</param>
    /// <param name="key">The key the list must be signed with.</param>
    /// <param name="statusList">The address of the list, which is <see cref="StatusEntry.List"/> of the entry.</param>
    /// <param name="statusIndex">The index of the entry, which is <see cref="StatusEntry.Index"/>.</param>
    /// <param name="statusPurpose">The purpose of the entry, which is <see cref="StatusEntry.Purpose"/>.</param>
    /// <param name="options">The key id, the time, the clock skew and the input limit, or null for the defaults.</param>
    /// <returns>
    /// The result, see
    /// <see cref="CheckStatusList(ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, StatusListOptions?)"/>.
    /// </returns>
    /// <exception cref="ArgumentNullException">A member of the status entry is null.</exception>
    /// <exception cref="ArgumentException">
    /// A string holds a surrogate without its pair, or a text is longer than the input limit.
    /// </exception>
    /// <exception cref="OutOfMemoryException">There is no memory for the buffers of the call.</exception>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    /// <exception cref="TwdiwInternalException">The library or the binding has a defect.</exception>
    public static StatusListResult CheckStatusList(
        ReadOnlySpan<byte> text,
        ReadOnlySpan<byte> key,
        string statusList,
        string statusIndex,
        string statusPurpose,
        StatusListOptions? options = null)
    {
        options ??= DefaultStatusListOptions;

        int limit = options.MaxInputLength;

        return CheckStatusList(
            text,
            key,
            new ReadOnlySpan<byte>(Utf8Text.Encode(statusList, nameof(statusList), limit)),
            new ReadOnlySpan<byte>(Utf8Text.Encode(statusIndex, nameof(statusIndex), limit)),
            new ReadOnlySpan<byte>(Utf8Text.Encode(statusPurpose, nameof(statusPurpose), limit)),
            options);
    }

    /// <summary>
    /// Checks one status entry of a credential in a status list, with every text given as a string.
    /// </summary>
    /// <param name="text">The status list as it was downloaded.</param>
    /// <param name="key">The key the list must be signed with.</param>
    /// <param name="statusList">The address of the list, which is <see cref="StatusEntry.List"/> of the entry.</param>
    /// <param name="statusIndex">The index of the entry, which is <see cref="StatusEntry.Index"/>.</param>
    /// <param name="statusPurpose">The purpose of the entry, which is <see cref="StatusEntry.Purpose"/>.</param>
    /// <param name="options">The key id, the time, the clock skew and the input limit, or null for the defaults.</param>
    /// <returns>
    /// The result, see
    /// <see cref="CheckStatusList(ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, StatusListOptions?)"/>.
    /// </returns>
    /// <exception cref="ArgumentNullException">A text is null.</exception>
    /// <exception cref="ArgumentException">
    /// A string holds a surrogate without its pair, or a text is longer than the input limit.
    /// </exception>
    /// <exception cref="OutOfMemoryException">There is no memory for the buffers of the call.</exception>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    /// <exception cref="TwdiwInternalException">The library or the binding has a defect.</exception>
    public static StatusListResult CheckStatusList(
        string text,
        string key,
        string statusList,
        string statusIndex,
        string statusPurpose,
        StatusListOptions? options = null)
    {
        options ??= DefaultStatusListOptions;

        int limit = options.MaxInputLength;

        return CheckStatusList(
            new ReadOnlySpan<byte>(Utf8Text.Encode(text, nameof(text), limit)),
            new ReadOnlySpan<byte>(Utf8Text.Encode(key, nameof(key), limit)),
            statusList,
            statusIndex,
            statusPurpose,
            options);
    }
}
