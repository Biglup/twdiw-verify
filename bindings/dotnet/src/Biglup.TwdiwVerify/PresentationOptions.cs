/*
 * \file PresentationOptions.cs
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
/// What a presentation is checked against, and the time, the clock skew and the input limit
/// <see cref="TwdiwVerifier.VerifyPresentation(string, PresentationOptions)"/> takes.
/// </summary>
/// <remarks>
/// The audience and the nonce are each set as a string or as bytes, with <see cref="Audience"/> or
/// <see cref="AudienceBytes"/> and with <see cref="Nonce"/> or <see cref="NonceBytes"/>. Setting both forms of
/// one text is misuse. Options that set no audience or no nonce while its check is not skipped are misuse as
/// well, and the call throws an <see cref="ArgumentException"/>.
/// </remarks>
/// <example>
/// <code>
/// PresentationOptions options = new() { Audience = clientId, Nonce = requestNonce };
/// </code>
/// </example>
public sealed class PresentationOptions : VerificationOptions
{
    /// <summary>The expected audience.</summary>
    private readonly OptionalText _audience;

    /// <summary>The expected nonce.</summary>
    private readonly OptionalText _nonce;

    /// <summary>
    /// Creates options with the defaults: both checks on, the clock of the platform, no clock skew and an input
    /// limit of 1 MiB.
    /// </summary>
    public PresentationOptions()
    {
    }

    /// <summary>
    /// Gets the audience the presentation must be made for: the <c>client_id</c> of the request the verifier
    /// sent to the wallet.
    /// </summary>
    /// <value>The audience as a string, or null when it is set as bytes or not at all.</value>
    /// <exception cref="ArgumentException">
    /// The string holds a surrogate without its pair, or <see cref="AudienceBytes"/> is set as well.
    /// </exception>
    public string? Audience
    {
        get => _audience.Text;
        init => _audience = _audience.WithText(value, nameof(Audience), nameof(AudienceBytes));
    }

    /// <summary>
    /// Gets the audience as UTF-8 bytes, which reach the library unchanged.
    /// </summary>
    /// <value>A copy of the bytes, or null when the audience is set as a string or not at all.</value>
    /// <exception cref="ArgumentException"><see cref="Audience"/> is set as well.</exception>
    public ReadOnlyMemory<byte>? AudienceBytes
    {
        get => _audience.Bytes;
        init => _audience = _audience.WithBytes(value, nameof(AudienceBytes), nameof(Audience));
    }

    /// <summary>
    /// Gets the nonce the presentation must carry: the <c>nonce</c> of the request, new for every request.
    /// </summary>
    /// <value>The nonce as a string, or null when it is set as bytes or not at all.</value>
    /// <exception cref="ArgumentException">
    /// The string holds a surrogate without its pair, or <see cref="NonceBytes"/> is set as well.
    /// </exception>
    public string? Nonce
    {
        get => _nonce.Text;
        init => _nonce = _nonce.WithText(value, nameof(Nonce), nameof(NonceBytes));
    }

    /// <summary>
    /// Gets the nonce as UTF-8 bytes, which reach the library unchanged.
    /// </summary>
    /// <value>A copy of the bytes, or null when the nonce is set as a string or not at all.</value>
    /// <exception cref="ArgumentException"><see cref="Nonce"/> is set as well.</exception>
    public ReadOnlyMemory<byte>? NonceBytes
    {
        get => _nonce.Bytes;
        init => _nonce = _nonce.WithBytes(value, nameof(NonceBytes), nameof(Nonce));
    }

    /// <summary>
    /// Gets whether a presentation made for any audience is accepted.
    /// </summary>
    /// <value>
    /// False unless set. Without the check a presentation made for one verifier is accepted by another, so
    /// skipping it has to be a deliberate choice.
    /// </value>
    public bool SkipAudienceCheck { get; init; }

    /// <summary>
    /// Gets whether a presentation with any nonce is accepted.
    /// </summary>
    /// <value>
    /// False unless set. Without the check a presentation that was seen once is accepted again until it
    /// expires, so skipping it has to be a deliberate choice.
    /// </value>
    public bool SkipNonceCheck { get; init; }

    /// <summary>Gets the UTF-8 bytes of the audience, or null when none is set.</summary>
    internal byte[]? AudienceUtf8 => _audience.Utf8;

    /// <summary>Gets the UTF-8 bytes of the nonce, or null when none is set.</summary>
    internal byte[]? NonceUtf8 => _nonce.Utf8;
}
