/*
 * \file Presentation.cs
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

namespace Biglup.TwdiwVerify;

/// <summary>
/// What a verified presentation says.
/// </summary>
/// <remarks>
/// This is the data the caller asked for, and it is personal data: the credentials with their claims, the
/// identifier and the key of the holder. Serializing a presentation, or printing its members, writes all of it.
/// Only the results are safe to log.
/// </remarks>
public sealed class Presentation
{
    /// <summary>
    /// Creates a presentation.
    /// </summary>
    /// <param name="holder">The identifier of the holder, from the credentials.</param>
    /// <param name="audience">The audience the presentation was made for.</param>
    /// <param name="nonce">The nonce the presentation carries.</param>
    /// <param name="id">The identifier of the presentation.</param>
    /// <param name="notBefore">The first second the presentation is valid at.</param>
    /// <param name="expiresAt">The last second the presentation is valid at.</param>
    /// <param name="holderPublicKey">The key that signed the presentation and that every credential is bound to.</param>
    /// <param name="credentials">The credentials the presentation carries.</param>
    internal Presentation(
        string holder,
        string audience,
        string nonce,
        string id,
        long notBefore,
        long expiresAt,
        string holderPublicKey,
        IReadOnlyList<Credential> credentials)
    {
        Holder = holder;
        Audience = audience;
        Nonce = nonce;
        Id = id;
        NotBefore = notBefore;
        ExpiresAt = expiresAt;
        HolderPublicKey = holderPublicKey;
        Credentials = credentials;
    }

    /// <summary>
    /// Gets the identifier of the holder, a <c>did:key</c>: the <c>sub</c> the issuer signed into the credentials,
    /// which all of them share. The presentation may write the same key in another way in its own <c>sub</c>.
    /// </summary>
    public string Holder { get; }

    /// <summary>Gets the audience the presentation was made for.</summary>
    public string Audience { get; }

    /// <summary>Gets the nonce the presentation carries.</summary>
    public string Nonce { get; }

    /// <summary>Gets the identifier of the presentation.</summary>
    public string Id { get; }

    /// <summary>Gets the first second the presentation is valid at, in seconds since the Unix epoch.</summary>
    public long NotBefore { get; }

    /// <summary>Gets the last second the presentation is valid at, in seconds since the Unix epoch.</summary>
    public long ExpiresAt { get; }

    /// <summary>
    /// Gets the key that signed the presentation and that every credential is bound to, as 128 lowercase
    /// hexadecimal digits, X then Y. It is the stable identity of the holder key: one key can be written as
    /// more than one identifier, but it has one <c>HolderPublicKey</c>.
    /// </summary>
    public string HolderPublicKey { get; }

    /// <summary>Gets the credentials the presentation carries, in its order. Each of them was verified.</summary>
    public IReadOnlyList<Credential> Credentials { get; }
}
