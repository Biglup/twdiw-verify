/*
 * \file Credential.cs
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
/// What a verified credential says.
/// </summary>
/// <remarks>
/// This is the data the caller asked for, and it is personal data: the claims, the identifiers of the issuer
/// and of the holder, and the key of the holder. Serializing a credential, or printing its members, writes all
/// of it. Only the results are safe to log.
/// </remarks>
public sealed class Credential
{
    /// <summary>
    /// Creates a credential.
    /// </summary>
    /// <param name="issuer">The identifier of the issuer.</param>
    /// <param name="subject">The identifier of the holder.</param>
    /// <param name="id">The identifier of the credential.</param>
    /// <param name="notBefore">The first second the credential is valid at.</param>
    /// <param name="expiresAt">The last second the credential is valid at.</param>
    /// <param name="types">The types of the credential.</param>
    /// <param name="schema">The identifier of the schema, or null.</param>
    /// <param name="status">The status entries.</param>
    /// <param name="holderPublicKey">The public key of the holder.</param>
    /// <param name="claims">The disclosed claims.</param>
    internal Credential(
        string issuer,
        string subject,
        string id,
        long notBefore,
        long expiresAt,
        IReadOnlyList<string> types,
        string? schema,
        IReadOnlyList<StatusEntry> status,
        string holderPublicKey,
        IReadOnlyList<Claim> claims)
    {
        Issuer = issuer;
        Subject = subject;
        Id = id;
        NotBefore = notBefore;
        ExpiresAt = expiresAt;
        Types = types;
        Schema = schema;
        Status = status;
        HolderPublicKey = holderPublicKey;
        Claims = claims;
    }

    /// <summary>
    /// Gets the identifier of the issuer, a <c>did:key</c>. Whether the issuer is one to trust is for the
    /// caller to decide: any issuer can sign a credential that verifies.
    /// </summary>
    public string Issuer { get; }

    /// <summary>Gets the identifier of the holder, a <c>did:key</c>.</summary>
    public string Subject { get; }

    /// <summary>Gets the identifier of the credential.</summary>
    public string Id { get; }

    /// <summary>Gets the first second the credential is valid at, in seconds since the Unix epoch.</summary>
    public long NotBefore { get; }

    /// <summary>Gets the last second the credential is valid at, in seconds since the Unix epoch.</summary>
    public long ExpiresAt { get; }

    /// <summary>Gets the types of the credential, in the order the issuer wrote them.</summary>
    public IReadOnlyList<string> Types { get; }

    /// <summary>Gets the identifier of the schema, or null when the credential names none. It is not checked.</summary>
    public string? Schema { get; }

    /// <summary>
    /// Gets the status entries, each of which names a status list. None of them is looked up by the
    /// verification.
    /// </summary>
    public IReadOnlyList<StatusEntry> Status { get; }

    /// <summary>Gets the public key of the holder as 128 lowercase hexadecimal digits, X then Y.</summary>
    public string HolderPublicKey { get; }

    /// <summary>
    /// Gets the disclosed claims, in the order of the disclosures in the credential, which is the order the
    /// holder sent them in.
    /// </summary>
    public IReadOnlyList<Claim> Claims { get; }
}
