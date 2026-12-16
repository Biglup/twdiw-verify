/*
 * \file VerificationResult.cs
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
using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json.Serialization;

namespace Biglup.TwdiwVerify;

/// <summary>
/// What every result carries: the validity, the result code with its name and message, and the JSON document
/// of the C library.
/// </summary>
/// <remarks>
/// <para>
/// A result is safe to print, to log and to serialize. Its properties are the validity, the name of the result
/// code, the result code and the message, and none of them holds anything a credential discloses. What a
/// credential discloses is handed out by methods only: <see cref="GetJson"/>, <see cref="GetJsonText"/> and the
/// method of each kind of result that gives the verified data.
/// </para>
/// <para>
/// The document and the verified data are not fields of the result either, and no field of it leads to them:
/// they are kept in a table that is keyed by the result and lives as long as it does. Code that lists the
/// properties or walks the fields of a result, as serializers, structured logging and object dumpers do, finds
/// the four properties above and nothing else.
/// </para>
/// <para>
/// A result cannot be changed and can be shared between threads.
/// </para>
/// </remarks>
[DebuggerDisplay("{ToString(),nq}")]
[JsonConverter(typeof(VerificationResultJsonConverter))]
public abstract class VerificationResult
{
    /// <summary>What each result keeps out of its own fields.</summary>
    private static readonly ConditionalWeakTable<VerificationResult, Disclosed> Vault = new();

    /// <summary>
    /// Creates a result.
    /// </summary>
    /// <param name="outcome">The validity, the result code, its name and its message.</param>
    /// <param name="json">The document exactly as the library wrote it.</param>
    /// <param name="verified">The verified data, or null when there is none.</param>
    private protected VerificationResult(Outcome outcome, byte[] json, object? verified)
    {
        Valid = outcome.Valid;
        ErrorName = outcome.ErrorName;
        ErrorCode = outcome.ErrorCode;
        Message = outcome.Message;

        Vault.Add(this, new Disclosed(json, verified));
    }

    /// <summary>Gets whether the check succeeded: true only when the result code is <c>TWDIW_SUCCESS</c>.</summary>
    public bool Valid { get; }

    /// <summary>
    /// Gets the name of the result code, such as <c>TWDIW_ERROR_INVALID_SIGNATURE</c>. It does not change
    /// between versions of the library, so it can be compared.
    /// </summary>
    public string ErrorName { get; }

    /// <summary>Gets the result code of the library, which is 0 for success.</summary>
    public int ErrorCode { get; }

    /// <summary>Gets a sentence for people that says what the result code means. It may be reworded.</summary>
    public string Message { get; }

    /// <summary>
    /// Gets the JSON document exactly as the C library wrote it.
    /// </summary>
    /// <returns>
    /// A new copy of the bytes of the document, which the caller may change. Every binding of the library gives
    /// the same document for the same input, byte for byte. The document of a valid result holds everything the
    /// credential discloses, so logging it logs personal data.
    /// </returns>
    public byte[] GetJson()
    {
        return (byte[])Open().Json.Clone();
    }

    /// <summary>
    /// Gets the JSON document exactly as the C library wrote it, as a string.
    /// </summary>
    /// <returns>
    /// The document. The document of a valid result holds everything the credential discloses, so logging it
    /// logs personal data.
    /// </returns>
    public string GetJsonText()
    {
        return Encoding.UTF8.GetString(Open().Json);
    }

    /// <summary>
    /// Gets a text that is safe to log: the kind of result, the validity, the name of the result code and the
    /// result code.
    /// </summary>
    /// <returns>
    /// A text such as <c>CredentialResult { Valid = False, ErrorName = TWDIW_ERROR_INVALID_SIGNATURE, ErrorCode = 6 }</c>.
    /// It never holds the document, a claim, an identifier of an issuer or of a holder, or a key.
    /// </returns>
    public sealed override string ToString()
    {
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{GetType().Name} {{ Valid = {Valid}, ErrorName = {ErrorName}, ErrorCode = {ErrorCode} }}");
    }

    /// <summary>
    /// Gets the verified data of the result.
    /// </summary>
    /// <returns>The verified data, or null when the result is not valid or its kind has none.</returns>
    private protected object? GetVerified()
    {
        return Open().Verified;
    }

    /// <summary>
    /// Gets what the result keeps out of its own fields.
    /// </summary>
    /// <returns>The document and the verified data.</returns>
    private Disclosed Open()
    {
        if (Vault.TryGetValue(this, out Disclosed? disclosed))
        {
            return disclosed;
        }

        throw new InvalidOperationException("The result holds no document.");
    }

    /// <summary>
    /// The validity, the result code, its name and its message, as the first four members of a document give
    /// them.
    /// </summary>
    internal readonly struct Outcome
    {
        /// <summary>
        /// Creates an outcome.
        /// </summary>
        /// <param name="valid">Whether the check succeeded.</param>
        /// <param name="errorName">The name of the result code.</param>
        /// <param name="errorCode">The result code.</param>
        /// <param name="message">The sentence that says what the result code means.</param>
        internal Outcome(bool valid, string errorName, int errorCode, string message)
        {
            Valid = valid;
            ErrorName = errorName;
            ErrorCode = errorCode;
            Message = message;
        }

        /// <summary>Gets whether the check succeeded.</summary>
        internal bool Valid { get; }

        /// <summary>Gets the name of the result code.</summary>
        internal string ErrorName { get; }

        /// <summary>Gets the result code.</summary>
        internal int ErrorCode { get; }

        /// <summary>Gets the sentence that says what the result code means.</summary>
        internal string Message { get; }
    }

    /// <summary>
    /// What a result discloses only through its methods.
    /// </summary>
    private sealed class Disclosed
    {
        /// <summary>
        /// Creates the disclosed part of a result.
        /// </summary>
        /// <param name="json">The document.</param>
        /// <param name="verified">The verified data, or null.</param>
        internal Disclosed(byte[] json, object? verified)
        {
            Json = json;
            Verified = verified;
        }

        /// <summary>Gets the document exactly as the library wrote it.</summary>
        internal byte[] Json { get; }

        /// <summary>Gets the verified data, or null when there is none.</summary>
        internal object? Verified { get; }
    }
}
