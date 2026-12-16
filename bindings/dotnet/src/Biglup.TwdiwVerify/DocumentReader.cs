/*
 * \file DocumentReader.cs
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
using System.Text.Json;
using System.Text.Unicode;

namespace Biglup.TwdiwVerify;

/// <summary>
/// Reads the JSON documents of the C library into results.
/// </summary>
/// <remarks>
/// A document is read strictly: its members must be the ones <c>twdiw/simple/simple.h</c> describes, in that
/// order, each of its type, with none missing and none added. The document of a check that failed has the four
/// common members and no other, so nothing from a refused text can reach a result. A text that is not such a
/// document is a defect and is reported as a <see cref="TwdiwInternalException"/>, never read in part.
/// </remarks>
internal static class DocumentReader
{
    /// <summary>The deepest nesting of arrays and objects the value of a claim may have.</summary>
    internal const int MaxClaimDepth = 32;

    /// <summary>The options a document is parsed with: no comments, no trailing commas and the depth of the largest document.</summary>
    private static readonly JsonDocumentOptions ParseOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 64,
    };

    /// <summary>
    /// Reads the document of a credential.
    /// </summary>
    /// <param name="document">The result code and the document of the call.</param>
    /// <returns>The result.</returns>
    /// <exception cref="TwdiwInternalException">The document is not one the library writes.</exception>
    internal static CredentialResult ReadCredential(NativeDocument document)
    {
        return Read(document, (ref Members members, VerificationResult.Outcome outcome) =>
        {
            Credential? credential = outcome.Valid ? ReadCredentialMembers(ref members) : null;

            return new CredentialResult(outcome, document.Json, credential);
        });
    }

    /// <summary>
    /// Reads the document of a presentation.
    /// </summary>
    /// <param name="document">The result code and the document of the call.</param>
    /// <returns>The result.</returns>
    /// <exception cref="TwdiwInternalException">The document is not one the library writes.</exception>
    internal static PresentationResult ReadPresentation(NativeDocument document)
    {
        return Read(document, (ref Members members, VerificationResult.Outcome outcome) =>
        {
            Presentation? presentation = outcome.Valid ? ReadPresentationMembers(ref members) : null;

            return new PresentationResult(outcome, document.Json, presentation);
        });
    }

    /// <summary>
    /// Reads the document of a status list check.
    /// </summary>
    /// <param name="document">The result code and the document of the call.</param>
    /// <returns>The result.</returns>
    /// <exception cref="TwdiwInternalException">
    /// The document is not one the library writes, which includes one of a failed check whose bit is not set.
    /// </exception>
    internal static StatusListResult ReadStatusList(NativeDocument document)
    {
        return Read(document, (ref Members members, VerificationResult.Outcome outcome) =>
        {
            bool isSet = members.NextBoolean("set");

            if (!outcome.Valid && !isSet)
            {
                throw new MalformedDocumentException();
            }

            return new StatusListResult(outcome, document.Json, isSet);
        });
    }

    /// <summary>
    /// Reads the members after the first four of a document.
    /// </summary>
    /// <typeparam name="T">The kind of result.</typeparam>
    /// <param name="members">The members of the document, positioned after the first four.</param>
    /// <param name="outcome">What the first four members say.</param>
    /// <returns>The result.</returns>
    private delegate T ReadRest<T>(ref Members members, VerificationResult.Outcome outcome);

    /// <summary>
    /// Reads a document: its first four members, then what its kind adds, then that nothing follows.
    /// </summary>
    /// <typeparam name="T">The kind of result.</typeparam>
    /// <param name="document">The result code and the document of the call.</param>
    /// <param name="readRest">Reads the members after the first four.</param>
    /// <returns>The result.</returns>
    /// <exception cref="TwdiwInternalException">The document is not one the library writes.</exception>
    private static T Read<T>(NativeDocument document, ReadRest<T> readRest)
    {
        try
        {
            if (!Utf8.IsValid(document.Json))
            {
                throw new MalformedDocumentException();
            }

            using JsonDocument parsed = JsonDocument.Parse(document.Json, ParseOptions);
            Members members = new(parsed.RootElement);
            bool valid = members.NextBoolean("valid");
            string errorName = members.NextString("error");
            int errorCode = members.NextInt32("error_code");
            string message = members.NextString("message");

            if (valid != (errorCode == NativeMethods.Success) || errorCode != document.Code)
            {
                throw new MalformedDocumentException();
            }

            T result = readRest(ref members, new VerificationResult.Outcome(valid, errorName, errorCode, message));

            members.End();

            return result;
        }
        catch (Exception exception) when (exception is JsonException or MalformedDocumentException)
        {
            throw new TwdiwInternalException(document.Code);
        }
    }

    /// <summary>
    /// Reads the members of a credential, from <c>issuer</c> to <c>claims</c>.
    /// </summary>
    /// <param name="members">The members, positioned at <c>issuer</c>.</param>
    /// <returns>The credential.</returns>
    private static Credential ReadCredentialMembers(ref Members members)
    {
        string issuer = members.NextString("issuer");
        string subject = members.NextString("subject");
        string id = members.NextString("id");
        long notBefore = members.NextInt64("not_before");
        long expiresAt = members.NextInt64("expires_at");
        List<string> types = new();

        foreach (JsonElement type in members.NextArray("types"))
        {
            types.Add(StringOf(type));
        }

        JsonElement schemaValue = members.Next("schema");
        string? schema = schemaValue.ValueKind == JsonValueKind.Null ? null : StringOf(schemaValue);
        List<StatusEntry> status = new();

        foreach (JsonElement entry in members.NextArray("status"))
        {
            Members entryMembers = new(entry);
            string list = entryMembers.NextString("list");
            string index = entryMembers.NextString("index");
            string purpose = entryMembers.NextString("purpose");

            entryMembers.End();
            status.Add(new StatusEntry(list, index, purpose));
        }

        string holderPublicKey = members.NextString("holder_public_key");
        List<Claim> claims = new();

        foreach (JsonElement claim in members.NextArray("claims"))
        {
            Members claimMembers = new(claim);
            string name = claimMembers.NextString("name");
            JsonElement value = claimMembers.Next("value");

            claimMembers.End();

            if (DepthOf(value) > MaxClaimDepth)
            {
                throw new MalformedDocumentException();
            }

            claims.Add(new Claim(name, value.GetRawText(), value.Clone()));
        }

        return new Credential(
            issuer,
            subject,
            id,
            notBefore,
            expiresAt,
            types.AsReadOnly(),
            schema,
            status.AsReadOnly(),
            holderPublicKey,
            claims.AsReadOnly());
    }

    /// <summary>
    /// Reads the members of a presentation, from <c>holder</c> to <c>credentials</c>.
    /// </summary>
    /// <param name="members">The members, positioned at <c>holder</c>.</param>
    /// <returns>The presentation.</returns>
    private static Presentation ReadPresentationMembers(ref Members members)
    {
        string holder = members.NextString("holder");
        string audience = members.NextString("audience");
        string nonce = members.NextString("nonce");
        string id = members.NextString("id");
        long notBefore = members.NextInt64("not_before");
        long expiresAt = members.NextInt64("expires_at");
        string holderPublicKey = members.NextString("holder_public_key");
        List<Credential> credentials = new();

        foreach (JsonElement credential in members.NextArray("credentials"))
        {
            Members credentialMembers = new(credential);

            credentials.Add(ReadCredentialMembers(ref credentialMembers));
            credentialMembers.End();
        }

        return new Presentation(
            holder,
            audience,
            nonce,
            id,
            notBefore,
            expiresAt,
            holderPublicKey,
            credentials.AsReadOnly());
    }

    /// <summary>
    /// Reads a value that must be a string.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <returns>The string.</returns>
    private static string StringOf(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String)
        {
            throw new MalformedDocumentException();
        }

        return value.GetString() ?? throw new MalformedDocumentException();
    }

    /// <summary>
    /// Counts how deep the arrays and objects of a value are nested.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <returns>Zero for a string, a number or a literal, and one more than its deepest part for an array or an object.</returns>
    private static int DepthOf(JsonElement value)
    {
        int deepest = 0;

        switch (value.ValueKind)
        {
            case JsonValueKind.Array:
                foreach (JsonElement element in value.EnumerateArray())
                {
                    deepest = Math.Max(deepest, DepthOf(element));
                }

                return deepest + 1;
            case JsonValueKind.Object:
                foreach (JsonProperty member in value.EnumerateObject())
                {
                    deepest = Math.Max(deepest, DepthOf(member.Value));
                }

                return deepest + 1;
            default:
                return 0;
        }
    }

    /// <summary>
    /// The members of one object of a document, read one after the other in the order the library writes them.
    /// </summary>
    private struct Members
    {
        /// <summary>The members that are not read yet.</summary>
        private JsonElement.ObjectEnumerator _members;

        /// <summary>
        /// Starts reading the members of an object.
        /// </summary>
        /// <param name="value">The value, which must be an object.</param>
        internal Members(JsonElement value)
        {
            if (value.ValueKind != JsonValueKind.Object)
            {
                throw new MalformedDocumentException();
            }

            _members = value.EnumerateObject();
        }

        /// <summary>
        /// Reads the next member, which must have a given name.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <returns>The value of the member.</returns>
        internal JsonElement Next(string name)
        {
            if (!_members.MoveNext() || !_members.Current.NameEquals(name))
            {
                throw new MalformedDocumentException();
            }

            return _members.Current.Value;
        }

        /// <summary>
        /// Reads the next member, which must be a string with a given name.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <returns>The string.</returns>
        internal string NextString(string name)
        {
            return StringOf(Next(name));
        }

        /// <summary>
        /// Reads the next member, which must be a literal of true or false with a given name.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <returns>The value.</returns>
        internal bool NextBoolean(string name)
        {
            JsonElement value = Next(name);

            return value.ValueKind switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => throw new MalformedDocumentException(),
            };
        }

        /// <summary>
        /// Reads the next member, which must be a whole number of 32 bits with a given name.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <returns>The number.</returns>
        internal int NextInt32(string name)
        {
            JsonElement value = Next(name);

            if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out int number))
            {
                throw new MalformedDocumentException();
            }

            return number;
        }

        /// <summary>
        /// Reads the next member, which must be a whole number of 64 bits with a given name.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <returns>The number, in full.</returns>
        internal long NextInt64(string name)
        {
            JsonElement value = Next(name);

            if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out long number))
            {
                throw new MalformedDocumentException();
            }

            return number;
        }

        /// <summary>
        /// Reads the next member, which must be an array with a given name.
        /// </summary>
        /// <param name="name">The name.</param>
        /// <returns>The elements of the array.</returns>
        internal JsonElement.ArrayEnumerator NextArray(string name)
        {
            JsonElement value = Next(name);

            if (value.ValueKind != JsonValueKind.Array)
            {
                throw new MalformedDocumentException();
            }

            return value.EnumerateArray();
        }

        /// <summary>
        /// Checks that the object has no member left.
        /// </summary>
        internal void End()
        {
            if (_members.MoveNext())
            {
                throw new MalformedDocumentException();
            }
        }
    }

    /// <summary>
    /// Says that a text is not a document the library writes.
    /// </summary>
    private sealed class MalformedDocumentException : Exception
    {
        /// <summary>
        /// Creates the exception, which carries nothing of the text.
        /// </summary>
        internal MalformedDocumentException()
        {
        }
    }
}
