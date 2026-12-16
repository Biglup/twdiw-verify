/*
 * \file Claim.cs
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

using System.Text.Json;

namespace Biglup.TwdiwVerify;

/// <summary>
/// One claim a credential discloses.
/// </summary>
/// <remarks>
/// A claim is personal data. Printing <see cref="RawValue"/> or <see cref="Value"/>, or serializing the claim,
/// writes it out.
/// </remarks>
public sealed class Claim
{
    /// <summary>
    /// Creates a claim.
    /// </summary>
    /// <param name="name">The name of the claim.</param>
    /// <param name="rawValue">The JSON text of the value.</param>
    /// <param name="value">The value as read from that text.</param>
    internal Claim(string name, string rawValue, JsonElement value)
    {
        Name = name;
        RawValue = rawValue;
        Value = value;
    }

    /// <summary>Gets the name of the claim.</summary>
    public string Name { get; }

    /// <summary>
    /// Gets the JSON text of the value as the issuer wrote it, but for the white space outside its strings.
    /// </summary>
    /// <value>
    /// The text, exactly as it is in the document. A number keeps its digits, a string its escape sequences and
    /// an object the order of its members, repeated names included. Read this when the value is needed exactly.
    /// </value>
    public string RawValue { get; }

    /// <summary>
    /// Gets the value as a <see cref="JsonElement"/> read from <see cref="RawValue"/>.
    /// </summary>
    /// <value>
    /// The value. A number is kept as its text, so one outside the range of a <see cref="double"/> or of a
    /// <see cref="long"/> is not lost before the caller chooses a type: <see cref="JsonElement.GetRawText"/>
    /// gives it back, and <see cref="JsonElement.TryGetInt64"/> tells whether it fits. An object keeps the
    /// order of its members when it is enumerated, repeated names included, while a lookup by name gives the
    /// last one.
    /// </value>
    public JsonElement Value { get; }
}
