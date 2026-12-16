/*
 * \file StatusListResult.cs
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

using System.Diagnostics;
using System.Text.Json.Serialization;

namespace Biglup.TwdiwVerify;

/// <summary>
/// The result of checking one entry of a status list.
/// </summary>
/// <remarks>
/// <see cref="VerificationResult.Valid"/> tells whether the check itself succeeded, whatever the bit is. The
/// result is safe to print, to log and to serialize, see <see cref="VerificationResult"/>.
/// </remarks>
[DebuggerDisplay("{ToString(),nq}")]
[JsonConverter(typeof(VerificationResultJsonConverter))]
public sealed class StatusListResult : VerificationResult
{
    /// <summary>
    /// Creates the result of a status list check.
    /// </summary>
    /// <param name="outcome">The validity, the result code, its name and its message.</param>
    /// <param name="json">The document exactly as the library wrote it.</param>
    /// <param name="isSet">Whether the bit of the entry is set or could not be read.</param>
    internal StatusListResult(Outcome outcome, byte[] json, bool isSet)
        : base(outcome, json, null)
    {
        IsSet = isSet;
    }

    /// <summary>
    /// Gets whether the bit of the entry is set, which means revoked in a revocation list and suspended in a
    /// suspension list.
    /// </summary>
    /// <value>
    /// False only when the check succeeded and the bit is 0. It is true on every failure: the status is then
    /// not known, and that is a reason not to accept the credential. A caller that reads this alone fails
    /// closed.
    /// </value>
    public bool IsSet { get; }
}
