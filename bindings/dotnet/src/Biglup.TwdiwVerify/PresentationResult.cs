/*
 * \file PresentationResult.cs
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
/// The result of verifying a presentation.
/// </summary>
/// <remarks>
/// The result is safe to print, to log and to serialize, see <see cref="VerificationResult"/>. What
/// <see cref="GetPresentation"/> and <see cref="VerificationResult.GetJson"/> give is not.
/// </remarks>
[DebuggerDisplay("{ToString(),nq}")]
[JsonConverter(typeof(VerificationResultJsonConverter))]
public sealed class PresentationResult : VerificationResult
{
    /// <summary>
    /// Creates the result of verifying a presentation.
    /// </summary>
    /// <param name="outcome">The validity, the result code, its name and its message.</param>
    /// <param name="json">The document exactly as the library wrote it.</param>
    /// <param name="presentation">What the presentation says, or null when it was refused.</param>
    internal PresentationResult(Outcome outcome, byte[] json, Presentation? presentation)
        : base(outcome, json, presentation)
    {
    }

    /// <summary>
    /// Gets what the presentation says.
    /// </summary>
    /// <returns>
    /// The verified presentation, or null when the result is not valid: nothing from a text the library refused
    /// is handed out. Every call gives the same object.
    /// </returns>
    public Presentation? GetPresentation()
    {
        return (Presentation?)GetVerified();
    }
}
