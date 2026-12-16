/*
 * \file StatusEntry.cs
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

namespace Biglup.TwdiwVerify;

/// <summary>
/// One status entry of a credential: where its revocation or suspension bit is.
/// </summary>
/// <remarks>
/// The three texts are what <see cref="TwdiwVerifier.CheckStatusList(string, string, string, string, string, StatusListOptions?)"/>
/// takes for the entry. Serializing an entry writes what it holds.
/// </remarks>
public sealed class StatusEntry
{
    /// <summary>
    /// Creates a status entry.
    /// </summary>
    /// <param name="list">The address of the status list.</param>
    /// <param name="index">The position of the credential in the list.</param>
    /// <param name="purpose">What the list tells.</param>
    internal StatusEntry(string list, string index, string purpose)
    {
        List = list;
        Index = index;
        Purpose = purpose;
    }

    /// <summary>Gets the address of the status list, which the caller downloads it from.</summary>
    public string List { get; }

    /// <summary>Gets the position of the credential in the list, as decimal digits.</summary>
    public string Index { get; }

    /// <summary>Gets what the list tells, such as <c>revocation</c> or <c>suspension</c>.</summary>
    public string Purpose { get; }
}
