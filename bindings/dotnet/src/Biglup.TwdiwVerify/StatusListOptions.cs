/*
 * \file StatusListOptions.cs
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
/// The key id, the time, the clock skew and the input limit
/// <see cref="TwdiwVerifier.CheckStatusList(string, string, string, string, string, StatusListOptions?)"/> takes.
/// </summary>
/// <remarks>
/// The key id is set as a string or as bytes, with <see cref="KeyId"/> or <see cref="KeyIdBytes"/>. Setting both
/// is misuse.
/// </remarks>
/// <example>
/// <code>
/// StatusListOptions options = new() { KeyId = "key-2", Now = 1781000000 };
/// </code>
/// </example>
public sealed class StatusListOptions : VerificationOptions
{
    /// <summary>The key id.</summary>
    private readonly OptionalText _keyId;

    /// <summary>
    /// Creates options with the defaults: the key id the status list names, the clock of the platform, no clock
    /// skew and an input limit of 1 MiB.
    /// </summary>
    public StatusListOptions()
    {
    }

    /// <summary>
    /// Gets the key id of the key in a key set.
    /// </summary>
    /// <value>
    /// The key id as a string, or null when it is set as bytes or not at all. Without a key id the one the
    /// status list names is used. A key id is refused by the library when the key is not a key set.
    /// </value>
    /// <exception cref="ArgumentException">
    /// The string holds a surrogate without its pair, or <see cref="KeyIdBytes"/> is set as well.
    /// </exception>
    public string? KeyId
    {
        get => _keyId.Text;
        init => _keyId = _keyId.WithText(value, nameof(KeyId), nameof(KeyIdBytes));
    }

    /// <summary>
    /// Gets the key id as UTF-8 bytes, which reach the library unchanged.
    /// </summary>
    /// <value>A copy of the bytes, or null when the key id is set as a string or not at all.</value>
    /// <exception cref="ArgumentException"><see cref="KeyId"/> is set as well.</exception>
    public ReadOnlyMemory<byte>? KeyIdBytes
    {
        get => _keyId.Bytes;
        init => _keyId = _keyId.WithBytes(value, nameof(KeyIdBytes), nameof(KeyId));
    }

    /// <summary>Gets the UTF-8 bytes of the key id, or null when none is set.</summary>
    internal byte[]? KeyIdUtf8 => _keyId.Utf8;
}
