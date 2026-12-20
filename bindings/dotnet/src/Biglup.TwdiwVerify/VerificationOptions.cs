/*
 * \file VerificationOptions.cs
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
using System.Globalization;

namespace Biglup.TwdiwVerify;

/// <summary>
/// The time, the clock skew and the input limit every call takes.
/// </summary>
/// <remarks>
/// Options are set when they are created and cannot be changed afterwards. They can be shared between threads
/// and used for any number of calls.
/// </remarks>
public abstract class VerificationOptions
{
    /// <summary>The input limit in bytes.</summary>
    private readonly int _maxInputLength = TwdiwVerifier.DefaultMaxInputLength;

    /// <summary>The clock skew in seconds.</summary>
    private readonly uint _clockSkew;

    /// <summary>
    /// Creates options with the defaults.
    /// </summary>
    private protected VerificationOptions()
    {
    }

    /// <summary>
    /// Gets the current time in seconds since the Unix epoch.
    /// </summary>
    /// <value>
    /// The time, which reaches the library as the full 64 bit number it is, or null to read the clock of the
    /// platform when the call is made. Zero is a time: the first second of 1970. A negative time is handed to
    /// the library, which refuses it with a result of <c>TWDIW_ERROR_INVALID_ARGUMENT</c>.
    /// </value>
    public long? Now { get; init; }

    /// <summary>
    /// Gets the number of seconds the clock that gives the time may differ from the clock of the issuer and of
    /// the wallet.
    /// </summary>
    /// <value>
    /// The clock skew in seconds, from 0 to <see cref="TwdiwVerifier.MaxClockSkew"/>. It is 0 when not set, which
    /// is what the wallet verifier applies.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException">The clock skew is beyond the largest one.</exception>
    public uint ClockSkew
    {
        get => _clockSkew;
        init
        {
            if (value > TwdiwVerifier.MaxClockSkew)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(value),
                    value,
                    "ClockSkew must be from 0 to " +
                    TwdiwVerifier.MaxClockSkew.ToString(CultureInfo.InvariantCulture) + ".");
            }

            _clockSkew = value;
        }
    }

    /// <summary>
    /// Gets the largest number of UTF-8 bytes each text of a call may have.
    /// </summary>
    /// <value>
    /// The limit, from 0 to <see cref="TwdiwVerifier.LargestMaxInputLength"/>. It is
    /// <see cref="TwdiwVerifier.DefaultMaxInputLength"/> when not set.
    /// </value>
    /// <exception cref="ArgumentOutOfRangeException">The limit is negative or beyond the largest one.</exception>
    public int MaxInputLength
    {
        get => _maxInputLength;
        init
        {
            if (value < 0 || value > TwdiwVerifier.LargestMaxInputLength)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(value),
                    value,
                    "MaxInputLength must be from 0 to " +
                    TwdiwVerifier.LargestMaxInputLength.ToString(CultureInfo.InvariantCulture) + ".");
            }

            _maxInputLength = value;
        }
    }

    /// <summary>
    /// Gets the time of a moment the way <see cref="Now"/> takes it.
    /// </summary>
    /// <param name="moment">The moment.</param>
    /// <returns>
    /// The whole seconds since the Unix epoch, with the fraction of a second dropped, which rounds down before
    /// 1970 as well. A moment before 1970 gives a negative number, which the library refuses.
    /// </returns>
    public static long At(DateTimeOffset moment)
    {
        return moment.ToUnixTimeSeconds();
    }

    /// <summary>
    /// Gets the time of a call.
    /// </summary>
    /// <returns><see cref="Now"/> when it is set, and otherwise the time of the clock of the platform.</returns>
    internal long ResolveNow()
    {
        return Now ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    }
}
