/*
 * \file Utf8Text.cs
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
using System.Text;

namespace Biglup.TwdiwVerify;

/// <summary>
/// Turns the texts of a call into the UTF-8 bytes the library takes, and applies the input limit.
/// </summary>
/// <remarks>
/// A string is encoded as it is or refused: a surrogate without its pair, which UTF-8 cannot encode, is never
/// replaced, because two different texts would then become the same text.
/// </remarks>
internal static class Utf8Text
{
    /// <summary>The encoder, which throws for a string that is not well-formed Unicode.</summary>
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Encodes a string as UTF-8.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="name">The name of the argument or of the option, for the message.</param>
    /// <returns>The UTF-8 bytes of the string.</returns>
    /// <exception cref="ArgumentException">The string holds a surrogate without its pair.</exception>
    internal static byte[] Encode(string value, string name)
    {
        try
        {
            return StrictUtf8.GetBytes(value);
        }
        catch (EncoderFallbackException exception)
        {
            throw NotWellFormed(name, exception.Index);
        }
    }

    /// <summary>
    /// Encodes a string as UTF-8 once it is known to be within the input limit.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="name">The name of the argument, for the message.</param>
    /// <param name="limit">The largest number of bytes the text may have.</param>
    /// <returns>The UTF-8 bytes of the string.</returns>
    /// <exception cref="ArgumentNullException">The string is null.</exception>
    /// <exception cref="ArgumentException">
    /// The string holds a surrogate without its pair, or its UTF-8 form is longer than the limit. The length is
    /// counted without encoding the string, so nothing is allocated for a text that is refused.
    /// </exception>
    internal static byte[] Encode(string value, string name, int limit)
    {
        ArgumentNullException.ThrowIfNull(value, name);

        if (value.Length > limit)
        {
            throw TooLong(name, limit);
        }

        int length;

        try
        {
            length = StrictUtf8.GetByteCount(value);
        }
        catch (EncoderFallbackException exception)
        {
            throw NotWellFormed(name, exception.Index);
        }

        CheckLength(length, name, limit);

        return StrictUtf8.GetBytes(value);
    }

    /// <summary>
    /// Checks the length of a text against the input limit.
    /// </summary>
    /// <param name="length">The number of bytes of the text.</param>
    /// <param name="name">The name of the argument or of the option, for the message.</param>
    /// <param name="limit">The largest number of bytes the text may have.</param>
    /// <exception cref="ArgumentException">The text is longer than the limit.</exception>
    internal static void CheckLength(int length, string name, int limit)
    {
        if (length > limit)
        {
            throw TooLong(name, limit);
        }
    }

    /// <summary>
    /// Makes the exception for a text beyond the input limit.
    /// </summary>
    /// <param name="name">The name of the argument or of the option.</param>
    /// <param name="limit">The limit in bytes.</param>
    /// <returns>The exception, which names the text and the limit and says how the limit is changed.</returns>
    private static ArgumentException TooLong(string name, int limit)
    {
        return new ArgumentException(
            name + " is longer than the limit of " + limit.ToString(CultureInfo.InvariantCulture) +
            " bytes of UTF-8. Set MaxInputLength in the options to change the limit, up to " +
            TwdiwVerifier.LargestMaxInputLength.ToString(CultureInfo.InvariantCulture) + ".",
            name);
    }

    /// <summary>
    /// Makes the exception for a string that is not well-formed Unicode.
    /// </summary>
    /// <param name="name">The name of the argument or of the option.</param>
    /// <param name="index">The index of the surrogate without its pair.</param>
    /// <returns>The exception, which names the text and the index and holds nothing of the text.</returns>
    private static ArgumentException NotWellFormed(string name, int index)
    {
        return new ArgumentException(
            name + " holds a surrogate without its pair at index " + index.ToString(CultureInfo.InvariantCulture) +
            ", so it is not well-formed Unicode. Hand over a well-formed string or the bytes.",
            name);
    }
}
