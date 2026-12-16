/*
 * \file OptionalText.cs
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
/// A text of the options that may be left out, and that is set as a string or as bytes.
/// </summary>
/// <remarks>
/// The bytes are a copy made when the option is set, so an array that is changed afterwards does not change
/// the options.
/// </remarks>
internal readonly struct OptionalText
{
    /// <summary>The string the text was set as, or null when it was set as bytes or not at all.</summary>
    private readonly string? _text;

    /// <summary>The UTF-8 bytes of the text, or null when it was not set.</summary>
    private readonly byte[]? _utf8;

    /// <summary>
    /// Creates a text.
    /// </summary>
    /// <param name="text">The string the text was set as, or null.</param>
    /// <param name="utf8">The UTF-8 bytes of the text, or null.</param>
    private OptionalText(string? text, byte[]? utf8)
    {
        _text = text;
        _utf8 = utf8;
    }

    /// <summary>Gets the string the text was set as, or null when it was set as bytes or not at all.</summary>
    internal string? Text => _text;

    /// <summary>Gets a copy of the bytes the text was set as, or null when it was set as a string or not at all.</summary>
    internal ReadOnlyMemory<byte>? Bytes
    {
        get
        {
            if (_utf8 is null || _text is not null)
            {
                return null;
            }

            return new ReadOnlyMemory<byte>((byte[])_utf8.Clone());
        }
    }

    /// <summary>Gets the UTF-8 bytes the library is given, or null when the text was not set.</summary>
    internal byte[]? Utf8 => _utf8;

    /// <summary>
    /// Sets the text as a string.
    /// </summary>
    /// <param name="value">The string, or null to leave the text as it is.</param>
    /// <param name="name">The name of the option, for the message.</param>
    /// <param name="bytesName">The name of the option that sets the same text as bytes, for the message.</param>
    /// <returns>The text.</returns>
    /// <exception cref="ArgumentException">
    /// The string holds a surrogate without its pair, or the text is already set as bytes.
    /// </exception>
    internal OptionalText WithText(string? value, string name, string bytesName)
    {
        if (value is null)
        {
            return this;
        }

        if (_utf8 is not null && _text is null)
        {
            throw SetTwice(name, bytesName, name);
        }

        return new OptionalText(value, Utf8Text.Encode(value, name));
    }

    /// <summary>
    /// Sets the text as bytes.
    /// </summary>
    /// <param name="value">The bytes, or null to leave the text as it is.</param>
    /// <param name="name">The name of the option, for the message.</param>
    /// <param name="textName">The name of the option that sets the same text as a string, for the message.</param>
    /// <returns>The text, with a copy of the bytes.</returns>
    /// <exception cref="ArgumentException">The text is already set as a string.</exception>
    internal OptionalText WithBytes(ReadOnlyMemory<byte>? value, string name, string textName)
    {
        if (value is null)
        {
            return this;
        }

        if (_text is not null)
        {
            throw SetTwice(textName, name, name);
        }

        return new OptionalText(null, value.Value.ToArray());
    }

    /// <summary>
    /// Makes the exception for a text that is set in both of its forms.
    /// </summary>
    /// <param name="textName">The name of the option that sets the text as a string.</param>
    /// <param name="bytesName">The name of the option that sets the text as bytes.</param>
    /// <param name="name">The name of the option that is set second, which the exception names as its parameter.</param>
    /// <returns>The exception.</returns>
    private static ArgumentException SetTwice(string textName, string bytesName, string name)
    {
        return new ArgumentException(
            textName + " and " + bytesName + " are two forms of the same text. Set one of them, not both.",
            name);
    }
}
