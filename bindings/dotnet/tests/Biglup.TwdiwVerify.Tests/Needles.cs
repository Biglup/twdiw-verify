/*
 * \file Needles.cs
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
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// One text a credential discloses, with every form it is searched for in what was printed.
/// </summary>
internal sealed class Needles
{
    /// <summary>The separators hexadecimal digits and decimal numbers of bytes are printed with.</summary>
    private static readonly string[] Separators = { string.Empty, "-", " ", ":", ",", ", " };

    /// <summary>
    /// Makes the forms of a text.
    /// </summary>
    /// <param name="name">What the text is, for the message of a test.</param>
    /// <param name="text">The text.</param>
    internal Needles(string name, string text)
        : this(name, Encoding.UTF8.GetBytes(text))
    {
    }

    /// <summary>
    /// Makes the forms of a text given as bytes.
    /// </summary>
    /// <param name="name">What the text is, for the message of a test.</param>
    /// <param name="bytes">The UTF-8 bytes of the text.</param>
    internal Needles(string name, byte[] bytes)
    {
        string text = Encoding.UTF8.GetString(bytes);
        string escaped = JsonSerializer.Serialize(text)[1..^1];
        HashSet<string> forms = new(StringComparer.Ordinal) { text, escaped, escaped.ToLowerInvariant() };

        foreach (string separator in Separators)
        {
            string hexadecimal = string.Join(separator, bytes.Select(value => value.ToString("x2", CultureInfo.InvariantCulture)));

            forms.Add(hexadecimal);
            forms.Add(hexadecimal.ToUpperInvariant());

            if (separator.Length != 0)
            {
                forms.Add(string.Join(separator, bytes.Select(value => value.ToString(CultureInfo.InvariantCulture))));
                forms.Add(string.Join(separator, text.Select(character => ((int)character).ToString(CultureInfo.InvariantCulture))));
            }
        }

        foreach (string window in Base64Windows(bytes))
        {
            forms.Add(window);
            forms.Add(window.Replace('+', '-').Replace('/', '_'));
        }

        Name = name;
        Forms = forms.ToArray();
    }

    /// <summary>Gets what the text is.</summary>
    internal string Name { get; }

    /// <summary>
    /// Gets the forms: the text, its JSON escaped form, its bytes as hexadecimal digits and as decimal numbers
    /// with several separators, its UTF-16 units as decimal numbers, and what Base64 makes of its bytes at each
    /// of the three positions they can have in a longer buffer.
    /// </summary>
    internal IReadOnlyList<string> Forms { get; }

    /// <summary>
    /// Finds the first form of the text in what was printed.
    /// </summary>
    /// <param name="printed">What was printed.</param>
    /// <returns>The form that was found, or null when none is there.</returns>
    internal string? FindIn(string printed)
    {
        return Forms.FirstOrDefault(form => printed.Contains(form, StringComparison.Ordinal));
    }

    /// <summary>
    /// Makes the Base64 digits bytes give wherever they are in a buffer.
    /// </summary>
    /// <param name="bytes">The bytes.</param>
    /// <returns>
    /// For each of the three positions the bytes can start at within a group of three, the digits that depend
    /// on these bytes alone.
    /// </returns>
    private static IEnumerable<string> Base64Windows(byte[] bytes)
    {
        for (int offset = 0; offset < 3; offset++)
        {
            byte[] padded = new byte[offset + bytes.Length];

            bytes.CopyTo(padded, offset);

            string digits = Convert.ToBase64String(padded).TrimEnd('=');
            int skippedAtStart = offset == 0 ? 0 : offset + 1;
            int skippedAtEnd = padded.Length % 3 == 0 ? 0 : 1;

            yield return digits[skippedAtStart..^skippedAtEnd];
        }
    }
}
