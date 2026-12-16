/*
 * \file NativeDocument.cs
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
/// What a call of the C library gave: its result code and the JSON document it wrote.
/// </summary>
internal readonly struct NativeDocument
{
    /// <summary>
    /// Creates the answer of a call.
    /// </summary>
    /// <param name="code">The result code of the call.</param>
    /// <param name="json">The document, without its null terminator.</param>
    internal NativeDocument(int code, byte[] json)
    {
        Code = code;
        Json = json;
    }

    /// <summary>Gets the result code of the call.</summary>
    internal int Code { get; }

    /// <summary>Gets the document exactly as the library wrote it, without its null terminator.</summary>
    internal byte[] Json { get; }
}
