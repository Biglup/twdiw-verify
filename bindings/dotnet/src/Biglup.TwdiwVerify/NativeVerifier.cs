/*
 * \file NativeVerifier.cs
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
using System.Runtime.InteropServices;
using System.Text;

namespace Biglup.TwdiwVerify;

/// <summary>
/// Calls the C library: the only code that touches <see cref="NativeMethods"/> and unmanaged memory.
/// </summary>
/// <remarks>
/// <para>
/// Every call takes the one-time initialization first, copies each text it is given, allocates the work
/// buffer and the buffer of the document with the sizes the library asks for, and releases all of it before it
/// returns, on every path. The buffers are unmanaged memory from <see cref="NativeMemory.Alloc(nuint)"/>: they
/// are not cleared, so the system backs only the pages the library writes to, the garbage collector neither
/// moves nor counts them, and nothing is kept for the next call.
/// </para>
/// <para>
/// The copy of a text is what the library reads, so an array another thread changes during the call does not
/// change what is verified.
/// </para>
/// </remarks>
internal static unsafe class NativeVerifier
{
    /// <summary>The one-time initialization of the C library.</summary>
    private static readonly OneTimeInitialization Initialization = new(NativeMethods.Initialize);

    /// <summary>The decoder of the version, which refuses bytes that are not UTF-8.</summary>
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Gets the version of the C library.
    /// </summary>
    /// <returns>The version, such as <c>0.1.0</c>.</returns>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    internal static string GetVersion()
    {
        return StrictUtf8.GetString(MemoryMarshal.CreateReadOnlySpanFromNullTerminated(NativeMethods.GetVersion()));
    }

    /// <summary>
    /// Verifies a credential.
    /// </summary>
    /// <param name="text">The credential.</param>
    /// <param name="now">The current time in seconds since the Unix epoch.</param>
    /// <param name="clockSkew">The clock skew in seconds.</param>
    /// <returns>The result code and the document.</returns>
    /// <exception cref="OutOfMemoryException">There is no memory for a buffer of the call.</exception>
    /// <exception cref="TwdiwInternalException">The initialization failed or the call wrote no document.</exception>
    internal static NativeDocument VerifyCredential(ReadOnlySpan<byte> text, long now, uint clockSkew)
    {
        Initialization.Ensure();

        nuint length = (nuint)text.Length;
        nuint workSize = NativeMethods.CredentialGetWorkSize(length);
        nuint jsonSize = NativeMethods.CredentialGetJsonSize(length);
        byte* textCopy = null;
        byte* work = null;
        byte* json = null;

        try
        {
            textCopy = CopyOf(text);
            work = Allocate(workSize);
            json = Allocate(jsonSize);

            nuint jsonLength = 0;
            int code = NativeMethods.CredentialVerify(
                textCopy, length, now, clockSkew, work, workSize, json, jsonSize, &jsonLength);

            return TakeDocument(code, new ReadOnlySpan<byte>(json, (int)jsonSize), jsonLength);
        }
        finally
        {
            NativeMemory.Free(json);
            NativeMemory.Free(work);
            NativeMemory.Free(textCopy);
        }
    }

    /// <summary>
    /// Verifies a presentation.
    /// </summary>
    /// <param name="text">The presentation.</param>
    /// <param name="audience">The expected audience, or null when there is none.</param>
    /// <param name="nonce">The expected nonce, or null when there is none.</param>
    /// <param name="flags">The flags of the checks to skip.</param>
    /// <param name="now">The current time in seconds since the Unix epoch.</param>
    /// <param name="clockSkew">The clock skew in seconds.</param>
    /// <returns>The result code and the document.</returns>
    /// <exception cref="OutOfMemoryException">There is no memory for a buffer of the call.</exception>
    /// <exception cref="TwdiwInternalException">The initialization failed or the call wrote no document.</exception>
    internal static NativeDocument VerifyPresentation(
        ReadOnlySpan<byte> text,
        byte[]? audience,
        byte[]? nonce,
        uint flags,
        long now,
        uint clockSkew)
    {
        Initialization.Ensure();

        nuint length = (nuint)text.Length;
        nuint workSize = NativeMethods.PresentationGetWorkSize(length);
        nuint jsonSize = NativeMethods.PresentationGetJsonSize(length);
        byte* textCopy = null;
        byte* audienceCopy = null;
        byte* nonceCopy = null;
        byte* work = null;
        byte* json = null;

        try
        {
            textCopy = CopyOf(text);
            audienceCopy = CopyOf(audience);
            nonceCopy = CopyOf(nonce);
            work = Allocate(workSize);
            json = Allocate(jsonSize);

            nuint jsonLength = 0;
            int code = NativeMethods.PresentationVerify(
                textCopy,
                length,
                audienceCopy,
                LengthOf(audience),
                nonceCopy,
                LengthOf(nonce),
                flags,
                now,
                clockSkew,
                work,
                workSize,
                json,
                jsonSize,
                &jsonLength);

            return TakeDocument(code, new ReadOnlySpan<byte>(json, (int)jsonSize), jsonLength);
        }
        finally
        {
            NativeMemory.Free(json);
            NativeMemory.Free(work);
            NativeMemory.Free(nonceCopy);
            NativeMemory.Free(audienceCopy);
            NativeMemory.Free(textCopy);
        }
    }

    /// <summary>
    /// Checks one entry of a status list.
    /// </summary>
    /// <param name="list">The status list.</param>
    /// <param name="key">The key the list must be signed with.</param>
    /// <param name="keyId">The key id, or null to take the one the status list names.</param>
    /// <param name="statusList">The address of the list, from the status entry.</param>
    /// <param name="statusIndex">The index of the status entry.</param>
    /// <param name="statusPurpose">The purpose of the status entry.</param>
    /// <param name="now">The current time in seconds since the Unix epoch.</param>
    /// <param name="clockSkew">The clock skew in seconds.</param>
    /// <returns>The result code and the document.</returns>
    /// <exception cref="OutOfMemoryException">There is no memory for a buffer of the call.</exception>
    /// <exception cref="TwdiwInternalException">The initialization failed or the call wrote no document.</exception>
    internal static NativeDocument CheckStatusList(
        ReadOnlySpan<byte> list,
        ReadOnlySpan<byte> key,
        byte[]? keyId,
        ReadOnlySpan<byte> statusList,
        ReadOnlySpan<byte> statusIndex,
        ReadOnlySpan<byte> statusPurpose,
        long now,
        uint clockSkew)
    {
        Initialization.Ensure();

        nuint workSize = NativeMethods.StatusListGetWorkSize((nuint)list.Length, (nuint)key.Length);
        nuint jsonSize = NativeMethods.StatusListGetJsonSize();
        byte* listCopy = null;
        byte* keyCopy = null;
        byte* keyIdCopy = null;
        byte* statusListCopy = null;
        byte* statusIndexCopy = null;
        byte* statusPurposeCopy = null;
        byte* work = null;
        byte* json = null;

        try
        {
            listCopy = CopyOf(list);
            keyCopy = CopyOf(key);
            keyIdCopy = CopyOf(keyId);
            statusListCopy = CopyOf(statusList);
            statusIndexCopy = CopyOf(statusIndex);
            statusPurposeCopy = CopyOf(statusPurpose);
            work = Allocate(workSize);
            json = Allocate(jsonSize);

            nuint jsonLength = 0;
            int code = NativeMethods.StatusListCheck(
                listCopy,
                (nuint)list.Length,
                keyCopy,
                (nuint)key.Length,
                keyIdCopy,
                LengthOf(keyId),
                statusListCopy,
                (nuint)statusList.Length,
                statusIndexCopy,
                (nuint)statusIndex.Length,
                statusPurposeCopy,
                (nuint)statusPurpose.Length,
                now,
                clockSkew,
                work,
                workSize,
                json,
                jsonSize,
                &jsonLength);

            return TakeDocument(code, new ReadOnlySpan<byte>(json, (int)jsonSize), jsonLength);
        }
        finally
        {
            NativeMemory.Free(json);
            NativeMemory.Free(work);
            NativeMemory.Free(statusPurposeCopy);
            NativeMemory.Free(statusIndexCopy);
            NativeMemory.Free(statusListCopy);
            NativeMemory.Free(keyIdCopy);
            NativeMemory.Free(keyCopy);
            NativeMemory.Free(listCopy);
        }
    }

    /// <summary>
    /// Checks a size the library asked for before a buffer of that size is allocated.
    /// </summary>
    /// <param name="size">The size in bytes.</param>
    /// <exception cref="InsufficientMemoryException">
    /// The size is the largest value, which is how the library says it cannot be represented, or it is beyond
    /// what one span addresses. No buffer has such a size. The exception is an
    /// <see cref="OutOfMemoryException"/>.
    /// </exception>
    internal static void CheckSize(nuint size)
    {
        if (size == nuint.MaxValue || size > int.MaxValue)
        {
            throw new InsufficientMemoryException("The buffers of the call are larger than the memory that can be allocated.");
        }
    }

    /// <summary>
    /// Takes the document out of its buffer once the call has returned.
    /// </summary>
    /// <param name="code">The result code of the call.</param>
    /// <param name="json">The buffer of the document.</param>
    /// <param name="jsonLength">The length the call gave for the document, without the null terminator.</param>
    /// <returns>The result code and a copy of the document.</returns>
    /// <exception cref="TwdiwInternalException">
    /// The call wrote no document, or gave a length the buffer does not have. The library does neither with the
    /// buffers it asked for.
    /// </exception>
    internal static NativeDocument TakeDocument(int code, ReadOnlySpan<byte> json, nuint jsonLength)
    {
        if (jsonLength == 0 || jsonLength >= (nuint)json.Length)
        {
            throw new TwdiwInternalException(code);
        }

        return new NativeDocument(code, json[..(int)jsonLength].ToArray());
    }

    /// <summary>
    /// Allocates a buffer of a size the library asked for.
    /// </summary>
    /// <param name="size">The size in bytes.</param>
    /// <returns>The buffer, which is not cleared and must be released with <see cref="NativeMemory.Free"/>.</returns>
    /// <exception cref="OutOfMemoryException">The size is not one a buffer has, or there is no memory for it.</exception>
    private static byte* Allocate(nuint size)
    {
        CheckSize(size);

        return (byte*)NativeMemory.Alloc(size);
    }

    /// <summary>
    /// Copies a text into unmanaged memory.
    /// </summary>
    /// <param name="text">The text.</param>
    /// <returns>
    /// The copy, which must be released with <see cref="NativeMemory.Free"/>. It is never null: a text of no
    /// bytes gets a buffer of one byte, because a null pointer means no text to the library.
    /// </returns>
    /// <exception cref="OutOfMemoryException">There is no memory for the copy.</exception>
    private static byte* CopyOf(ReadOnlySpan<byte> text)
    {
        nuint size = (nuint)Math.Max(text.Length, 1);
        byte* copy = (byte*)NativeMemory.Alloc(size);

        text.CopyTo(new Span<byte>(copy, (int)size));

        return copy;
    }

    /// <summary>
    /// Copies a text that may be left out into unmanaged memory.
    /// </summary>
    /// <param name="text">The text, or null for no text.</param>
    /// <returns>The copy, or null for no text.</returns>
    /// <exception cref="OutOfMemoryException">There is no memory for the copy.</exception>
    private static byte* CopyOf(byte[]? text)
    {
        return text is null ? null : CopyOf(new ReadOnlySpan<byte>(text));
    }

    /// <summary>
    /// Gets the length of a text that may be left out.
    /// </summary>
    /// <param name="text">The text, or null for no text.</param>
    /// <returns>The number of bytes, which is zero for no text.</returns>
    private static nuint LengthOf(byte[]? text)
    {
        return text is null ? 0 : (nuint)text.Length;
    }
}
