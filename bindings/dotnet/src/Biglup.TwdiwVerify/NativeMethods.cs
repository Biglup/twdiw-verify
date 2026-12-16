/*
 * \file NativeMethods.cs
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

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

[assembly: DisableRuntimeMarshalling]
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories)]

namespace Biglup.TwdiwVerify;

/// <summary>
/// The functions of <c>twdiw/simple/simple.h</c> the binding calls, declared as they are in C.
/// </summary>
/// <remarks>
/// Nothing is marshaled: every text crosses as a pointer to bytes with its length, a <c>size_t</c> is a
/// <see cref="nuint"/>, the 64 bit time is a <see cref="long"/>, the flags and the clock skew are
/// <see cref="uint"/> and a result code is an <see cref="int"/>. The native library is loaded by
/// <see cref="NativeLibraryLoader"/>, which is registered before the first of these functions is called.
/// </remarks>
internal static unsafe partial class NativeMethods
{
    /// <summary>The name the native library is declared under, without the prefix and the suffix of a platform.</summary>
    internal const string LibraryName = "twdiw_verify";

    /// <summary>The flag that accepts a presentation made for any audience.</summary>
    internal const uint SkipAudienceCheck = 1;

    /// <summary>The flag that accepts a presentation with any nonce.</summary>
    internal const uint SkipNonceCheck = 2;

    /// <summary>The result code of success.</summary>
    internal const int Success = 0;

    /// <summary>
    /// Registers the loader of the native library before any function of this class can be called.
    /// </summary>
    static NativeMethods()
    {
        NativeLibrary.SetDllImportResolver(typeof(NativeMethods).Assembly, NativeLibraryLoader.Resolve);
    }

    /// <summary>Builds the tables of the inflater, which must happen once before threads use the library.</summary>
    /// <returns>The result code, which is 0 once the tables are built.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_initialize")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int Initialize();

    /// <summary>Gets the version of the library.</summary>
    /// <returns>A statically allocated, null terminated text that must not be freed.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_get_version")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial byte* GetVersion();

    /// <summary>Computes the size of the work buffer for a credential of a given length.</summary>
    /// <param name="length">The number of bytes of the credential.</param>
    /// <returns>The size in bytes, or the largest value when it cannot be represented.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_credential_get_work_size")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint CredentialGetWorkSize(nuint length);

    /// <summary>Computes the size of the buffer of the document for a credential of a given length.</summary>
    /// <param name="length">The number of bytes of the credential.</param>
    /// <returns>The size in bytes, or the largest value when it cannot be represented.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_credential_get_json_size")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint CredentialGetJsonSize(nuint length);

    /// <summary>Verifies a credential and writes what it says as a JSON document.</summary>
    /// <param name="text">The credential.</param>
    /// <param name="length">The number of bytes in <paramref name="text"/>.</param>
    /// <param name="now">The current time in seconds since the Unix epoch.</param>
    /// <param name="clockSkew">The number of seconds the clock may differ from the clock of the issuer.</param>
    /// <param name="work">The work buffer.</param>
    /// <param name="workSize">The size of <paramref name="work"/> in bytes.</param>
    /// <param name="json">The buffer that receives the document.</param>
    /// <param name="jsonSize">The size of <paramref name="json"/> in bytes.</param>
    /// <param name="jsonLength">Receives the length of the document, which is zero when none was written.</param>
    /// <returns>The result code.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_credential_verify")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int CredentialVerify(
        byte* text,
        nuint length,
        long now,
        uint clockSkew,
        byte* work,
        nuint workSize,
        byte* json,
        nuint jsonSize,
        nuint* jsonLength);

    /// <summary>Computes the size of the work buffer for a presentation of a given length.</summary>
    /// <param name="length">The number of bytes of the presentation.</param>
    /// <returns>The size in bytes, or the largest value when it cannot be represented.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_presentation_get_work_size")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint PresentationGetWorkSize(nuint length);

    /// <summary>Computes the size of the buffer of the document for a presentation of a given length.</summary>
    /// <param name="length">The number of bytes of the presentation.</param>
    /// <returns>The size in bytes, or the largest value when it cannot be represented.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_presentation_get_json_size")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint PresentationGetJsonSize(nuint length);

    /// <summary>Verifies a presentation, with every credential it carries, and writes what it says as a JSON document.</summary>
    /// <param name="text">The presentation.</param>
    /// <param name="length">The number of bytes in <paramref name="text"/>.</param>
    /// <param name="audience">The audience the presentation must be made for, or null when the check is skipped.</param>
    /// <param name="audienceLength">The number of bytes in <paramref name="audience"/>.</param>
    /// <param name="nonce">The nonce the presentation must carry, or null when the check is skipped.</param>
    /// <param name="nonceLength">The number of bytes in <paramref name="nonce"/>.</param>
    /// <param name="flags">Zero, <see cref="SkipAudienceCheck"/>, <see cref="SkipNonceCheck"/> or both added together.</param>
    /// <param name="now">The current time in seconds since the Unix epoch.</param>
    /// <param name="clockSkew">The number of seconds the clock may differ from the clocks of the wallet and of the issuers.</param>
    /// <param name="work">The work buffer.</param>
    /// <param name="workSize">The size of <paramref name="work"/> in bytes.</param>
    /// <param name="json">The buffer that receives the document.</param>
    /// <param name="jsonSize">The size of <paramref name="json"/> in bytes.</param>
    /// <param name="jsonLength">Receives the length of the document, which is zero when none was written.</param>
    /// <returns>The result code.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_presentation_verify")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int PresentationVerify(
        byte* text,
        nuint length,
        byte* audience,
        nuint audienceLength,
        byte* nonce,
        nuint nonceLength,
        uint flags,
        long now,
        uint clockSkew,
        byte* work,
        nuint workSize,
        byte* json,
        nuint jsonSize,
        nuint* jsonLength);

    /// <summary>Computes the size of the work buffer for a status list and a key of given lengths.</summary>
    /// <param name="listLength">The number of bytes of the status list.</param>
    /// <param name="keyLength">The number of bytes of the key.</param>
    /// <returns>The size in bytes, or the largest value when it cannot be represented.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_status_list_get_work_size")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint StatusListGetWorkSize(nuint listLength, nuint keyLength);

    /// <summary>Gets the size of the buffer of the document of a status list check.</summary>
    /// <returns>The size in bytes.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_status_list_get_json_size")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint StatusListGetJsonSize();

    /// <summary>Verifies a status list, reads the bit of one status entry and writes the answer as a JSON document.</summary>
    /// <param name="list">The status list.</param>
    /// <param name="listLength">The number of bytes in <paramref name="list"/>.</param>
    /// <param name="key">The key the list must be signed with, as the JSON text of one key or of a key set.</param>
    /// <param name="keyLength">The number of bytes in <paramref name="key"/>.</param>
    /// <param name="keyId">The key id of the key in a key set, or null to take the one the status list names.</param>
    /// <param name="keyIdLength">The number of bytes in <paramref name="keyId"/>.</param>
    /// <param name="statusList">The address of the list, from the status entry.</param>
    /// <param name="statusListLength">The number of bytes in <paramref name="statusList"/>.</param>
    /// <param name="statusIndex">The position of the credential in the list, from the status entry.</param>
    /// <param name="statusIndexLength">The number of bytes in <paramref name="statusIndex"/>.</param>
    /// <param name="statusPurpose">What the list tells, from the status entry.</param>
    /// <param name="statusPurposeLength">The number of bytes in <paramref name="statusPurpose"/>.</param>
    /// <param name="now">The current time in seconds since the Unix epoch.</param>
    /// <param name="clockSkew">The number of seconds the clock may differ from the clock of the issuer.</param>
    /// <param name="work">The work buffer.</param>
    /// <param name="workSize">The size of <paramref name="work"/> in bytes.</param>
    /// <param name="json">The buffer that receives the document.</param>
    /// <param name="jsonSize">The size of <paramref name="json"/> in bytes.</param>
    /// <param name="jsonLength">Receives the length of the document, which is zero when none was written.</param>
    /// <returns>The result code.</returns>
    [LibraryImport(LibraryName, EntryPoint = "twdiw_simple_status_list_check")]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int StatusListCheck(
        byte* list,
        nuint listLength,
        byte* key,
        nuint keyLength,
        byte* keyId,
        nuint keyIdLength,
        byte* statusList,
        nuint statusListLength,
        byte* statusIndex,
        nuint statusIndexLength,
        byte* statusPurpose,
        nuint statusPurposeLength,
        long now,
        uint clockSkew,
        byte* work,
        nuint workSize,
        byte* json,
        nuint jsonSize,
        nuint* jsonLength);
}
