/*
 * \file NativeLibraryLoader.cs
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
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Biglup.TwdiwVerify;

/// <summary>
/// Finds and loads the native library of the binding.
/// </summary>
/// <remarks>
/// The library is loaded by its full path from a short list of folders and from nowhere else. The system
/// loader is never asked to search for the name, so a library of the same name in a folder of
/// <c>LD_LIBRARY_PATH</c>, of <c>PATH</c> or of the system is not picked up.
/// </remarks>
internal static class NativeLibraryLoader
{
    /// <summary>The name of the value in which the host lists the folders of the native libraries of an application.</summary>
    private const string NativeSearchDirectories = "NATIVE_DLL_SEARCH_DIRECTORIES";

    /// <summary>
    /// Makes the runtime identifier of a platform: the name of the folder a package keeps its native library in.
    /// </summary>
    /// <param name="isLinux">Whether the operating system is Linux.</param>
    /// <param name="isMacOS">Whether the operating system is macOS.</param>
    /// <param name="isWindows">Whether the operating system is Windows.</param>
    /// <param name="architecture">The architecture of the process.</param>
    /// <returns>
    /// One of <c>linux-x64</c>, <c>linux-arm64</c>, <c>osx-x64</c>, <c>osx-arm64</c> and <c>win-x64</c>, or null
    /// for a platform the binding has no name for.
    /// </returns>
    internal static string? GetRuntimeIdentifier(bool isLinux, bool isMacOS, bool isWindows, Architecture architecture)
    {
        return (isLinux, isMacOS, isWindows, architecture) switch
        {
            (true, false, false, Architecture.X64) => "linux-x64",
            (true, false, false, Architecture.Arm64) => "linux-arm64",
            (false, true, false, Architecture.X64) => "osx-x64",
            (false, true, false, Architecture.Arm64) => "osx-arm64",
            (false, false, true, Architecture.X64) => "win-x64",
            _ => null,
        };
    }

    /// <summary>
    /// Makes the file name of the native library on a platform.
    /// </summary>
    /// <param name="runtimeIdentifier">A runtime identifier <see cref="GetRuntimeIdentifier"/> gave.</param>
    /// <returns>The file name, such as <c>libtwdiw_verify.so</c>.</returns>
    internal static string GetFileName(string runtimeIdentifier)
    {
        if (runtimeIdentifier.StartsWith("win-", StringComparison.Ordinal))
        {
            return NativeMethods.LibraryName + ".dll";
        }

        if (runtimeIdentifier.StartsWith("osx-", StringComparison.Ordinal))
        {
            return "lib" + NativeMethods.LibraryName + ".dylib";
        }

        return "lib" + NativeMethods.LibraryName + ".so";
    }

    /// <summary>
    /// Lists the folders the native library is looked for in, in order.
    /// </summary>
    /// <param name="assemblyFolder">The folder of the assembly of the binding.</param>
    /// <param name="runtimeIdentifier">The runtime identifier of the platform.</param>
    /// <param name="hostFolders">
    /// The folders the host lists for the native libraries of the application, joined by
    /// <paramref name="separator"/>, or null when the host lists none.
    /// </param>
    /// <param name="separator">The character that separates the folders of <paramref name="hostFolders"/>.</param>
    /// <returns>
    /// The folder of the assembly, its <c>runtimes/&lt;runtime identifier&gt;/native</c> folder, and then each
    /// folder of the host that is a full path, each folder once.
    /// </returns>
    internal static IReadOnlyList<string> GetSearchFolders(
        string assemblyFolder,
        string runtimeIdentifier,
        string? hostFolders,
        char separator)
    {
        List<string> folders = new()
        {
            Path.TrimEndingDirectorySeparator(assemblyFolder),
            Path.Combine(assemblyFolder, "runtimes", runtimeIdentifier, "native"),
        };

        if (hostFolders is not null)
        {
            foreach (string listed in hostFolders.Split(separator, StringSplitOptions.RemoveEmptyEntries))
            {
                string folder = Path.TrimEndingDirectorySeparator(listed);

                if (Path.IsPathFullyQualified(folder) && !folders.Contains(folder, StringComparer.Ordinal))
                {
                    folders.Add(folder);
                }
            }
        }

        return folders;
    }

    /// <summary>
    /// Loads the native library for a function of <see cref="NativeMethods"/>.
    /// </summary>
    /// <param name="libraryName">The name the function is declared with.</param>
    /// <param name="assembly">The assembly that declares the function.</param>
    /// <param name="searchPath">Where the declaration asks to search, which is not used: the folders are fixed.</param>
    /// <returns>
    /// The handle of the library, or <see cref="IntPtr.Zero"/> for a name that is not the one of the native
    /// library of the binding.
    /// </returns>
    /// <exception cref="DllNotFoundException">
    /// The platform has no runtime identifier here, or the library is in none of the folders. The message names
    /// the runtime identifier, the file and the folders.
    /// </exception>
    [UnconditionalSuppressMessage(
        "SingleFile",
        "IL3000",
        Justification = "An assembly inside a single file or a native AOT program has an empty location, and " +
            "the folder of the application, AppContext.BaseDirectory, is used in its place.")]
    internal static IntPtr Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (!string.Equals(libraryName, NativeMethods.LibraryName, StringComparison.Ordinal))
        {
            return IntPtr.Zero;
        }

        string? runtimeIdentifier = GetRuntimeIdentifier(
            RuntimeInformation.IsOSPlatform(OSPlatform.Linux),
            RuntimeInformation.IsOSPlatform(OSPlatform.OSX),
            RuntimeInformation.IsOSPlatform(OSPlatform.Windows),
            RuntimeInformation.ProcessArchitecture);

        if (runtimeIdentifier is null)
        {
            throw new DllNotFoundException(
                "The native library of Biglup.TwdiwVerify has no build for this platform (" +
                RuntimeInformation.OSDescription + ", " + RuntimeInformation.ProcessArchitecture + "). " +
                "The platforms it has a name for are linux-x64, linux-arm64, osx-x64, osx-arm64 and win-x64.");
        }

        string fileName = GetFileName(runtimeIdentifier);
        string? assemblyFolder = Path.GetDirectoryName(assembly.Location);
        IReadOnlyList<string> folders = GetSearchFolders(
            string.IsNullOrEmpty(assemblyFolder) ? AppContext.BaseDirectory : assemblyFolder,
            runtimeIdentifier,
            AppContext.GetData(NativeSearchDirectories) as string,
            Path.PathSeparator);

        foreach (string folder in folders)
        {
            string path = Path.Combine(folder, fileName);

            if (File.Exists(path))
            {
                return NativeLibrary.Load(path);
            }
        }

        throw new DllNotFoundException(
            "The native library " + fileName + " of Biglup.TwdiwVerify for " + runtimeIdentifier +
            " was not found. It is looked for in these folders and nowhere else: " + string.Join(", ", folders) +
            ". A package built on another platform does not carry it: build the package on this platform, or " +
            "put the library next to the assembly.");
    }
}
