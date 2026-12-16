/*
 * \file NativeTests.cs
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
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Xunit;

namespace Biglup.TwdiwVerify.Tests;

/// <summary>
/// Tests the parts around the calls of the C library: how the native library is found, the one-time
/// initialization and what is made of a call that does what the library never does.
/// </summary>
public class NativeTests
{
    /// <summary>
    /// Checks the name of the folder and of the file of the native library for each platform, and that other
    /// platforms have none.
    /// </summary>
    /// <param name="isLinux">Whether the operating system is Linux.</param>
    /// <param name="isMacOS">Whether the operating system is macOS.</param>
    /// <param name="isWindows">Whether the operating system is Windows.</param>
    /// <param name="architecture">The architecture.</param>
    /// <param name="runtimeIdentifier">The runtime identifier, or null for none.</param>
    /// <param name="fileName">The file name, or null for none.</param>
    [Theory]
    [InlineData(true, false, false, Architecture.X64, "linux-x64", "libtwdiw_verify.so")]
    [InlineData(true, false, false, Architecture.Arm64, "linux-arm64", "libtwdiw_verify.so")]
    [InlineData(false, true, false, Architecture.X64, "osx-x64", "libtwdiw_verify.dylib")]
    [InlineData(false, true, false, Architecture.Arm64, "osx-arm64", "libtwdiw_verify.dylib")]
    [InlineData(false, false, true, Architecture.X64, "win-x64", "twdiw_verify.dll")]
    [InlineData(false, false, true, Architecture.Arm64, null, null)]
    [InlineData(false, false, true, Architecture.X86, null, null)]
    [InlineData(true, false, false, Architecture.Arm, null, null)]
    [InlineData(true, false, false, Architecture.S390x, null, null)]
    [InlineData(false, false, false, Architecture.X64, null, null)]
    public void NamesTheNativeLibraryOfAPlatform(
        bool isLinux,
        bool isMacOS,
        bool isWindows,
        Architecture architecture,
        string? runtimeIdentifier,
        string? fileName)
    {
        string? identifier = NativeLibraryLoader.GetRuntimeIdentifier(isLinux, isMacOS, isWindows, architecture);

        Assert.Equal(runtimeIdentifier, identifier);

        if (identifier is not null)
        {
            Assert.Equal(fileName, NativeLibraryLoader.GetFileName(identifier));
        }
    }

    /// <summary>
    /// Checks the folders the native library is looked for in: the folder of the assembly, its folder of the
    /// platform, and the folders of the host that are full paths, in that order.
    /// </summary>
    [Fact]
    public void LooksForTheNativeLibraryInKnownFoldersOnly()
    {
        string root = Path.GetPathRoot(AppContext.BaseDirectory)!;
        string application = Path.Combine(root, "application");
        string package = Path.Combine(root, "packages", "biglup.twdiwverify", "runtimes", "linux-x64", "native");
        string native = Path.Combine(application, "runtimes", "linux-x64", "native");
        string hostFolders = string.Join(
            ';',
            package,
            string.Empty,
            "relative",
            ".",
            application + Path.DirectorySeparatorChar,
            native + Path.DirectorySeparatorChar,
            Path.Combine(root, "shared") + Path.DirectorySeparatorChar,
            package);

        Assert.Equal(
            new[] { application, native, package, Path.Combine(root, "shared") },
            NativeLibraryLoader.GetSearchFolders(application + Path.DirectorySeparatorChar, "linux-x64", hostFolders, ';'));
        Assert.Equal(
            new[] { application, Path.Combine(application, "runtimes", "osx-arm64", "native") },
            NativeLibraryLoader.GetSearchFolders(application, "osx-arm64", null, ';'));
    }

    /// <summary>
    /// Checks that the loader answers only for the native library of the binding, and that the library the
    /// tests run with is the one next to the assembly, in the folder of the platform.
    /// </summary>
    [Fact]
    public void LoadsTheNativeLibraryFromTheFolderOfThePlatform()
    {
        string? identifier = NativeLibraryLoader.GetRuntimeIdentifier(
            RuntimeInformation.IsOSPlatform(OSPlatform.Linux),
            RuntimeInformation.IsOSPlatform(OSPlatform.OSX),
            RuntimeInformation.IsOSPlatform(OSPlatform.Windows),
            RuntimeInformation.ProcessArchitecture);

        Assert.NotNull(identifier);

        string expected = Path.Combine(AppContext.BaseDirectory, "runtimes", identifier, "native", NativeLibraryLoader.GetFileName(identifier));

        Assert.True(File.Exists(expected), expected);
        Assert.False(File.Exists(Path.Combine(AppContext.BaseDirectory, NativeLibraryLoader.GetFileName(identifier))));
        Assert.Equal(IntPtr.Zero, NativeLibraryLoader.Resolve("another_library", typeof(TwdiwVerifier).Assembly, null));
        Assert.NotEqual(IntPtr.Zero, NativeLibraryLoader.Resolve(NativeMethods.LibraryName, typeof(TwdiwVerifier).Assembly, null));
        Assert.NotEmpty(TwdiwVerifier.Version);
    }

    /// <summary>
    /// Checks that the tests run on the version of .NET the one who started them asked for, when one is named
    /// in <c>TWDIW_EXPECTED_RUNTIME_MAJOR</c>.
    /// </summary>
    [Fact]
    public void RunsOnTheRuntimeThatWasAskedFor()
    {
        string? expected = Environment.GetEnvironmentVariable("TWDIW_EXPECTED_RUNTIME_MAJOR");

        if (!string.IsNullOrEmpty(expected))
        {
            Assert.Equal(expected, Environment.Version.Major.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    /// <summary>
    /// Checks that the step of the initialization runs once however many threads ask for it at the same
    /// moment, and that every one of them waits until it is done.
    /// </summary>
    [Fact]
    public void RunsTheInitializationOnceForAllThreads()
    {
        const int ThreadCount = 32;
        int runs = 0;
        int done = 0;
        int early = 0;
        OneTimeInitialization initialization = new(() =>
        {
            Interlocked.Increment(ref runs);
            Thread.Sleep(50);
            Volatile.Write(ref done, 1);

            return 0;
        });
        using Barrier start = new(ThreadCount);
        Thread[] threads = Enumerable.Range(0, ThreadCount).Select(_ => new Thread(() =>
        {
            start.SignalAndWait();
            initialization.Ensure();

            if (Volatile.Read(ref done) == 0)
            {
                Interlocked.Increment(ref early);
            }
        })).ToArray();

        foreach (Thread thread in threads)
        {
            thread.Start();
        }

        foreach (Thread thread in threads)
        {
            thread.Join();
        }

        initialization.Ensure();

        Assert.Equal(1, runs);
        Assert.Equal(0, early);
    }

    /// <summary>
    /// Checks that an initialization that fails is not run again and is reported to every later caller, as a
    /// defect with its result code or as the exception that was thrown.
    /// </summary>
    [Fact]
    public void KeepsAFailedInitialization()
    {
        int runs = 0;
        OneTimeInitialization failing = new(() =>
        {
            runs++;

            return 14;
        });
        OneTimeInitialization missing = new(() =>
        {
            runs++;

            throw new DllNotFoundException("missing");
        });

        for (int call = 0; call < 3; call++)
        {
            Assert.Equal(14, Assert.Throws<TwdiwInternalException>(failing.Ensure).Code);
            Assert.Equal("missing", Assert.Throws<DllNotFoundException>(missing.Ensure).Message);
        }

        Assert.Equal(2, runs);
    }

    /// <summary>
    /// Checks that a call that wrote no document, or that gave a length its buffer does not have, is a defect
    /// that carries the result code, and that a document is copied out of its buffer as it is.
    /// </summary>
    [Fact]
    public void ReportsACallThatWroteNoDocumentAsADefect()
    {
        byte[] buffer = "{\"valid\":true}\0\0"u8.ToArray();

        NativeDocument document = NativeVerifier.TakeDocument(0, buffer, 14);

        Assert.Equal(0, document.Code);
        Assert.Equal("{\"valid\":true}"u8.ToArray(), document.Json);
        Assert.Equal(2, Assert.Throws<TwdiwInternalException>(() => NativeVerifier.TakeDocument(2, buffer, 0)).Code);
        Assert.Equal(5, Assert.Throws<TwdiwInternalException>(() => NativeVerifier.TakeDocument(5, buffer, (nuint)buffer.Length)).Code);
        Assert.Equal(0, Assert.Throws<TwdiwInternalException>(() => NativeVerifier.TakeDocument(0, buffer, nuint.MaxValue)).Code);
        Assert.Equal(0, Assert.Throws<TwdiwInternalException>(() => NativeVerifier.TakeDocument(0, ReadOnlySpan<byte>.Empty, 0)).Code);
    }

    /// <summary>
    /// Checks that a size the library cannot represent, or one beyond what a buffer can have, is refused as
    /// memory that is not there, before anything is allocated.
    /// </summary>
    [Fact]
    public void RefusesASizeNoBufferHas()
    {
        NativeVerifier.CheckSize(1);
        NativeVerifier.CheckSize(int.MaxValue);

        Assert.IsAssignableFrom<OutOfMemoryException>(Assert.Throws<InsufficientMemoryException>(() => NativeVerifier.CheckSize(nuint.MaxValue)));
        Assert.Throws<InsufficientMemoryException>(() => NativeVerifier.CheckSize((nuint)int.MaxValue + 1));
    }
}
