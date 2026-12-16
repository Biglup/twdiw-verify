/*
 * \file NativeLibraryTest.java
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

package io.biglup.twdiw.verify;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.junit.jupiter.api.Test;

/**
 * Tests how the native library is found, and that the version has one source.
 */
class NativeLibraryTest {
    /** Values of the os.name and os.arch properties, each with the name of the platform they give. */
    private static final String[][] PLATFORMS = {
        {"Linux", "amd64", "linux-amd64"},
        {"Linux", "x86_64", "linux-amd64"},
        {"Linux", "aarch64", "linux-aarch64"},
        {"Linux", "arm64", "linux-aarch64"},
        {"linux", "AMD64", "linux-amd64"},
        {"Mac OS X", "x86_64", "macos-amd64"},
        {"Mac OS X", "aarch64", "macos-aarch64"},
        {"Mac OS X", "arm64", "macos-aarch64"},
        {"macOS", "arm64", "macos-aarch64"},
        {"Darwin", "arm64", "macos-aarch64"},
        {"Windows 10", "amd64", "windows-amd64"},
        {"Windows 11", "amd64", "windows-amd64"},
        {"Windows 11", "aarch64", "windows-aarch64"},
        {"Windows Server 2022", "amd64", "windows-amd64"},
        {"WINDOWS 11", "ARM64", "windows-aarch64"},
    };

    /** Values of the os.name and os.arch properties no jar holds a native library for. */
    private static final String[][] UNSUPPORTED_PLATFORMS = {
        {"Linux", "i386"},
        {"Linux", "x86"},
        {"Linux", "arm"},
        {"Linux", "riscv64"},
        {"Linux", "ppc64le"},
        {"Linux", "s390x"},
        {"Linux", ""},
        {"Linux", "amd64 "},
        {"FreeBSD", "amd64"},
        {"SunOS", "amd64"},
        {"AIX", "ppc64"},
        {"", "amd64"},
        {"", ""},
    };

    /** Creates the tests. The test framework does so once for each test. */
    NativeLibraryTest() {
    }

    /**
     * The native library is loaded from where the build says this run finds it: inside the jar, which the
     * folder of the classes stands for, or on java.library.path.
     */
    @Test
    void loadsTheNativeLibraryFromWhereTheRunProvidesIt() {
        String bundled = System.getProperty("twdiw.verify.bundled");

        assertDoesNotThrow(NativeLibrary::prepare);
        assertTrue(bundled != null, "The system property twdiw.verify.bundled is not set.");
        assertEquals(Boolean.parseBoolean(bundled), NativeLibrary.isBundled());
    }

    /**
     * The folder of the jar is named for the operating system and the architecture alone, whatever the version
     * of the operating system and whichever of its names the architecture goes by.
     */
    @Test
    void namesThePlatformWithoutTheVersionOfTheOperatingSystem() {
        for (String[] row : PLATFORMS) {
            assertEquals(row[2], NativeLibrary.platform(row[0], row[1]), row[0] + " " + row[1]);
        }
    }

    /** A platform no jar holds a native library for is refused with an error that names it. */
    @Test
    void refusesAPlatformItHasNoNameFor() {
        for (String[] row : UNSUPPORTED_PLATFORMS) {
            UnsatisfiedLinkError error =
                assertThrows(UnsatisfiedLinkError.class, () -> NativeLibrary.platform(row[0], row[1]));

            assertEquals(
                "A jar holds no native library for the operating system \"" + row[0] + "\" and the architecture \""
                    + row[1] + "\". The operating systems it can hold one for are Linux, macOS and Windows, and"
                    + " the architectures are amd64 and aarch64. Build twdiw_verify_jni for this platform and put"
                    + " its folder on java.library.path.",
                error.getMessage());
        }
    }

    /** The platform the tests run on has a name, which is one of the six. */
    @Test
    void namesThePlatformTheProgramRunsOn() {
        assertTrue(
            NativeLibrary.platform().matches("(linux|macos|windows)-(amd64|aarch64)"), NativeLibrary.platform());
    }

    /**
     * The library that was copied out of the jar leaves no temporary file behind, on a platform that lets a
     * file in use be removed.
     *
     * @throws IOException when the folder of the temporary files cannot be read
     */
    @Test
    void leavesNoTemporaryFileBehind() throws IOException {
        Path folder = Paths.get(System.getProperty("java.io.tmpdir"));
        long started = ManagementFactory.getRuntimeMXBean().getStartTime();

        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        NativeLibrary.prepare();

        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, "twdiw-verify-*")) {
            for (Path file : files) {
                assertTrue(
                    Files.getLastModifiedTime(file).toMillis() < started, "The file " + file + " was left behind.");
            }
        }
    }

    /**
     * The version has one source: the VERSION file. The C library, the binding and the build all give the
     * version it holds.
     *
     * @throws IOException when the VERSION file cannot be read
     */
    @Test
    void givesTheVersionOfTheVersionFile() throws IOException {
        String expected = new String(
            Files.readAllBytes(TestData.root().resolve("VERSION")), StandardCharsets.UTF_8).trim();

        assertTrue(expected.matches("[0-9]+\\.[0-9]+\\.[0-9]+"), expected);
        assertEquals(expected, TwdiwVerify.version());
        assertEquals(expected, System.getProperty("twdiw.verify.version"));
    }
}
