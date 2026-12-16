/*
 * \file NativeLibrary.java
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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Locale;

/**
 * Loads the native library of the binding and declares its functions.
 *
 * <p>The native library is the C library and a small shim compiled together. It is looked for in two places,
 * in this order:
 *
 * <ol>
 *   <li>On {@code java.library.path}, under the name {@code twdiw_verify_jni}, which is how a service that
 *       installs the library itself, and an Android application, provide it.</li>
 *   <li>Inside the jar, in a folder named for the platform, such as {@code linux-amd64}. A jar holds the
 *       library of the platform it was built on and of no other. The library is copied to a temporary file
 *       only its owner can read or write, loaded from there, and the file is removed again where the platform
 *       allows it.</li>
 * </ol>
 *
 * <p>The C library has one step that must come before any other in a program with threads: it builds the
 * tables of its inflater. The initializer of this class takes that step right after it has loaded the library.
 * The Java virtual machine runs the initializer of a class once, in one thread, and makes every other thread
 * that needs the class wait until it is done, and no native function can be reached but through this class.
 * So no thread calls the library before the step is taken.
 *
 * <p>The initializer never throws. A library that cannot be loaded and a step that fails are kept and
 * reported by {@link #prepare()} on every call, as an error a caller can catch.
 */
final class NativeLibrary {
    /** The result code of a call that succeeded, which the library names {@code TWDIW_SUCCESS}. */
    static final int SUCCESS = 0;

    /**
     * The flag that accepts a presentation made for any audience, which the library names
     * {@code TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK}.
     */
    static final int SKIP_AUDIENCE_CHECK = 1;

    /**
     * The flag that accepts a presentation with any nonce, which the library names
     * {@code TWDIW_SIMPLE_SKIP_NONCE_CHECK}.
     */
    static final int SKIP_NONCE_CHECK = 2;

    /** The name of the native library, without what the platform puts around it. */
    private static final String NAME = "twdiw_verify_jni";

    /** The folder of the jar that holds one folder with the native library for each platform. */
    private static final String RESOURCE_FOLDER = "native/";

    /** The size of the buffer the native library is copied out of the jar with. */
    private static final int COPY_BUFFER_SIZE = 8192;

    /** Why the native library could not be loaded, or null when it was. */
    private static final Throwable LOAD_FAILURE;

    /** Whether the native library was loaded from inside the jar and not from {@code java.library.path}. */
    private static final boolean IS_BUNDLED;

    /** The result code of the one-time initialization of the library, once the library was loaded. */
    private static final int INITIALIZED;

    static {
        Throwable failure = null;
        boolean isBundled = false;
        int code = SUCCESS;

        try {
            isBundled = load();
            code = initialize();
        } catch (IOException | RuntimeException | LinkageError notLoaded) {
            failure = notLoaded;
        }

        LOAD_FAILURE = failure;
        IS_BUNDLED = isBundled;
        INITIALIZED = code;
    }

    /** This class has only static members. */
    private NativeLibrary() {
    }

    /**
     * Prepares the library for a program with more than one thread, with {@code twdiw_simple_initialize}.
     *
     * @return the result code of the library
     */
    private static native int initialize();

    /**
     * Gets the version of the library, with {@code twdiw_simple_get_version}.
     *
     * @return the version, such as {@code 0.1.0}
     */
    private static native String version();

    /**
     * Verifies a credential, with {@code twdiw_simple_credential_verify}. The buffers of the call are
     * allocated and released by the native side, with the sizes the library asks for.
     *
     * @param text the credential as UTF-8 bytes, which is copied before the library reads it
     * @param now the current time in seconds since the Unix epoch
     * @param clockSkew the clock skew in seconds, as the 32 bits of an unsigned number
     * @param code an array of one element that receives the result code of the library
     * @return the document the library wrote, or null when it wrote none
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     */
    static native byte[] credentialVerify(byte[] text, long now, int clockSkew, int[] code);

    /**
     * Verifies a presentation, with {@code twdiw_simple_presentation_verify}. The buffers of the call are
     * allocated and released by the native side, with the sizes the library asks for.
     *
     * @param text the presentation as UTF-8 bytes, which is copied before the library reads it
     * @param audience the expected audience as UTF-8 bytes, or null when it is not given
     * @param nonce the expected nonce as UTF-8 bytes, or null when it is not given
     * @param flags the flags that skip a check, added together
     * @param now the current time in seconds since the Unix epoch
     * @param clockSkew the clock skew in seconds, as the 32 bits of an unsigned number
     * @param code an array of one element that receives the result code of the library
     * @return the document the library wrote, or null when it wrote none
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     */
    static native byte[] presentationVerify(
        byte[] text, byte[] audience, byte[] nonce, int flags, long now, int clockSkew, int[] code);

    /**
     * Checks a status entry against a status list, with {@code twdiw_simple_status_list_check}. The buffers of
     * the call are allocated and released by the native side, with the sizes the library asks for.
     *
     * @param list the status list as it was downloaded, as UTF-8 bytes
     * @param key the JSON text of one key or of a key set, as UTF-8 bytes
     * @param keyId the key id of the key in a key set as UTF-8 bytes, or null to take the one the list names
     * @param statusList the address of the list, from the status entry, as UTF-8 bytes
     * @param statusIndex the index of the status entry, as UTF-8 bytes
     * @param statusPurpose the purpose of the status entry, as UTF-8 bytes
     * @param now the current time in seconds since the Unix epoch
     * @param clockSkew the clock skew in seconds, as the 32 bits of an unsigned number
     * @param code an array of one element that receives the result code of the library
     * @return the document the library wrote, or null when it wrote none
     * @throws OutOfMemoryError when there is no memory for the buffers of the call
     */
    static native byte[] statusListCheck(
        byte[] list,
        byte[] key,
        byte[] keyId,
        byte[] statusList,
        byte[] statusIndex,
        byte[] statusPurpose,
        long now,
        int clockSkew,
        int[] code);

    /**
     * Checks that the library can be called: that it was loaded and that its one-time initialization
     * succeeded.
     *
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     * @throws TwdiwInternalException when the initialization of the library failed, which means its inflater
     *     does not work on the platform. The failure is kept, and the library is then never asked anything.
     */
    static void prepare() {
        requireLoaded();

        if (INITIALIZED != SUCCESS) {
            throw new TwdiwInternalException(INITIALIZED);
        }
    }

    /**
     * Gets the version of the library. It needs no initialization.
     *
     * @return the version, such as {@code 0.1.0}
     * @throws UnsatisfiedLinkError when the native library could not be loaded
     */
    static String libraryVersion() {
        requireLoaded();

        return version();
    }

    /**
     * Tells where the native library was loaded from.
     *
     * @return true when it was loaded from inside the jar, false when it was found on
     *     {@code java.library.path} or was not loaded
     */
    static boolean isBundled() {
        return IS_BUNDLED;
    }

    /**
     * Gets the name of the folder of the jar that holds the native library of the platform the program runs
     * on, from the {@code os.name} and {@code os.arch} properties.
     *
     * @return the name of the platform, such as {@code linux-amd64}
     * @throws UnsatisfiedLinkError when the platform is not one a jar can hold a native library for
     */
    static String platform() {
        return platform(System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
    }

    /**
     * Gets the name of the folder of the jar that holds the native library of a platform: the operating
     * system, a hyphen and the architecture, such as {@code linux-amd64}.
     *
     * <p>The operating system is {@code linux}, {@code macos} or {@code windows}, whatever its version is, so
     * a jar is not tied to one version of an operating system. The architecture is {@code amd64}, which
     * {@code x86_64} also names, or {@code aarch64}, which {@code arm64} also names. Uppercase and lowercase
     * are the same. The script that builds the native library names the folder the same way.
     *
     * @param osName the operating system, as the {@code os.name} property gives it
     * @param osArch the architecture, as the {@code os.arch} property gives it
     * @return the name of the platform
     * @throws UnsatisfiedLinkError when the operating system or the architecture is not one of those, with a
     *     message that names both
     */
    static String platform(String osName, String osArch) {
        String system = osName.toLowerCase(Locale.ROOT);
        String architecture = osArch.toLowerCase(Locale.ROOT);

        if (system.startsWith("linux")) {
            system = "linux";
        } else if (system.startsWith("mac") || system.startsWith("darwin")) {
            system = "macos";
        } else if (system.startsWith("windows")) {
            system = "windows";
        } else {
            throw unsupportedPlatform(osName, osArch);
        }

        if (architecture.equals("amd64") || architecture.equals("x86_64")) {
            architecture = "amd64";
        } else if (architecture.equals("aarch64") || architecture.equals("arm64")) {
            architecture = "aarch64";
        } else {
            throw unsupportedPlatform(osName, osArch);
        }

        return system + "-" + architecture;
    }

    /**
     * Makes the error of a platform a jar holds no native library for.
     *
     * @param osName the operating system, as the {@code os.name} property gives it
     * @param osArch the architecture, as the {@code os.arch} property gives it
     * @return the error, which names both and says what to do
     */
    private static UnsatisfiedLinkError unsupportedPlatform(String osName, String osArch) {
        return new UnsatisfiedLinkError(
            "A jar holds no native library for the operating system \"" + osName + "\" and the architecture \""
                + osArch + "\". The operating systems it can hold one for are Linux, macOS and Windows, and the"
                + " architectures are amd64 and aarch64. Build " + NAME + " for this platform and put its folder"
                + " on java.library.path.");
    }

    /**
     * Throws the error of a native library that could not be loaded.
     *
     * @throws UnsatisfiedLinkError when the native library could not be loaded, with the reason as its cause
     */
    private static void requireLoaded() {
        if (LOAD_FAILURE != null) {
            UnsatisfiedLinkError error = new UnsatisfiedLinkError(
                "The native library " + NAME + " could not be loaded. It was looked for on java.library.path and"
                    + " inside the jar, for the operating system \"" + System.getProperty("os.name", "")
                    + "\" and the architecture \"" + System.getProperty("os.arch", "") + "\".");

            error.initCause(LOAD_FAILURE);

            throw error;
        }
    }

    /**
     * Loads the native library from {@code java.library.path}, or from inside the jar when it is not there.
     *
     * @return true when the library was loaded from inside the jar
     * @throws IOException when the library cannot be copied out of the jar
     * @throws UnsatisfiedLinkError when the library is in neither place or cannot be loaded
     */
    private static boolean load() throws IOException {
        try {
            System.loadLibrary(NAME);

            return false;
        } catch (UnsatisfiedLinkError notOnThePath) {
            String resource = RESOURCE_FOLDER + platform() + "/" + System.mapLibraryName(NAME);

            try (InputStream bundled = NativeLibrary.class.getResourceAsStream(resource)) {
                if (bundled == null) {
                    throw notOnThePath;
                }

                loadFrom(bundled);
            }

            return true;
        }
    }

    /**
     * Copies the native library to a temporary file and loads it from there.
     *
     * <p>The file is created under a name no other file has, with permissions that let only its owner read or
     * write it where the file system knows such permissions, so no other user can put another library in its
     * place before it is loaded. It is removed once the library is loaded, or when the program ends on a
     * platform that does not remove a file that is in use.
     *
     * @param bundled the native library, as the jar holds it
     * @throws IOException when the file cannot be created or written
     * @throws UnsatisfiedLinkError when the library cannot be loaded
     */
    private static void loadFrom(InputStream bundled) throws IOException {
        Path file = createTemporaryFile();

        try {
            try (OutputStream output = Files.newOutputStream(file, StandardOpenOption.WRITE)) {
                byte[] buffer = new byte[COPY_BUFFER_SIZE];
                int count = bundled.read(buffer);

                while (count >= 0) {
                    output.write(buffer, 0, count);
                    count = bundled.read(buffer);
                }
            }

            System.load(file.toAbsolutePath().toString());
        } finally {
            try {
                Files.delete(file);
            } catch (IOException inUse) {
                file.toFile().deleteOnExit();
            }
        }
    }

    /**
     * Creates the temporary file the native library is copied to.
     *
     * @return the file, which is new and empty
     * @throws IOException when the file cannot be created
     */
    private static Path createTemporaryFile() throws IOException {
        String suffix = "-" + System.mapLibraryName(NAME);

        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return Files.createTempFile(
                "twdiw-verify-",
                suffix,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        }

        return Files.createTempFile("twdiw-verify-", suffix);
    }
}
