# twdiw-verify for Java

Java binding of [twdiw-verify](../../README.en.md), the C library for verifying Taiwan Digital Identity Wallet
(數位憑證皮夾) credentials. It carries the C library compiled in as a native library, so a credential that is
accepted from C is accepted here, and one that is refused is refused with the same result code. It is used
the same way from Kotlin.

- One jar, `io.biglup:twdiw-verify`, with no dependency at run time. Its test dependencies are JUnit 5, Gson
  and Jackson.
- The C sources are compiled when the jar is built. That needs a JDK, Maven and a C compiler, and nothing
  else: no CMake and no library installed beforehand.
- The native library is reached through the Java Native Interface, so the binding runs on Java 11 and newer.
- Offline. The binding never opens a connection: status lists and keys are downloaded by the caller.
- A check that fails is a result, never an exception.
- The functions can be called from several threads at once, and the options and the results can be shared
  between threads.
- All C code of the binding is in one small file, the one that calls the C library.

## Requirements

A JDK of version 11 or newer, Maven, bash and a C compiler that is found as `cc`, such as gcc or clang. On
Windows the build runs in the Git for Windows shell and uses the MinGW-w64 `gcc`. Maven 3.9.16 is what the
build was run with. A Java runtime alone is not enough to build: the header `jni.h` comes with the JDK.
Running needs Java 11 or newer and nothing else.

The versions the tests are meant for are Java 11 and Java 25, on x86-64 Linux, and Java 25 also on arm64
Linux, arm64 and x86-64 macOS and x86-64 Windows. See [Tests](#tests) for what was run, and
[Platforms](#platforms) for what a jar covers.

## Installing

The jar is on Maven Central, signed, with its sources and its documentation:

```xml
<dependency>
  <groupId>io.biglup</groupId>
  <artifactId>twdiw-verify</artifactId>
  <version>0.1.0</version>
</dependency>
```

With Gradle: `implementation("io.biglup:twdiw-verify:0.1.0")`.

The published jar carries the native library of Linux on x86-64 and on arm64 (glibc 2.17 or newer), macOS on
arm64 and on x86-64 (macOS 11 or newer) and Windows on x86-64, and picks the one of the platform it runs on.
It was checked on each of the five before it was published. [RELEASING.md](../../RELEASING.md) describes how
a release is made.

## Building from a checkout

To try a change, the jar is built from a checkout of the repository, or from a source bundle made from one. A
normal build publishes nothing: the deploy plugin is switched off, no Maven build uploads anything, and the
profile that signs the jars and bundles them for Maven Central is used by the release workflow only.

```bash
cd bindings/java
mvn verify
```

Maven downloads its plugins and the test dependencies, compiles the Java sources, compiles the C sources in
[lib](../../lib) where they are, runs the tests and writes `target/twdiw-verify-0.1.0.jar`. `mvn install` also
copies the jar to the local Maven repository of the machine, from where another build on that machine takes
it:

```xml
<dependency>
  <groupId>io.biglup</groupId>
  <artifactId>twdiw-verify</artifactId>
  <version>0.1.0</version>
</dependency>
```

The version is the one of the [VERSION](../../VERSION) file of the repository, which a test compares with the
version in `pom.xml` and with the version the C library gives.

Maven in this folder reads its settings from [.mvn/settings.xml](.mvn/settings.xml), which
[.mvn/maven.config](.mvn/maven.config) passes as both the user and the global settings file. It sends every
request to Maven Central and leaves out personal and machine-wide settings, so a mirror or a repository set
there is not used. To use a mirror deliberately, pass your own settings file: `mvn -s my-settings.xml verify`.
This needs Maven 3.9 or newer, which reads the paths in `.mvn/maven.config`.

### How the native library is built

After the Java sources are compiled, Maven runs [build-native.sh](build-native.sh). The script compiles the
C sources of the library, the two vendored libraries and the shim in
[src/main/c/twdiw_verify_jni.c](src/main/c/twdiw_verify_jni.c) into one shared library, with the sources and
the options [lib/CMakeLists.txt](../../lib/CMakeLists.txt) gives: C99 without extensions and `-O2`. A script
that calls the compiler was chosen over CMake because it needs nothing but the compiler, which is what the
other bindings need as well. The shim is compiled with the warnings of the library, and a warning is an
error. The Java compiler writes the header of the native methods, and the shim includes it, so a native
method and its C function cannot drift apart without the build failing.

`CC` chooses the compiler, `CFLAGS` replaces `-O2` and `LDFLAGS` is added to the link. When the compiler is
not found the script stops and says so. On Linux the sources are compiled with `-fstack-protector-strong` and
the library is linked with `-Wl,-z,relro,-z,now`.

The shared library is written to `target/native`, and a copy goes into the jar, in a folder named for the
platform it was built on, such as `io/biglup/twdiw/verify/native/linux-amd64`, see [Platforms](#platforms).

The jar is reproducible: its entries carry the time `project.build.outputTimestamp` sets in `pom.xml`, and the
native library holds no time and no path of the build. Building the same sources twice with the same JDK and
the same C compiler gave the same jar, byte for byte, see [Tests](#tests).

### How the native library is found

When the binding is first used it looks for the native library in two places, in this order:

1. On `java.library.path`, under the name `twdiw_verify_jni`, which is `libtwdiw_verify_jni.so` on Linux. A
   service that installs the library itself starts Java with `-Djava.library.path=<folder>`.
2. Inside the jar, in the folder of the platform the program runs on. The library is copied to a temporary
   file in `java.io.tmpdir` that only its owner can read and write, loaded from there, and the file is removed
   right away where the platform lets a file in use be removed, and when the program ends elsewhere. A
   temporary folder that is mounted without permission to execute cannot be used for this: set
   `java.io.tmpdir` to another folder, or use `java.library.path`.

When the library is in neither place, every call throws an `UnsatisfiedLinkError` that names the operating
system and the architecture, with the reason as its cause.

**Class loaders.** The Java virtual machine loads a native library file for one class loader only. When the
binding is loaded by several class loaders, as in an application server that gives each application its own
copy of the jar, the library inside the jar works for each of them: every class loader copies it to a
temporary file of its own and loads that. A library that is only on `java.library.path` is one file, so the
first class loader loads it and every call through a second one throws an `UnsatisfiedLinkError` whose cause
says `already loaded in another classloader`. A program that relies on `java.library.path` loads the binding
once, from a class loader that is a parent of all that use it.

From Java 24 on, the Java virtual machine prints a warning the first time a native library is loaded, unless
it was started with `--enable-native-access=ALL-UNNAMED`, or with
`--enable-native-access=io.biglup.twdiw.verify` when the jar is on the module path. The binding works either
way. Java versions before 22 do not know the option.

### Source bundle

A source bundle carries a copy of the C sources, of the shared test data and of the `VERSION` file in a
`vendor` folder, so it builds and is tested on a machine that does not have the repository.
[bundle-sources.sh](bundle-sources.sh) makes it from the files git tracks, so a file has to be added to git
before it is bundled, and `pom.xml` uses the `vendor` folder whenever it is there.

```bash
./bundle-sources.sh
tar -xzf target/twdiw-verify-java-0.1.0-sources.tar.gz -C /somewhere/else
cd /somewhere/else/twdiw-verify-java-0.1.0
mvn verify
```

The script leaves no `vendor` folder in the checkout, which goes on compiling the sources in `lib`.

## Usage

Everything is in the package `io.biglup.twdiw.verify`, and the three operations are static methods of
`TwdiwVerify`. Every method is synchronous. The first call loads and prepares the C library, see
[Threads](#threads).

Every text a method takes, which is the credential, the presentation, the status list, the key, the audience,
the nonce, the key id and the members of a status entry, is a `String` or a `byte[]` of its UTF-8 encoding,
see [Time and text](#time-and-text). The time, the clock skew, the input limit and what a presentation is
checked against are set in the options of the call, which are made with a builder and cannot be changed
afterwards.

Each example below is complete and runs as written from the root of the repository, with the jar on the
class path. Its inputs are samples of the [shared test data](../../testdata/README.md), and its `now` is a
time those samples are valid at. A service sets the current time instead, or leaves `now` out.

### A credential

```java
import io.biglup.twdiw.verify.Claim;
import io.biglup.twdiw.verify.CredentialOptions;
import io.biglup.twdiw.verify.CredentialResult;
import io.biglup.twdiw.verify.TwdiwVerify;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;

public final class VerifyCredential {
    public static void main(String[] arguments) throws IOException {
        String credentialText = Files.readString(Paths.get("testdata/inputs/credential.txt")).strip();
        CredentialOptions options = CredentialOptions.builder().now(1781000000L).build();
        CredentialResult result = TwdiwVerify.verifyCredential(credentialText, options);

        result.credential().ifPresentOrElse(
            credential -> {
                System.out.println(credential.issuer() + " " + credential.types() + " " + credential.expiresAt());

                for (Claim claim : credential.claims()) {
                    System.out.println(claim.name() + " " + claim.rawValue());
                }
            },
            () -> System.out.println(result.errorName() + " " + result.message()));
    }
}
```

### A presentation

The audience is the `client_id` of the request the verifier sent to the wallet, and the nonce is the `nonce`
of that request, new for every request. Both are set in the options.

```java
import io.biglup.twdiw.verify.Credential;
import io.biglup.twdiw.verify.PresentationOptions;
import io.biglup.twdiw.verify.PresentationResult;
import io.biglup.twdiw.verify.TwdiwVerify;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;

public final class VerifyPresentation {
    public static void main(String[] arguments) throws IOException {
        String presentationText = Files.readString(Paths.get("testdata/inputs/presentation.txt")).strip();
        PresentationOptions options = PresentationOptions.builder()
            .audience("https://verifier.example/api/oidvp/response")
            .nonce("n-0S6_WzA2Mj")
            .now(1781000000L)
            .build();
        PresentationResult result = TwdiwVerify.verifyPresentation(presentationText, options);

        result.presentation().ifPresentOrElse(
            presentation -> {
                for (Credential credential : presentation.credentials()) {
                    System.out.println(credential.issuer() + " " + credential.claims().size());
                }
            },
            () -> System.out.println(result.errorName() + " " + result.message()));
    }
}
```

`skipAudienceCheck(true)` and `skipNonceCheck(true)` accept a presentation made for any audience or with any
nonce, and the audience or the nonce may then be left out. Without the audience check a presentation made for
one verifier is accepted by another, and without the nonce check a presentation that was seen once is
accepted again until it expires. Skipping a check has to be a deliberate choice. Options that set no audience
or no nonce while its check is not skipped are misuse, and `build()` throws an `IllegalArgumentException`. An
audience or a nonce that is set but empty while its check is on is not refused by the builder: it reaches the
library, which refuses the presentation with a result of `TWDIW_ERROR_INVALID_ARGUMENT`.

### A status list

This is the offline half of the revocation and suspension check. The caller downloads the list from the
address a status entry of a verified credential names, obtains the key the list is signed with, and asks for
one entry at a time.

```java
import io.biglup.twdiw.verify.CredentialOptions;
import io.biglup.twdiw.verify.CredentialResult;
import io.biglup.twdiw.verify.StatusEntry;
import io.biglup.twdiw.verify.StatusListOptions;
import io.biglup.twdiw.verify.StatusListResult;
import io.biglup.twdiw.verify.TwdiwVerify;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

public final class CheckStatusLists {
    public static void main(String[] arguments) throws IOException {
        String credentialText = Files.readString(Paths.get("testdata/inputs/credential.txt")).strip();
        String trustedKeySet = Files.readString(Paths.get("testdata/inputs/status-keys.json")).strip();
        Map<String, String> downloadedStatusLists = Map.of(
            "https://issuer.example/api/status-list/ExampleMemberCredential/r0",
            Files.readString(Paths.get("testdata/inputs/status-list-revocation.json")).strip(),
            "https://issuer.example/api/status-list/ExampleMemberCredential/s0",
            Files.readString(Paths.get("testdata/inputs/status-list-suspension.txt")).strip());
        CredentialResult result = TwdiwVerify.verifyCredential(
            credentialText, CredentialOptions.builder().now(1781000000L).build());

        result.credential().ifPresent(credential -> {
            for (StatusEntry entry : credential.status()) {
                String statusList = downloadedStatusLists.get(entry.list());

                if (statusList == null) {
                    System.out.println("Not accepted: the list of " + entry.purpose() + " was not downloaded.");
                    continue;
                }

                StatusListResult status = TwdiwVerify.checkStatusList(
                    statusList,
                    trustedKeySet,
                    entry.list(),
                    entry.index(),
                    entry.purpose(),
                    StatusListOptions.builder().now(1781000000L).build());

                if (status.set()) {
                    System.out.println(
                        "Not accepted: " + entry.purpose() + " is set or could not be checked ("
                            + status.errorName() + ").");
                } else {
                    System.out.println("The " + entry.purpose() + " bit is not set.");
                }
            }
        });
    }
}
```

`set()` is false only when the check succeeded and the bit of the entry is 0. On every failure it is true, so
a caller that reads `set()` alone fails closed. The key is the JSON text of one JSON Web Key or of a JSON Web
Key Set. With a set, `keyId` of the options chooses the key, and when it is left out the key id the status
list names is used.

`checkStatusList` takes its five texts all as `String`, all as `byte[]`, or the list and the key as `byte[]`
and the three members of the status entry as `String`, which is what a caller has who downloaded the first
two and read the others from a verified credential. For any other mix, encode the strings with
`getBytes(StandardCharsets.UTF_8)`.

`TwdiwVerify.version()` gives the version of the C library the jar was built from, which is also the version
of the jar.

### From Kotlin

Kotlin calls the same classes and needs no artifact of its own. This snippet was not compiled: no Kotlin
compiler is part of the build.

```kotlin
import io.biglup.twdiw.verify.CredentialOptions
import io.biglup.twdiw.verify.TwdiwVerify
import java.io.File

fun main() {
    val credentialText = File("testdata/inputs/credential.txt").readText().trim()
    val options = CredentialOptions.builder().now(1781000000L).build()
    val result = TwdiwVerify.verifyCredential(credentialText, options)
    val credential = result.credential().orElse(null)

    if (credential == null) {
        println("${result.errorName()} ${result.message()}")
    } else {
        println("${credential.issuer()} ${credential.types()} ${credential.expiresAt()}")
        credential.claims().forEach { claim -> println("${claim.name()} ${claim.rawValue()}") }
    }
}
```

## Results

A result is read through its methods and cannot be changed. Every result is a `VerificationResult` and has
`valid()`, `errorName()`, `errorCode()`, `message()`, `json()` and `jsonText()`:

| Method | Meaning |
|--------|---------|
| `valid()` | True only when the result code is `TWDIW_SUCCESS`. |
| `errorName()` | The name of the result code, such as `TWDIW_ERROR_INVALID_SIGNATURE`. It does not change between versions, so it can be compared. |
| `errorCode()` | The result code as an `int`. |
| `message()` | A sentence for people. It may be reworded. |
| `json()` | The JSON document exactly as the C library wrote it, as a `byte[]`. Every binding gives the same document for the same input, byte for byte. Each call gives a copy, so changing the array does not change the result. `jsonText()` is the same document as a `String`. |

Next to those, a `CredentialResult` has `credential()`, a `PresentationResult` has `presentation()` and a
`StatusListResult` has `set()`. `credential()` and `presentation()` give an empty `Optional` when `valid()` is
false: nothing from a text the library refused is handed out. When `valid()` is true they hold what the text
says:

- A `Credential` has `issuer()`, `subject()`, `id()`, `notBefore()`, `expiresAt()`, `types()`, `schema()`,
  `status()`, `holderPublicKey()` and `claims()`. `schema()` is an `Optional`, empty when the credential names
  no schema, and `status()` is a list of `StatusEntry`, each with `list()`, `index()` and `purpose()`.
- A `Presentation` has `holder()`, `audience()`, `nonce()`, `id()`, `notBefore()`, `expiresAt()`,
  `holderPublicKey()` and `credentials()`, a list of credentials with the methods above.

**Holder.** `holder()` is the `sub` the issuer signed into the credentials. Every credential of a presentation
must have the same one, byte for byte: a presentation whose credentials name the holder by two different
identifiers is refused with `TWDIW_ERROR_HOLDER_MISMATCH`. One key can be written as more than one `did:key`,
so to recognize the same holder across presentations, for a limit per person or to find a repeat, compare
`holderPublicKey()`, which is the stable identity of the holder key. A presentation in which two credentials
have the same issuer-signed header and payload is refused with `TWDIW_ERROR_DECODING`, whatever their
disclosures or the encoding of their signature.

No method returns null, and no list can be changed. Two results are equal only when they are the same object:
`equals` and `hashCode` of a result go by identity and are final. The other classes do not override them.

**Logging.** A result is safe to print, to log and to serialize. What it gives through `json()`,
`jsonText()`, `credential()` and `presentation()` is not.

In Java, data leaves an object through its text, through its bean properties and public fields, which
serializers and logging libraries read, and through its private fields, which serializers that go by fields
and object dumpers read by reflection. A result is made so that none of the three leads to what a credential
discloses. What is guaranteed for a result, and tested for each of the three kinds:

- **Text.** `toString()` gives the name of the class, `valid()`, `errorName()` and `errorCode()`, such as
  `CredentialResult[valid=false, errorName=TWDIW_ERROR_INVALID_SIGNATURE, errorCode=6]`, and never the document,
  a claim, an identifier of an issuer or of a holder, or a key. The method is final. String concatenation,
  `String.valueOf`, `String.format` with `%s`, `Objects.toString`, `MessageFormat` and a logging call with a
  result as its argument all write that text.
- **Bean properties and public fields.** A result has no public field, and its accessors are not named
  `get...` or `is...`, so a serializer or a logging library that goes by the bean properties of an object
  finds nothing to write. Jackson with its default settings refuses a result for that reason, with an
  `InvalidDefinitionException`, and writes `{}` when `FAIL_ON_EMPTY_BEANS` is switched off.
- **Fields.** The instance fields of a result are the validity, the name of the result code, the result code
  and the message, and for a status list whether the bit is set. The document and the verified data are not
  fields of a result, and no field of a result leads to them: they are kept in one static table with weak
  keys, a `WeakHashMap` keyed by the result, which lets go of them when the result is collected. Code that
  walks every instance field from a result, public or not, reaches the values above and nothing else. Gson
  with its default settings, and Jackson when it is set to write fields, write
  `{"valid":true,"errorName":"TWDIW_SUCCESS","errorCode":0,"message":"Successful operation."}`, with `set` as
  well for a status list, which is not the document of the library.
- **No Java serialization.** The classes are not `Serializable`, and an `ObjectOutputStream` refuses a result.
- **In every nesting.** All of this holds however a result is reached: as a value, in a public or a private
  field of another object, whether the field is declared as a result or as an `Object`, in a bean, in a
  generic class, in an array, a list, a map as a value or as a key, an `Optional`, or captured by a function.

What is not guaranteed:

- **Static state.** The table is a static field. A tool that follows the static fields of the classes it
  meets, which printers, loggers and serializers do not do unless they are set to, reaches the table, and
  with it what every result that is still alive discloses. A test shows that.
- **Methods.** Code that calls the methods of the objects it is given, as a dumper that invokes everything
  would, gets what `json()`, `jsonText()`, `credential()` and `presentation()` give.
- `Credential`, `Presentation`, `Claim` and the other classes a valid result holds do not override
  `toString`, so printing one gives the name of its class and a number, and nothing it discloses. They are
  what the caller asked for all the same: printing what their methods return, or handing one to a tool that
  reads fields, writes what the credential discloses. `json()` and `jsonText()` are the whole document, and
  logging them logs what the credential discloses. Only results are safe to log.
- A debugger and a heap dump show what a result discloses.

Gson 2.15.0 and Jackson 2.21.10 are the serializers that were tested. No test uses a logging library such as
SLF4J, Logback or Log4j: the binding has no dependency on them, and they write the text of an argument.

**Claims.** `claims()` keeps the order of the disclosures in the credential. Each `Claim` has `name()`,
`value()` and `rawValue()`. `rawValue()` is the JSON text of the value as the issuer wrote it, but for the
white space outside its strings. `value()` is that text read into a `ClaimValue`, which says what it is with
`kind()`: `NULL`, `BOOLEAN`, `INTEGER`, `FLOAT`, `STRING`, `ARRAY` or `OBJECT`. Its content is read with
`asBoolean()`, `asLong()`, `asDouble()`, `asString()`, `asArray()` and `asObject()`, each of which gives an
empty answer for a value of another kind. An object keeps its members in order as a list of
`ClaimValue.Member`, each a name and a value, so a member name that is repeated stays repeated. A number is
not always kept exactly: a whole number that fits in a `long` is an `INTEGER`, and every other number is a
`FLOAT`, a `double` that loses digits or becomes infinite outside its range. Read `rawValue()` when the value
is needed exactly.

`ClaimValue` is one class with a kind, and the results are classes with methods, because the binding runs on
Java 11, which has neither sealed types nor records.

**Exceptions.** A method throws for misuse and when memory runs out, and never for a credential, a
presentation or a status list that is refused:

| Exception | When |
|-----------|------|
| `NullPointerException` | An argument is null. The message is the name of the argument. |
| `IllegalArgumentException` | A text is longer than the [input limit](#input-limit), a `String` holds a surrogate without its pair, a clock skew or an input limit is out of range, or the options of a presentation name no audience or no nonce while the check is on. The ones about options are thrown by the builder, and the ones about a text of the call by the call. |
| `OutOfMemoryError` | There is no memory for the buffers of the call, see [Memory](#memory). |
| `UnsatisfiedLinkError` | The native library could not be loaded, see [How the native library is found](#how-the-native-library-is-found). |

A time cannot be out of range, because a `long` is exactly what the library takes.

**Defects.** `TwdiwInternalException` is apart from the others. It means the C library did what it never
does: its one-time initialization failed, a call wrote no document, or the document is not one the library
writes. That is a defect of the library or of the binding, not a fault of what the caller handed in, and it
is worth reporting. It is an unchecked exception and not a crash of the Java virtual machine, so a service is
not stopped by it: the call verified nothing and is to be treated as a failure. `code()` gives the result
code of the library, and the exception carries nothing from the input. A failed initialization is kept, and
every later call throws the same exception.

## Time and text

- **The time is given, not read.** `now` is the current time in seconds since the Unix epoch, as a `long`. It
  reaches the library as the full 64 bit number it is: nothing is cut off at 32 bits. Only when the options
  set no `now` is the clock of the platform read, in whole seconds rounded down. A negative time is handed to
  the library, which refuses it with `TWDIW_ERROR_INVALID_ARGUMENT`.
- **Times in a result are `long`.** `notBefore()` and `expiresAt()` are written in full by the library and
  read in full.
- **`clockSkew`** is the number of seconds the clock may differ from the clock of the issuer and of the
  wallet. The option is a `long` from 0 to 86400, which is one day, and any other value is refused by the
  builder. It is 0 when not set, which is what the wallet verifier applies.
- **Texts are compared as bytes.** A `String` is encoded as UTF-8, and the lengths the library gets are
  numbers of bytes, not of characters. Nothing is normalized: an audience in another Unicode normalization
  form is another audience.
- **A `String` must be well-formed Unicode.** A Java `String` can hold a surrogate without its pair, which
  UTF-8 does not encode. Such a string is refused with an `IllegalArgumentException` that names the argument
  and the index of the surrogate. It is never repaired: the encoder of Java would put a question mark in its
  place, and two different texts would then be the same text.
- **Bytes are handed over unchanged.** A `byte[]` reaches the library as it is. This is the way to verify a
  text exactly as it was received from the network: hand over the bytes that arrived and not a `String`
  decoded from them, because decoding replaces what is not UTF-8. Bytes that are not UTF-8 are for the
  library to refuse, with a result.
- **Arrays are copied.** The bytes of a call are copied before the library reads them, and the bytes of an
  option are copied when the options are built. An array that another thread changes during or after the
  call changes neither what is verified nor the options.

## Input limit

Each text handed to a call may have up to `maxInputLength` bytes, which is 1 MiB when not set
(`TwdiwVerify.DEFAULT_MAX_INPUT_LENGTH`, 1048576). A longer text is refused with an
`IllegalArgumentException`, which names the text and the limit and says how to change it, before anything is
allocated for it: the UTF-8 length of a `String` is counted without encoding it. The limit applies to each
text on its own: the credential, the presentation, the status list, the key, the key id, the audience, the
nonce and the members of a status entry.

```java
CredentialOptions options = CredentialOptions.builder().now(1781000000L).maxInputLength(64 * 1024).build();
```

`maxInputLength` is a number from 0 to `TwdiwVerify.LARGEST_MAX_INPUT_LENGTH`, which is 4 MiB (4194304). A
wallet credential or presentation is a few kilobytes and a status list a few tens of kilobytes, so a service
that takes texts from outside does well to lower the limit. The limit exists because of what a text costs,
see [Memory](#memory).

## Threads

The C library has one step that must come before any other in a program with threads: it builds the tables of
its inflater. The binding takes that step in the static initializer of the one class that declares the native
methods, right after that initializer has loaded the native library. The Java virtual machine runs the
initializer of a class once, in one thread, and makes every other thread that needs the class wait until it
is done, and no native method can be reached but through that class. So no thread reaches the library before
the step is taken, whichever thread makes the first call.

This holds by construction and not because a caller remembers it. No test covers it, see [Tests](#tests).

After that every method can be called from several threads at the same time. Each call has its own buffers,
and the library keeps no other state. Nothing is locked while the C library works, so the calls of several
threads run in parallel. Options and results cannot be changed and can be shared between threads. A builder
belongs to one thread.

`json()`, `jsonText()`, `credential()` and `presentation()` look the result up in the table that keeps what
it discloses, see [Results](#results). The table is shared by all results and takes a lock for the time of
one lookup, as does the creation of a result.

## What is checked and what is not

The checks are the ones of the C library, see [What is checked and what is
not](../../docs/integration.md#responsibilities). In short, for a credential: the issuer signature under the
`did:key` of the issuer, the validity period, that `sub` and `cnf.jwk` name the same key, and the digest of
every disclosure. A credential alone does not prove that its presenter holds that key: only a presentation
does. For a presentation: the holder signature, the audience, the nonce, the validity period and every
credential it carries. For a status list: its signature under the key the caller gives, its validity period,
its address and purpose, and the bit of the entry.

A valid result is not a decision to accept. These stay with the caller:

- **Issuer trust.** The issuer identifier is returned for the caller to look up. Any issuer can sign a
  credential that verifies.
- **Key trust.** The key of a status list is whatever the caller gives. A key downloaded from the address the
  list itself names proves nothing unless the caller has a reason to trust that address.
- **The network.** Nothing is downloaded. Status lists and keys are fetched by the caller, and a status entry
  is not looked up unless the caller calls `checkStatusList` for it.
- **The schema.** The schema identifier is returned and not checked.

## Memory

The buffers of a call are not on the Java heap. The shim allocates them with `malloc`, with the sizes the
library asks for, and releases them before the call returns, on every path. They are a copy of each text, the
work buffer and the buffer of the document. The last two are sized for the worst case of a text of the given
length. On a 64 bit platform that is about 94 bytes for each byte of a credential, 143 for each byte of a
presentation, and for a status list 51 for each byte of the list and 48 for each byte of the key. The
document is then copied once into a `byte[]` of its own length.

The buffers belong to the call. Nothing is shared between calls or kept for the next one, so calls that run
at the same time each hold their own buffers, and the memory a service needs outside the Java heap is the
size for one call times the number of calls it lets run at once. These are the sizes the library asks for on
x86-64 Linux, for texts that are as long as the limit allows:

| Call | At the default limit of 1 MiB | At the largest limit of 4 MiB |
|------|-------------------------------|-------------------------------|
| `verifyCredential` | 98567223 bytes, 94.0 MiB | 394265655 bytes, 376.0 MiB |
| `verifyPresentation` | 149961479 bytes, 143.0 MiB | 599800583 bytes, 572.0 MiB |
| `checkStatusList`, with a list and a key of that length | 103874727 bytes, 99.1 MiB | 415301799 bytes, 396.1 MiB |

The buffers are not cleared, so the system backs only the pages the library writes to, which for a text that
is refused early is a small part of them. The maximum heap size of Java, `-Xmx`, does not bound this memory.
A service bounds it by lowering `maxInputLength` and by limiting how many calls run at once.

When a buffer cannot be allocated the call throws an `OutOfMemoryError` and leaves nothing behind. On the
Java heap a call allocates the UTF-8 bytes of each `String` it is given, and the result: the document as a
`byte[]` and as a `String`, and the typed result, whose size is proportional to the document. All of it is
released when the result is collected.

## Platforms

A jar built from a checkout holds the native library of the one platform it was built on, and the build does
not cross compile. The jar of a release holds the libraries of five platforms, which the release workflow
builds on each and puts into one jar with the profile `natives` of `pom.xml`. The folder inside the jar is
named for the operating system and the architecture, which the build script and the binding both work out from
the `os.name` and `os.arch` properties of Java. The operating system is `linux`, `macos` or `windows`, without
its version, so a jar is not tied to one version of an operating system. The architecture is `amd64`, which
`x86_64` also names, or `aarch64`, which `arm64` also names. A jar built on x86-64 Linux has the folder
`linux-amd64` and serves x86-64 Linux and no other platform. To serve several platforms, build on each and
give each its own jar, or install the native library of each and use `java.library.path`.

For any other operating system or architecture the build script stops with a message, and the binding does
not look inside the jar: when the library is not on `java.library.path` either, the `UnsatisfiedLinkError` of
the call has a cause that names both properties and says what the folders can be named for. Of the six names,
`windows-aarch64` was never built or tested.

- **Linux on x86-64 and arm64, and macOS on arm64 and x86-64** are built and tested by the workflow, with gcc
  on Linux and Apple clang on macOS. The libraries of a release need glibc 2.17 or newer and macOS 11 or
  newer, which the release workflow checks.
- **Windows on x86-64** is built and tested by the workflow, in the Git for Windows shell with the MinGW-w64
  gcc. The library links only `KERNEL32.dll` and the Universal C Runtime, part of Windows 10 and newer, and
  exports only the functions of the shim, which `jni.h` marks for export.
- **Android.** The Java sources use nothing beyond Java 11 and the shim is plain JNI, which is why JNI was
  chosen over the newer foreign function interface. Nothing was built or run on Android, and the build makes
  no Android library. An application would compile the shim and the C sources with the NDK into
  `libtwdiw_verify_jni.so` for each of its architectures and package it the way Android packages native
  libraries, where the first of the two lookups above finds it.

## Tests

`mvn verify`, run in `bindings/java`, builds the jar and runs the tests with JUnit 5 in a Java virtual machine
started with `-Xcheck:jni`, which makes it check every use the shim makes of the native interface:

- Every case of the [shared test data](../../testdata/README.md) through the binding, comparing the bytes of
  `json()` with the expected document, once with the texts as strings and once as bytes. One of the cases has
  a status list whose compressed data ends early, which takes the inflater through its `longjmp`.
- The typed interface: the shape of the results, times beyond 32 bits and negative times, every clock skew
  up to one day, an audience and a nonce outside ASCII, bytes that are not UTF-8, strings with a surrogate
  without its pair, the value of a claim as text and as a `ClaimValue`, the input limit, null arguments,
  the copies that keep options and results from being changed, and that `toString()` of a valid result holds
  no claim, no identifier and no key.
- Logging: a valid result of each of the three kinds, held in 16 ways and written in 15, which is 720
  combinations. The ways of writing are `toString`, `String.valueOf`, string concatenation, `String.format`,
  `Objects.toString`, `StringBuilder.append`, `MessageFormat.format`, `Arrays.deepToString`, a walk by
  reflection over every instance field, public or not, Java serialization, Gson with its default settings
  and set to write everything it can, and Jackson with its default settings, with empty beans allowed and
  set to write every field. What is written is searched for the values and a name of the claims, the issuer,
  the holder, the key of the holder, the identifier of the credential and the whole document, each as text,
  as a JSON string, as hexadecimal digits, as decimal numbers and as Base64. Other tests show that the search
  finds each of them when the verified data itself is written, and in every form bytes are written in.
- The table behind the results: that a result is found by its identity, that what the table holds does not
  lead back to the result, that the entries of 2000 results are gone after the results were dropped and the
  garbage collector ran, and that 8 threads that make and read results while collections run each get their
  own data.
- The reader of the documents, on its own, with texts the library never writes: documents that lack a
  member or have one too many, a value nested deeper than the library allows, and valid documents cut at
  every character and with every character replaced. Each is read or reported as a
  `TwdiwInternalException`, and nothing else is thrown.
- Threads: 16 threads run every case 6 times at the same moment, 12096 calls of which 3552 are status list
  checks, and each document is compared.
- Memory: every case runs 250 more times after a warm-up, 32000 calls with some misuse among them, and the
  resident set size the system reports may grow by 48 MiB. Another test starts a second Java virtual machine
  with its address space limited to about 954 MiB and must get an `OutOfMemoryError` for the largest
  presentation, and a working library afterwards. Both run on Linux only, and the second is skipped where the
  virtual machine does not start within the limit or stops because an allocation of its own failed.
- The loader: that the native library is found inside the jar, for which the folder of the compiled classes
  stands, that the temporary file is removed, that the folder of the platform is named as
  [Platforms](#platforms) says for a table of `os.name` and `os.arch` values and refused for others, and that
  the version of the C library, of `pom.xml` and of the `VERSION` file are the same.

The tests of the loader and of the shared test data then run a second time, in a Java virtual machine that
finds the native library on `java.library.path`.

What that does and does not show:

- The memory test is coarse. It catches a call that keeps a buffer or the copy of a text: with the release of
  the texts, of the buffer of the document or of the work buffer taken out of the shim, the resident set grew
  by 93 MiB, 746 MiB and 3.2 GiB, and the test failed each time. It misses a leak of a few bytes for each
  call, and it cannot tell memory the Java virtual machine holds from memory the shim holds.
- The sanitizers of gcc 11 follow every allocation, and were run once, by hand, with Java 11: the native
  library built with `CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"`, the same in
  `LDFLAGS`, and the address sanitizer preloaded into the Java virtual machine with `handle_segv=0`. The
  shared test data, the typed interface, the threads and the loader ran without a report. With the leak
  detector on, the shared test data ran with no leak whose trace goes through the native library, and with
  the release of the texts taken out of the shim it reported them. The memory test and the reader of the
  documents were not run this way, and the sanitizers are not part of the workflow. valgrind was not used.
- `-Xcheck:jni` gave no warning. It checks how the shim uses the native interface, such as a call made while
  an exception is pending. It does not check what the shim does with the memory it allocates itself. A
  warning does not fail a test: the Java virtual machine prints it, and the test run keeps it in a file
  `target/surefire-reports/*.dumpstream` and says so. The workflow fails when such a file is there, and a
  mistake planted in the shim was reported that way.
- One failure path of the shim is reached by a test: a buffer that cannot be allocated. The others are not:
  a Java array that the virtual machine cannot make, and a copy of a text that cannot be allocated. They were
  written to release everything and to leave one exception pending, and were read, not run.
- The tests of logging cover the tools they name. The walk by reflection and the two serializers do not follow
  static fields and call no method of a result, which is the limit [Results](#results) states: one test
  shows that a walk that follows static fields finds what a result discloses. Run against the binding as it
  was before, with the document and the verified data in private fields, 177 of the 720 combinations wrote
  something a credential discloses. With a reference from what the table holds back to the result planted on
  purpose, the test of collection and the test of the back reference both failed.
- The test of collection asks for a collection up to 400 times and waits in between. A Java virtual machine
  that was told to ignore `System.gc()` would fail it.
- The thread test shows correct results under concurrency on one machine. It is not a proof that no race
  exists.
- No test covers the one-time initialization. That two threads never build the tables of the inflater at the
  same time is guaranteed by the Java virtual machine, see [Threads](#threads), and not by a test.
- The defects are tested through the reader of the documents, which is where a document the library never
  writes would arrive. No test makes the C library itself write none.
- The mapping of `os.name` and `os.arch` to a folder is tested as a table in Java. The build script has the
  same mapping written again in bash, and only the platform the build runs on shows that the two agree.
- Class loaders were tried once, by hand, with Java 11 and Java 25: two class loaders that each load the jar
  both worked with the library inside the jar, and with a jar without it and the library on
  `java.library.path` the second one failed as [How the native library is found](#how-the-native-library-is-found)
  says. No test of the build covers it.
- Reproducibility was checked by hand: `mvn clean verify` twice in the same folder, and once more in another
  folder, with Temurin 11.0.33 and gcc 11, gave the same jar and the same native library byte for byte. A jar
  built with another JDK or another C compiler differs. The workflow does not compare builds.
- The examples of this file are not compiled by the build.
- The workflow of the repository builds and tests the jar with Java 11 and Java 25 on x86-64 Linux with gcc,
  and with Java 25 on arm64 Linux, arm64 and x86-64 macOS and x86-64 Windows, from a checkout and from a
  source bundle unpacked away from it. The release workflow runs a small program against the jar of five
  platforms with Java 11 on each of them. Outside the workflow these were run:
  Temurin 11.0.33 and Temurin 25.0.5 with Maven 3.9.16 and gcc 11 on x86-64 Linux. See
  [Platforms](#platforms) for what was not run.
- The C sources of the library are compiled as C99 without extensions, as its CMake build compiles them, and
  gcc 11 gave no warning. The shim is compiled with the warnings of the library as errors.

## License

Apache License 2.0. See [LICENSE](LICENSE). The jar includes third-party material in compiled form, see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
