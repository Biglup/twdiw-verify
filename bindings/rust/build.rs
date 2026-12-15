// \file build.rs
//
// \author angel.castillo
//
// Copyright 2026 Biglup Labs
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Compiles the C library into the crate.
//!
//! The library is built from its C sources and the two vendored libraries, not from a prebuilt
//! archive, so that using the crate needs a C compiler and nothing else: no CMake and no library
//! installed beforehand. The sources, the folders and the options are the ones
//! lib/CMakeLists.txt gives.
//!
//! The C sources are not kept in the folder of the crate. In a checkout of the repository they
//! are compiled in place, from the lib folder at its root. A packaged crate carries a copy of
//! them in its vendor folder, which vendor-sources.sh fills, and that copy is used whenever it
//! is there.
//!
//! cargo runs this script again when the folder it compiled from changes or goes away. It is
//! not told to watch for a vendor folder that is not there yet: cargo takes a path that does
//! not exist for one that always changed, and would compile the C sources on every build.
//! vendor-sources.sh therefore marks this file as changed when it makes the folder, which
//! cargo does see.

use std::env;
use std::path::{Path, PathBuf};

/// The C sources of the library, from the folder `find_root` gives.
const LIBRARY_SOURCES: [&str; 15] = [
    "lib/src/error.c",
    "lib/src/verify.c",
    "lib/src/crypto/es256.c",
    "lib/src/crypto/sha256.c",
    "lib/src/did/did_key.c",
    "lib/src/encoding/base58.c",
    "lib/src/encoding/base64.c",
    "lib/src/encoding/base64url.c",
    "lib/src/encoding/gzip.c",
    "lib/src/jose/jwk.c",
    "lib/src/jose/jws.c",
    "lib/src/json/json.c",
    "lib/src/sdjwt/sd_jwt.c",
    "lib/src/simple/simple.c",
    "lib/src/status/status_list.c",
];

/// The C sources of HACL* and of puff, which are vendored and compiled without warnings.
const VENDORED_SOURCES: [&str; 3] = [
    "lib/external/hacl/Hacl_Hash_SHA2.c",
    "lib/external/hacl/Hacl_P256.c",
    "lib/external/puff/puff.c",
];

/// The folder the headers of the library are included from.
const LIBRARY_INCLUDE_FOLDER: &str = "lib/include";

/// The folders the headers of HACL* and of puff are included from.
const VENDORED_INCLUDE_FOLDERS: [&str; 4] = [
    "lib/external/hacl",
    "lib/external/hacl/karamel/include",
    "lib/external/hacl/karamel/krmllib/dist/minimal",
    "lib/external/puff",
];

/// The folders whose files the compiled library depends on.
const WATCHED_FOLDERS: [&str; 3] = ["lib/include", "lib/src", "lib/external"];

/// The macro the sources are compiled with. HACL* needs the declarations it asks for.
const DEFINITION: &str = "_DEFAULT_SOURCE";

/// The C standard of the sources for every compiler but MSVC, which has no such option: C99
/// without extensions, as the CMake build of the library asks for.
const C_STANDARD: &str = "c99";

/// Finds the folder that holds the C sources.
///
/// A packaged crate carries them in its vendor folder. A checkout of the repository has them
/// two folders up, at its root. The copy is preferred, and a warning says so when both are
/// there, because the copy may be older than the sources of the checkout.
fn find_root(crate_folder: &Path) -> PathBuf {
    let vendor_folder = crate_folder.join("vendor");
    let checkout_folder = crate_folder.join("../..");
    let vendored = vendor_folder.join(LIBRARY_INCLUDE_FOLDER).is_dir();
    let checked_out = checkout_folder.join(LIBRARY_INCLUDE_FOLDER).is_dir();

    if vendored && checked_out {
        println!(
            "cargo:warning=The C sources are compiled from the copy in {}, not from the lib folder of the \
             repository. Remove the vendor folder to compile the sources of the checkout.",
            vendor_folder.display()
        );
    }

    if vendored {
        return vendor_folder;
    }

    assert!(
        checked_out,
        "The C sources of twdiw-verify were found neither in {} nor in {}.",
        vendor_folder.display(),
        checkout_folder.display()
    );

    checkout_folder
}

/// Starts the description of a compilation with what the library and the vendored sources
/// have in common.
fn new_build(root: &Path) -> cc::Build {
    let mut build = cc::Build::new();

    build.define(DEFINITION, None);

    for folder in VENDORED_INCLUDE_FOLDERS {
        build.include(root.join(folder));
    }

    if !build.get_compiler().is_like_msvc() {
        build.std(C_STANDARD);
    }

    build
}

/// Tells cargo when to run the script again: when the script changes, when a file the library
/// was compiled from changes, and when the vendor folder changes or is removed.
///
/// The vendor folder is watched as a whole while it is there, so that a copy that is filled
/// in or removed later is compiled, or no longer compiled, by the next build.
fn watch(crate_folder: &Path, root: &Path) {
    let vendor_folder = crate_folder.join("vendor");

    println!("cargo:rerun-if-changed=build.rs");

    if vendor_folder.exists() {
        println!("cargo:rerun-if-changed={}", vendor_folder.display());
    }

    for folder in WATCHED_FOLDERS {
        println!("cargo:rerun-if-changed={}", root.join(folder).display());
    }
}

/// Compiles the sources into one static library and tells cargo to link it and when to
/// compile it again.
fn main() {
    let crate_folder =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let root = find_root(&crate_folder);
    let mut vendored = new_build(&root);
    let mut library = new_build(&root);

    vendored.warnings(false);
    vendored.files(VENDORED_SOURCES.iter().map(|source| root.join(source)));

    library.include(root.join(LIBRARY_INCLUDE_FOLDER));
    library.files(LIBRARY_SOURCES.iter().map(|source| root.join(source)));

    for object in vendored.compile_intermediates() {
        library.object(object);
    }

    library.compile("twdiw-verify");

    watch(&crate_folder, &root);
}
