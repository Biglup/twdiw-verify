// \file lib.rs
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

//! Rust binding of twdiw-verify, the C library for verifying Taiwan Digital Identity Wallet
//! (數位憑證皮夾) credentials.
//!
//! The crate carries the C library compiled in, so a credential that is accepted from C is
//! accepted here, and one that is refused is refused with the same result code. It is
//! unofficial: not affiliated with or endorsed by the Ministry of Digital Affairs.
//!
//! - [`verify_credential`] verifies a credential.
//! - [`verify_presentation`] verifies a presentation and every credential it carries.
//! - [`check_status_list`] verifies a status list the caller downloaded and reads the bit of
//!   one status entry in it.
//!
//! Nothing is downloaded: status lists and keys are fetched by the caller, and trust in an
//! issuer or in a key stays with the caller.
//!
//! # Results and errors
//!
//! A check that fails is a result, never an error. Every result has `valid`, `error`,
//! `error_code`, `message` and `json`, the JSON document exactly as the C library wrote it.
//! What was verified is reached through [`CredentialResult::credential`] and
//! [`PresentationResult::presentation`], which give `None` whenever the result is not valid.
//! [`StatusListResult::set`] is true on every failure, so a caller that reads it alone fails
//! closed.
//!
//! A result is safe to print: its `Debug` and its `Display` write its type, the validity, the
//! name of the result code and the result code, and nothing a credential discloses. The
//! verified data types, [`Credential`], [`Presentation`], [`Claim`], [`StatusEntry`] and
//! [`Value`], do disclose what they hold when they are printed, and so does the document.
//!
//! An [`Error`] means the call was misused or there was no memory for its buffers. One variant
//! is apart from those: [`Error::Internal`] reports a defect of the C library or of the crate,
//! which no input is meant to cause. It is an error and not a panic, and it carries nothing
//! from the input.
//!
//! # Example
//!
//! The inputs are samples of the shared test data of the repository, and the time is one those
//! samples are valid at. A service leaves `now` out, or sets the current time.
//!
//! ```
//! use twdiw_verify::{check_status_list, verify_credential, CredentialOptions, StatusListOptions};
//!
//! # fn read(name: &str) -> String {
//! #     let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
//! #     let vendored = folder.join("vendor/testdata");
//! #     let testdata = if vendored.is_dir() { vendored } else { folder.join("../../testdata") };
//! #
//! #     std::fs::read_to_string(testdata.join(name)).unwrap().trim_end().to_owned()
//! # }
//! let credential_text = read("inputs/credential.txt");
//! let downloaded_status_list = read("inputs/status-list-revocation.json");
//! let trusted_key_set = read("inputs/status-keys.json");
//! let result = verify_credential(&credential_text, &CredentialOptions::new().now(1781000000))?;
//!
//! assert!(result.valid(), "{}: {}", result.error_name(), result.message());
//!
//! let credential = result.credential().expect("a valid result holds the credential");
//!
//! assert_eq!(credential.types(), ["VerifiableCredential", "ExampleMemberCredential"]);
//! assert_eq!(credential.claims()[0].name(), "name");
//! assert_eq!(credential.claims()[0].value().as_str(), Some("王小明"));
//! assert_eq!(credential.claims()[0].raw_value(), "\"王小明\"");
//!
//! let entry = &credential.status()[0];
//! let status = check_status_list(
//!     &downloaded_status_list,
//!     &trusted_key_set,
//!     entry.list(),
//!     entry.index(),
//!     entry.purpose(),
//!     &StatusListOptions::new().now(1781000000),
//! )?;
//!
//! assert!(status.valid() && !status.set());
//! # Ok::<(), twdiw_verify::Error>(())
//! ```
//!
//! # Time and text
//!
//! The time is an `i64` of seconds since the Unix epoch and reaches the library unchanged. The
//! clock of the platform is read only when the options set no time.
//!
//! Every text is taken as bytes, through `AsRef<[u8]>`, so a `&str`, a `String`, a `&[u8]` and
//! a `Vec<u8>` all work. A `str` is always well-formed UTF-8, and its bytes are what the
//! library gets. Bytes reach the library unchanged, which is how a text is verified exactly as
//! it was received: nothing is decoded, normalized or repaired, and bytes that are not UTF-8
//! are for the library to refuse, with a result.
//!
//! Each text may have up to [`DEFAULT_MAX_INPUT_LENGTH`] bytes unless the options set another
//! limit, up to [`LARGEST_MAX_INPUT_LENGTH`].
//!
//! # Threads
//!
//! Every function can be called from several threads at the same time. The one step of the
//! C library that must come first is taken once, before the first call that verifies or
//! checks, whichever thread makes it. Each call has its own buffers, and the library keeps no
//! other state.

#![deny(missing_docs)]
#![deny(unsafe_code)]
#![forbid(unsafe_op_in_unsafe_fn)]

mod api;
mod document;
mod error;
#[allow(unsafe_code)]
mod ffi;
mod options;
mod types;

/// The examples of the README of the crate, which the documentation tests compile and, where
/// they do not read a file, run.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

pub use api::{check_status_list, verify_credential, verify_presentation, version};
pub use error::Error;
pub use options::{
    CredentialOptions, PresentationOptions, StatusListOptions, DEFAULT_MAX_INPUT_LENGTH,
    LARGEST_MAX_INPUT_LENGTH, MAX_CLOCK_SKEW,
};
pub use types::{
    Claim, Credential, CredentialResult, Presentation, PresentationResult, StatusEntry,
    StatusListResult, Value,
};
