// \file error.rs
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

//! The error of a call that was misused, that ran out of memory or that met a defect.

use std::fmt;

use crate::{LARGEST_MAX_INPUT_LENGTH, MAX_CLOCK_SKEW};

/// Why a call gave no result.
///
/// A credential, a presentation or a status list that is refused is not an error: it is a
/// result that says why, with `valid` false. An error means the call was misused or there was
/// no memory for its buffers, and the library was not asked anything.
///
/// [`Error::Internal`] is apart from those: it reports a defect of the library or of the
/// binding, which no input is meant to cause.
///
/// A time cannot be out of range: an `i64` is exactly what the library takes, and a negative
/// one is for the library to refuse, with a result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A text is longer than the input limit of the call. Nothing was allocated for it.
    InputTooLong {
        /// The name of the text, such as `text`, `audience` or `key`.
        name: &'static str,
        /// The limit of the call, in bytes.
        limit: usize,
    },
    /// The input limit of the call is beyond [`LARGEST_MAX_INPUT_LENGTH`].
    MaxInputLengthOutOfRange {
        /// The limit the options ask for, in bytes.
        max_input_length: usize,
    },
    /// The clock skew of the call is beyond [`MAX_CLOCK_SKEW`].
    ClockSkewOutOfRange {
        /// The clock skew the options ask for, in seconds.
        clock_skew: u32,
    },
    /// The options name no audience while the audience check is not skipped.
    MissingAudience,
    /// The options name no nonce while the nonce check is not skipped.
    MissingNonce,
    /// There is no memory for a buffer of the call.
    OutOfMemory {
        /// The size of the buffer that could not be allocated, in bytes.
        size: usize,
    },
    /// The C library did what it never does: its one-time initialization failed, a call wrote
    /// no document, or the document is not one the library writes.
    ///
    /// This is a defect of the library or of the binding to report, not a fault of the texts
    /// or the options of the call. It is an error and not a panic so that a service is not
    /// stopped by it. The call verified nothing, and the error carries nothing from the input.
    /// A failed initialization is kept: every later call gives the same error.
    Internal {
        /// The result code the library gave at the step that went wrong. It is the code of
        /// success, 0, when the library reported success and what it wrote could not be used.
        code: i32,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLong { name, limit } => write!(
                formatter,
                "{name} is longer than the limit of {limit} bytes of UTF-8. \
                 Set max_input_length to change the limit, up to {LARGEST_MAX_INPUT_LENGTH}."
            ),
            Self::MaxInputLengthOutOfRange { max_input_length } => write!(
                formatter,
                "max_input_length must be from 0 to {LARGEST_MAX_INPUT_LENGTH}, and is {max_input_length}."
            ),
            Self::ClockSkewOutOfRange { clock_skew } => write!(
                formatter,
                "clock_skew must be from 0 to {MAX_CLOCK_SKEW}, and is {clock_skew}."
            ),
            Self::MissingAudience => {
                formatter.write_str("audience must be set unless skip_audience_check is set.")
            }
            Self::MissingNonce => {
                formatter.write_str("nonce must be set unless skip_nonce_check is set.")
            }
            Self::OutOfMemory { size } => write!(
                formatter,
                "There is no memory for a buffer of {size} bytes, which is what the library asks for."
            ),
            Self::Internal { code } => write!(
                formatter,
                "The library or the binding has a defect, which is not caused by the input. Result code: {code}."
            ),
        }
    }
}

impl std::error::Error for Error {}
