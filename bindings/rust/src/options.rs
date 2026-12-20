// \file options.rs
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

//! The options of the functions: the time, the clock skew, the input limit and what a
//! presentation or a status list is checked against.

/// The largest number of bytes a text handed to a call may have when the options set no
/// `max_input_length`: 1 MiB, which is far more than a wallet credential, a presentation or a
/// status list takes.
pub const DEFAULT_MAX_INPUT_LENGTH: usize = 1_048_576;

/// The largest value `max_input_length` takes: 4 MiB. The heaviest call, a presentation of
/// that length, then asks for about 572 MiB of buffers on a 64 bit platform for the time it
/// runs.
pub const LARGEST_MAX_INPUT_LENGTH: usize = 4_194_304;

/// The largest value `clock_skew` takes: 86400 seconds, which is one day. A larger clock skew
/// would keep expired credentials, presentations and status lists in use.
pub const MAX_CLOCK_SKEW: u32 = 86_400;

/// The time, the clock skew and the input limit [`verify_credential`](crate::verify_credential)
/// takes.
///
/// ```
/// use twdiw_verify::{CredentialOptions, DEFAULT_MAX_INPUT_LENGTH};
///
/// let options = CredentialOptions::new().now(1781000000).clock_skew(30);
///
/// assert_eq!(options, CredentialOptions::default().now(1781000000).clock_skew(30));
/// assert_ne!(options, options.max_input_length(DEFAULT_MAX_INPUT_LENGTH / 16));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialOptions {
    pub(crate) now: Option<i64>,
    pub(crate) clock_skew: u32,
    pub(crate) max_input_length: usize,
}

impl CredentialOptions {
    /// Starts with what a call applies when nothing is set: the clock of the platform, no clock
    /// skew and an input limit of [`DEFAULT_MAX_INPUT_LENGTH`].
    pub fn new() -> Self {
        Self {
            now: None,
            clock_skew: 0,
            max_input_length: DEFAULT_MAX_INPUT_LENGTH,
        }
    }

    /// Sets the current time, in seconds since the Unix epoch. It reaches the library
    /// unchanged, as the full 64 bit number it is. A negative time is handed to the library,
    /// which refuses it. The clock of the platform is read only when no time is set.
    pub fn now(mut self, now: i64) -> Self {
        self.now = Some(now);
        self
    }

    /// Sets the number of seconds the clock that gives the time may differ from the clock of
    /// the issuer, from 0 to [`MAX_CLOCK_SKEW`]. It is 0 when not set, which is what the wallet
    /// verifier applies.
    pub fn clock_skew(mut self, clock_skew: u32) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Sets the largest number of bytes the text may have, from 0 to
    /// [`LARGEST_MAX_INPUT_LENGTH`]. A longer text is refused with an error before anything is
    /// allocated for it.
    pub fn max_input_length(mut self, max_input_length: usize) -> Self {
        self.max_input_length = max_input_length;
        self
    }
}

impl Default for CredentialOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// What a presentation is checked against, with the time, the clock skew and the input limit
/// [`verify_presentation`](crate::verify_presentation) takes.
///
/// The audience and the nonce are borrowed, as a `str` or as bytes, and are compared byte for
/// byte, with no normalization.
///
/// ```
/// use twdiw_verify::PresentationOptions;
///
/// let request_nonce = String::from("n-0S6_WzA2Mj");
/// let options = PresentationOptions::new()
///     .audience("https://verifier.example/api/oidvp/response")
///     .nonce(&request_nonce)
///     .now(1781000000);
///
/// assert_eq!(options, options.nonce(request_nonce.as_bytes()));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentationOptions<'a> {
    pub(crate) audience: Option<&'a [u8]>,
    pub(crate) nonce: Option<&'a [u8]>,
    pub(crate) skip_audience_check: bool,
    pub(crate) skip_nonce_check: bool,
    pub(crate) now: Option<i64>,
    pub(crate) clock_skew: u32,
    pub(crate) max_input_length: usize,
}

impl<'a> PresentationOptions<'a> {
    /// Starts with what a call applies when nothing is set: no audience and no nonce, both
    /// checks on, the clock of the platform, no clock skew and an input limit of
    /// [`DEFAULT_MAX_INPUT_LENGTH`]. A call with these options is misuse: the audience and the
    /// nonce have to be set, or their checks skipped.
    pub fn new() -> Self {
        Self {
            audience: None,
            nonce: None,
            skip_audience_check: false,
            skip_nonce_check: false,
            now: None,
            clock_skew: 0,
            max_input_length: DEFAULT_MAX_INPUT_LENGTH,
        }
    }

    /// Sets the audience the presentation must be made for: the `client_id` of the request the
    /// verifier sent to the wallet.
    pub fn audience(mut self, audience: &'a (impl AsRef<[u8]> + ?Sized)) -> Self {
        self.audience = Some(audience.as_ref());
        self
    }

    /// Sets the nonce the presentation must carry: the `nonce` of that request, which has to
    /// be new for every request.
    pub fn nonce(mut self, nonce: &'a (impl AsRef<[u8]> + ?Sized)) -> Self {
        self.nonce = Some(nonce.as_ref());
        self
    }

    /// Sets whether a presentation made for any audience is accepted. Without the check a
    /// presentation made for one verifier is accepted by another, so skipping it has to be a
    /// deliberate choice.
    pub fn skip_audience_check(mut self, skip_audience_check: bool) -> Self {
        self.skip_audience_check = skip_audience_check;
        self
    }

    /// Sets whether a presentation with any nonce is accepted. Without the check a
    /// presentation that was seen once is accepted again until it expires, so skipping it has
    /// to be a deliberate choice.
    pub fn skip_nonce_check(mut self, skip_nonce_check: bool) -> Self {
        self.skip_nonce_check = skip_nonce_check;
        self
    }

    /// Sets the current time, in seconds since the Unix epoch, see [`CredentialOptions::now`].
    pub fn now(mut self, now: i64) -> Self {
        self.now = Some(now);
        self
    }

    /// Sets the number of seconds the clock that gives the time may differ from the clock of
    /// the wallet and of the issuers, from 0 to [`MAX_CLOCK_SKEW`]. It is 0 when not set.
    pub fn clock_skew(mut self, clock_skew: u32) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Sets the largest number of bytes each text may have, from 0 to
    /// [`LARGEST_MAX_INPUT_LENGTH`]: the presentation, the audience and the nonce.
    pub fn max_input_length(mut self, max_input_length: usize) -> Self {
        self.max_input_length = max_input_length;
        self
    }
}

impl Default for PresentationOptions<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// The key id, the time, the clock skew and the input limit
/// [`check_status_list`](crate::check_status_list) takes.
///
/// ```
/// use twdiw_verify::StatusListOptions;
///
/// let options = StatusListOptions::new().key_id("key-2").now(1781000000);
///
/// assert_ne!(options, StatusListOptions::new().now(1781000000));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusListOptions<'a> {
    pub(crate) key_id: Option<&'a [u8]>,
    pub(crate) now: Option<i64>,
    pub(crate) clock_skew: u32,
    pub(crate) max_input_length: usize,
}

impl<'a> StatusListOptions<'a> {
    /// Starts with what a call applies when nothing is set: the key id the status list names,
    /// the clock of the platform, no clock skew and an input limit of
    /// [`DEFAULT_MAX_INPUT_LENGTH`].
    pub fn new() -> Self {
        Self {
            key_id: None,
            now: None,
            clock_skew: 0,
            max_input_length: DEFAULT_MAX_INPUT_LENGTH,
        }
    }

    /// Sets the key id of the key in a key set. When none is set the key id the status list
    /// names is used. None must be set when the key is one JSON Web Key.
    pub fn key_id(mut self, key_id: &'a (impl AsRef<[u8]> + ?Sized)) -> Self {
        self.key_id = Some(key_id.as_ref());
        self
    }

    /// Sets the current time, in seconds since the Unix epoch, see [`CredentialOptions::now`].
    pub fn now(mut self, now: i64) -> Self {
        self.now = Some(now);
        self
    }

    /// Sets the number of seconds the clock that gives the time may differ from the clock of
    /// the issuer, from 0 to [`MAX_CLOCK_SKEW`]. It is 0 when not set.
    pub fn clock_skew(mut self, clock_skew: u32) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Sets the largest number of bytes each text may have, from 0 to
    /// [`LARGEST_MAX_INPUT_LENGTH`]: the status list, the key, the key id and the members of
    /// the status entry.
    pub fn max_input_length(mut self, max_input_length: usize) -> Self {
        self.max_input_length = max_input_length;
        self
    }
}

impl Default for StatusListOptions<'_> {
    fn default() -> Self {
        Self::new()
    }
}
