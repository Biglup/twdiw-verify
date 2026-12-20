// \file api.rs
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

//! The functions of the binding: each hands its arguments to the C library and reads its
//! answer.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::document::{
    read_credential_document, read_presentation_document, read_status_list_document, Malformed,
};
use crate::error::Error;
use crate::ffi;
use crate::options::{
    CredentialOptions, PresentationOptions, StatusListOptions, LARGEST_MAX_INPUT_LENGTH,
    MAX_CLOCK_SKEW,
};
use crate::types::{CredentialResult, PresentationResult, StatusListResult};

/// Checks the input limit of a call.
fn check_limit(max_input_length: usize) -> Result<usize, Error> {
    if max_input_length > LARGEST_MAX_INPUT_LENGTH {
        return Err(Error::MaxInputLengthOutOfRange { max_input_length });
    }

    Ok(max_input_length)
}

/// Checks the clock skew of a call.
fn check_clock_skew(clock_skew: u32) -> Result<u32, Error> {
    if clock_skew > MAX_CLOCK_SKEW {
        return Err(Error::ClockSkewOutOfRange { clock_skew });
    }

    Ok(clock_skew)
}

/// Checks that a text is not longer than the input limit of a call.
fn check_text<'a>(text: &'a [u8], name: &'static str, limit: usize) -> Result<&'a [u8], Error> {
    if text.len() > limit {
        return Err(Error::InputTooLong { name, limit });
    }

    Ok(text)
}

/// Checks a text that may be absent.
fn check_optional_text<'a>(
    text: Option<&'a [u8]>,
    name: &'static str,
    limit: usize,
) -> Result<Option<&'a [u8]>, Error> {
    text.map(|text| check_text(text, name, limit)).transpose()
}

/// Converts a time of the platform to whole seconds since the Unix epoch, rounded down. A time
/// too far away for an `i64` becomes the nearest one.
fn to_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
        Err(error) => {
            let before = error.duration();
            let seconds = before.as_secs() + u64::from(before.subsec_nanos() > 0);

            i64::try_from(seconds).map_or(i64::MIN, |seconds| -seconds)
        }
    }
}

/// Gives the time of a call: the one the options set, or the clock of the platform when they
/// set none.
fn to_time(now: Option<i64>) -> i64 {
    now.unwrap_or_else(|| to_seconds(SystemTime::now()))
}

/// Reads the document of a call into its typed result, which takes the document along without
/// copying it.
///
/// A document that is not UTF-8 or not one the library writes is a defect, reported with the
/// result code of the call and with nothing of the document.
fn read_document<T>(
    document: ffi::Document,
    read: impl FnOnce(String) -> Result<T, Malformed>,
) -> Result<T, Error> {
    String::from_utf8(document.json)
        .ok()
        .and_then(|json| read(json).ok())
        .ok_or(Error::Internal {
            code: document.code,
        })
}

/// Gets the version of the C library the crate was built from, such as `0.1.0`. It is also
/// the version of the crate.
///
/// ```
/// assert_eq!(twdiw_verify::version(), env!("CARGO_PKG_VERSION"));
/// ```
pub fn version() -> &'static str {
    ffi::version()
}

/// Verifies a wallet credential.
///
/// The checks are the issuer signature, the validity period, that `sub` and `cnf.jwk` name the same
/// key, and the disclosures. Only a presentation proves that the presenter holds that key. Issuer
/// trust, revocation, suspension and the schema are not checked and stay with the caller.
///
/// `text` is the credential in SD-JWT compact form, as a `str` or as bytes. Bytes reach the
/// library unchanged: nothing is decoded, normalized or repaired.
///
/// A credential that does not verify is a result with `valid` false, not an error.
///
/// ```
/// use twdiw_verify::{verify_credential, CredentialOptions};
///
/// let result = verify_credential("not a credential", &CredentialOptions::new().now(1781000000))?;
///
/// assert!(!result.valid());
/// assert_eq!(result.error_name(), "TWDIW_ERROR_DECODING");
/// assert!(result.credential().is_none());
/// # Ok::<(), twdiw_verify::Error>(())
/// ```
///
/// # Errors
///
/// Fails when the input limit is beyond [`LARGEST_MAX_INPUT_LENGTH`], when the clock skew is
/// beyond [`MAX_CLOCK_SKEW`], when the text is longer than the input limit, and when there is
/// no memory for the buffers of the call. Gives [`Error::Internal`] when the library has a
/// defect, which no input is meant to cause.
pub fn verify_credential(
    text: impl AsRef<[u8]>,
    options: &CredentialOptions,
) -> Result<CredentialResult, Error> {
    let limit = check_limit(options.max_input_length)?;
    let clock_skew = check_clock_skew(options.clock_skew)?;
    let text = check_text(text.as_ref(), "text", limit)?;

    let document = ffi::credential_verify(text, to_time(options.now), clock_skew)?;

    read_document(document, read_credential_document)
}

/// Verifies a wallet presentation and every credential it carries.
///
/// The checks are the holder signature, the audience, the nonce, the validity period and each
/// credential as [`verify_credential`] does.
///
/// `text` is the presentation JWT, as a `str` or as bytes. The audience and the nonce it is
/// checked against are set in the options, and so is skipping either check.
///
/// A presentation that does not verify is a result with `valid` false, not an error. Options
/// that name no audience or no nonce without skipping its check are misuse, which is an error.
///
/// ```
/// use twdiw_verify::{verify_presentation, Error, PresentationOptions};
///
/// let options = PresentationOptions::new()
///     .audience("https://verifier.example/api/oidvp/response")
///     .nonce("n-0S6_WzA2Mj")
///     .now(1781000000);
/// let result = verify_presentation("not a presentation", &options)?;
///
/// assert!(!result.valid());
/// assert!(result.presentation().is_none());
/// assert_eq!(
///     verify_presentation("not a presentation", &PresentationOptions::new()),
///     Err(Error::MissingAudience)
/// );
/// # Ok::<(), Error>(())
/// ```
///
/// # Errors
///
/// Fails when the input limit is beyond [`LARGEST_MAX_INPUT_LENGTH`], when the clock skew is
/// beyond [`MAX_CLOCK_SKEW`], when a text is longer than the input limit, when the audience or
/// the nonce is not set while its check is not skipped, and when there is no memory for the
/// buffers of the call. Gives [`Error::Internal`] when the library has a defect, which no
/// input is meant to cause.
pub fn verify_presentation(
    text: impl AsRef<[u8]>,
    options: &PresentationOptions<'_>,
) -> Result<PresentationResult, Error> {
    let limit = check_limit(options.max_input_length)?;
    let clock_skew = check_clock_skew(options.clock_skew)?;
    let text = check_text(text.as_ref(), "text", limit)?;
    let audience = check_optional_text(options.audience, "audience", limit)?;
    let nonce = check_optional_text(options.nonce, "nonce", limit)?;
    let mut flags = 0;

    if options.skip_audience_check {
        flags |= ffi::SKIP_AUDIENCE_CHECK;
    } else if audience.is_none() {
        return Err(Error::MissingAudience);
    }

    if options.skip_nonce_check {
        flags |= ffi::SKIP_NONCE_CHECK;
    } else if nonce.is_none() {
        return Err(Error::MissingNonce);
    }

    let document = ffi::presentation_verify(&ffi::PresentationArguments {
        text,
        audience,
        nonce,
        flags,
        now: to_time(options.now),
        clock_skew,
    })?;

    read_document(document, read_presentation_document)
}

/// Verifies a status list and reads the bit of one status entry in it.
///
/// This is the offline half of the revocation and suspension check: the caller downloads the
/// list and obtains the key, and decides whether the key is to be trusted.
///
/// - `text` is the status list as it was downloaded: the answer of the issuer, which is a JSON
///   object whose `statusList` member is the token, or the token on its own.
/// - `key` is the key the list must be signed with, as the JSON text of one JSON Web Key or of
///   a JSON Web Key Set. With a set, the key id of the options chooses the key.
/// - `status_list`, `status_index` and `status_purpose` are the `list`, the `index` and the
///   `purpose` of a status entry of a verified credential.
///
/// Every text is a `str` or bytes.
///
/// A check that fails is a result with `valid` false and `set` true, not an error.
///
/// ```
/// use twdiw_verify::{check_status_list, StatusListOptions};
///
/// let result = check_status_list(
///     "not a status list",
///     "{}",
///     "https://issuer.example/api/status-list/ExampleMemberCredential/r0",
///     "7",
///     "revocation",
///     &StatusListOptions::new().now(1781000000),
/// )?;
///
/// assert!(!result.valid());
/// assert!(result.set());
/// # Ok::<(), twdiw_verify::Error>(())
/// ```
///
/// # Errors
///
/// Fails when the input limit is beyond [`LARGEST_MAX_INPUT_LENGTH`], when the clock skew is
/// beyond [`MAX_CLOCK_SKEW`], when a text is longer than the input limit, and when there is no
/// memory for the buffers of the call. Gives [`Error::Internal`] when the library has a
/// defect, which no input is meant to cause.
pub fn check_status_list(
    text: impl AsRef<[u8]>,
    key: impl AsRef<[u8]>,
    status_list: impl AsRef<[u8]>,
    status_index: impl AsRef<[u8]>,
    status_purpose: impl AsRef<[u8]>,
    options: &StatusListOptions<'_>,
) -> Result<StatusListResult, Error> {
    let limit = check_limit(options.max_input_length)?;
    let clock_skew = check_clock_skew(options.clock_skew)?;
    let list = check_text(text.as_ref(), "text", limit)?;
    let key = check_text(key.as_ref(), "key", limit)?;
    let key_id = check_optional_text(options.key_id, "key_id", limit)?;
    let status_list = check_text(status_list.as_ref(), "status_list", limit)?;
    let status_index = check_text(status_index.as_ref(), "status_index", limit)?;
    let status_purpose = check_text(status_purpose.as_ref(), "status_purpose", limit)?;

    let document = ffi::status_list_check(&ffi::StatusListArguments {
        list,
        key,
        key_id,
        status_list,
        status_index,
        status_purpose,
        now: to_time(options.now),
        clock_skew,
    })?;

    read_document(document, read_status_list_document)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// The clock is read in whole seconds, rounded down on both sides of the epoch. The steps
    /// below a second are 100 nanoseconds, the smallest one the time of Windows can hold.
    #[test]
    fn reads_the_clock_in_whole_seconds_rounded_down() {
        let step = Duration::from_nanos(100);

        assert_eq!(to_seconds(UNIX_EPOCH), 0);
        assert_eq!(
            to_seconds(UNIX_EPOCH + Duration::from_secs(1781000001) - step),
            1781000000
        );
        assert_eq!(
            to_seconds(UNIX_EPOCH + Duration::from_secs(1 << 33)),
            1 << 33
        );
        assert_eq!(to_seconds(UNIX_EPOCH - step), -1);
        assert_eq!(to_seconds(UNIX_EPOCH - Duration::from_secs(1)), -1);
        assert_eq!(to_seconds(UNIX_EPOCH - Duration::from_secs(1) - step), -2);
    }

    /// A time that is set is used as it is, and the clock is read only when none is set.
    #[test]
    fn takes_the_time_that_is_set_before_the_clock() {
        let before = to_seconds(SystemTime::now());
        let read = to_time(None);
        let after = to_seconds(SystemTime::now());

        assert!(before <= read && read <= after);

        for now in [0, -1, i64::MIN, i64::MAX, 1 << 32] {
            assert_eq!(to_time(Some(now)), now);
        }
    }

    /// The input limit of a call cannot be raised beyond the largest one.
    #[test]
    fn checks_the_input_limit_and_the_length_of_a_text() {
        assert_eq!(check_limit(0), Ok(0));
        assert_eq!(
            check_limit(LARGEST_MAX_INPUT_LENGTH),
            Ok(LARGEST_MAX_INPUT_LENGTH)
        );
        assert_eq!(
            check_limit(LARGEST_MAX_INPUT_LENGTH + 1),
            Err(Error::MaxInputLengthOutOfRange {
                max_input_length: LARGEST_MAX_INPUT_LENGTH + 1
            })
        );
        assert_eq!(check_text(b"ab", "text", 2), Ok(&b"ab"[..]));
        assert_eq!(
            check_text(b"abc", "key", 2),
            Err(Error::InputTooLong {
                name: "key",
                limit: 2
            })
        );
        assert_eq!(check_optional_text(None, "nonce", 0), Ok(None));
    }

    /// A document the library never writes is a defect, reported with the result code of the
    /// call and never as a panic.
    #[test]
    fn reports_a_document_the_library_never_writes_as_a_defect() {
        let documents: [&[u8]; 5] = [b"", b"{}", b"[]", b"{\"valid\":true}", &[0xff]];

        for json in documents {
            for code in [ffi::SUCCESS, 12] {
                let document = || ffi::Document {
                    code,
                    json: json.to_vec(),
                };
                let expected = Error::Internal { code };

                assert_eq!(
                    read_document(document(), read_credential_document),
                    Err(expected.clone())
                );
                assert_eq!(
                    read_document(document(), read_presentation_document),
                    Err(expected.clone())
                );
                assert_eq!(
                    read_document(document(), read_status_list_document),
                    Err(expected)
                );
            }
        }
    }

    /// A document the library writes is read, and the result keeps its bytes.
    #[test]
    fn reads_a_document_the_library_writes() {
        let json =
            br#"{"valid":false,"error":"TWDIW_ERROR_EXPIRED","error_code":12,"message":"Expired."}"#;
        let result = read_document(
            ffi::Document {
                code: 12,
                json: json.to_vec(),
            },
            read_credential_document,
        )
        .expect("The document is one the library writes.");

        assert_eq!(result.json(), json);
        assert_eq!(result.error_code(), 12);
    }
}
