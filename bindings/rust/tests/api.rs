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

//! Tests of the typed interface: the results, the time, the texts, the input limit and misuse.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use common::{get_case, read_bytes, read_text, read_version_file, run_case, run_case_at, NOW};
use twdiw_verify::{
    check_status_list, verify_credential, verify_presentation, version, Claim, Credential,
    CredentialOptions, CredentialResult, Error, Presentation, PresentationOptions,
    PresentationResult, StatusEntry, StatusListOptions, StatusListResult, Value,
    DEFAULT_MAX_INPUT_LENGTH, LARGEST_MAX_INPUT_LENGTH, MAX_CLOCK_SKEW,
};

/// The numbers of the claim of the shared test data that a JSON reader does not keep.
const NUMBERS: &str =
    "[1e999,-0,1.0E+2,0.10000000000000000000000000001,123456789012345678901234567890,-1E-400]";

/// Bytes that are not UTF-8 or that an encoder that repairs would have changed.
const NOT_TEXT: [&[u8]; 4] = [
    b"n-\xed\xa0\x80",
    b"n-\xef\xbf\xbd",
    b"\xff\xfe\x00\xc0\x80",
    b"",
];

/// The options a credential of the shared test data verifies with.
fn at(now: i64) -> CredentialOptions {
    CredentialOptions::new().now(now)
}

/// The options the presentation of the shared test data verifies with.
fn presentation_options() -> PresentationOptions<'static> {
    PresentationOptions::new()
        .audience("https://verifier.example/api/oidvp/response")
        .nonce("n-0S6_WzA2Mj")
        .now(NOW)
}

/// Verifies a text with the options of the presentation of the shared test data, or with
/// options made from them.
fn verify(text: impl AsRef<[u8]>, options: PresentationOptions<'_>) -> PresentationResult {
    verify_presentation(text, &options).expect("The call is not misuse.")
}

/// The texts of the status list case whose bit is clear.
struct StatusList {
    text: String,
    key: String,
    status_list: String,
    status_index: String,
    status_purpose: String,
}

impl StatusList {
    /// Reads the case.
    fn clear() -> Self {
        let case = get_case("status_list_clear");

        Self {
            text: read_text(&case.input),
            key: read_text(case.key.as_deref().expect("The case has a key.")),
            status_list: case.status_list.expect("The case has a list."),
            status_index: case.status_index.expect("The case has an index."),
            status_purpose: case.status_purpose.expect("The case has a purpose."),
        }
    }

    /// Checks the status list with its own texts.
    fn check(&self, options: StatusListOptions<'_>) -> Result<StatusListResult, Error> {
        check_status_list(
            &self.text,
            &self.key,
            &self.status_list,
            &self.status_index,
            &self.status_purpose,
            &options,
        )
    }

    /// Checks the status list with one of its texts replaced, by position: 0 for the list, 1
    /// for the key, 2 for the address, 3 for the index and 4 for the purpose.
    fn check_with(
        &self,
        position: usize,
        text: &[u8],
        options: StatusListOptions<'_>,
    ) -> Result<StatusListResult, Error> {
        let mut texts = [
            self.text.as_bytes(),
            self.key.as_bytes(),
            self.status_list.as_bytes(),
            self.status_index.as_bytes(),
            self.status_purpose.as_bytes(),
        ];

        texts[position] = text;

        check_status_list(texts[0], texts[1], texts[2], texts[3], texts[4], &options)
    }
}

/// The options the status list of the shared test data is checked with.
fn status_list_options() -> StatusListOptions<'static> {
    StatusListOptions::new().now(NOW)
}

/// The error of a text that is longer than the input limit, as the result of any function.
fn too_long<T>(name: &'static str, limit: usize) -> Result<T, Error> {
    Err(Error::InputTooLong { name, limit })
}

/// Reads the clock of the platform in whole seconds.
fn read_clock() -> i64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("The clock is past 1970.");

    i64::try_from(elapsed.as_secs()).expect("The time fits in 64 bits.")
}

/// Requires what every public type gives: it can be sent to and shared with other threads,
/// copied and printed.
fn require_shareable<T: Send + Sync + Clone + std::fmt::Debug + 'static>() {}

#[test]
fn gives_the_version_of_the_library_which_is_the_version_of_the_crate() {
    assert_eq!(version(), read_version_file());
    assert_eq!(version(), env!("CARGO_PKG_VERSION"));
}

#[test]
fn has_types_that_threads_can_share_and_an_error_that_is_an_error() {
    require_shareable::<CredentialResult>();
    require_shareable::<PresentationResult>();
    require_shareable::<StatusListResult>();
    require_shareable::<Credential>();
    require_shareable::<Presentation>();
    require_shareable::<Claim>();
    require_shareable::<StatusEntry>();
    require_shareable::<Value>();
    require_shareable::<CredentialOptions>();
    require_shareable::<PresentationOptions<'static>>();
    require_shareable::<StatusListOptions<'static>>();
    require_shareable::<Error>();

    let error: Box<dyn std::error::Error + Send + Sync> = Box::new(Error::MissingNonce);

    assert_eq!(
        error.to_string(),
        "nonce must be set unless skip_nonce_check is set."
    );
    assert_eq!(
        Error::MissingAudience.to_string(),
        "audience must be set unless skip_audience_check is set."
    );
    assert_eq!(
        Error::OutOfMemory { size: 64 }.to_string(),
        "There is no memory for a buffer of 64 bytes, which is what the library asks for."
    );
    assert_eq!(
        Error::Internal { code: 9 }.to_string(),
        "The library or the binding has a defect, which is not caused by the input. Result code: 9."
    );
    assert_eq!(CredentialOptions::default(), CredentialOptions::new());
    assert_eq!(PresentationOptions::default(), PresentationOptions::new());
    assert_eq!(StatusListOptions::default(), StatusListOptions::new());
}

#[test]
fn gives_what_a_valid_credential_says() {
    let result = verify_credential(read_text("inputs/credential.txt"), &at(NOW)).unwrap();

    assert!(result.valid());
    assert_eq!(result.error_name(), "TWDIW_SUCCESS");
    assert_eq!(result.error_code(), 0);
    assert_eq!(result.message(), "Successful operation.");
    assert_eq!(result.json(), read_bytes("expected/credential_valid.json"));
    assert_eq!(
        result.json_text(),
        read_text("expected/credential_valid.json")
    );

    let credential = result
        .credential()
        .expect("A valid result holds the credential.");
    let claims: Vec<_> = credential
        .claims()
        .iter()
        .map(|claim| (claim.name(), claim.value().as_str(), claim.raw_value()))
        .collect();
    let status: Vec<_> = credential
        .status()
        .iter()
        .map(|entry| (entry.list(), entry.index(), entry.purpose()))
        .collect();

    assert!(credential.issuer().starts_with("did:key:z"));
    assert!(credential.subject().starts_with("did:key:z"));
    assert_eq!(
        credential.id(),
        "https://issuer.example/api/credential/00000000-0000-4000-8000-000000000001"
    );
    assert_eq!(credential.not_before(), 1767225600);
    assert_eq!(credential.expires_at(), 1798761599);
    assert_eq!(
        credential.types(),
        ["VerifiableCredential", "ExampleMemberCredential"]
    );
    assert_eq!(
        credential.schema(),
        Some("https://issuer.example/api/schema/ExampleMemberCredential")
    );
    assert_eq!(
        status,
        [
            (
                "https://issuer.example/api/status-list/ExampleMemberCredential/r0",
                "7",
                "revocation"
            ),
            (
                "https://issuer.example/api/status-list/ExampleMemberCredential/s0",
                "7",
                "suspension"
            ),
        ]
    );
    assert_eq!(credential.holder_public_key().len(), 128);
    assert!(credential
        .holder_public_key()
        .bytes()
        .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit)));
    assert_eq!(
        claims,
        [
            ("name", Some("王小明"), "\"王小明\""),
            ("memberId", Some("A000000001"), "\"A000000001\""),
            ("level", Some("gold"), "\"gold\""),
        ]
    );
    assert_eq!(result.clone(), result);
}

#[test]
fn hands_over_what_was_verified_without_a_copy() {
    let result = verify_credential(read_text("inputs/credential.txt"), &at(NOW)).unwrap();
    let lent = result.credential().cloned();
    let issuer = result
        .credential()
        .map(|credential| credential.issuer().as_ptr());
    let taken = result.into_credential();

    assert!(taken.is_some());
    assert_eq!(taken, lent);
    assert_eq!(
        taken
            .as_ref()
            .map(|credential| credential.issuer().as_ptr()),
        issuer
    );

    let result = verify(read_text("inputs/presentation.txt"), presentation_options());
    let lent = result.presentation().cloned();
    let holder = result
        .presentation()
        .map(|presentation| presentation.holder().as_ptr());
    let taken = result.into_presentation();

    assert!(taken.is_some());
    assert_eq!(taken, lent);
    assert_eq!(
        taken
            .as_ref()
            .map(|presentation| presentation.holder().as_ptr()),
        holder
    );
}

#[test]
fn hands_over_nothing_from_a_text_that_was_refused() {
    let expired = verify_credential(read_text("inputs/credential.txt"), &at(1798761599)).unwrap();
    let wrong_nonce = verify(
        read_text("inputs/presentation.txt"),
        presentation_options().nonce("another nonce"),
    );

    assert!(!expired.valid());
    assert_eq!(expired.into_credential(), None);
    assert!(!wrong_nonce.valid());
    assert_eq!(wrong_nonce.into_presentation(), None);
}

#[test]
fn gives_a_result_with_nothing_from_the_credential_when_it_is_refused() {
    let result = verify_credential(read_text("inputs/credential.txt"), &at(1798761599)).unwrap();

    assert!(!result.valid());
    assert_eq!(result.error_name(), "TWDIW_ERROR_EXPIRED");
    assert_ne!(result.error_code(), 0);
    assert_eq!(
        result.json_text(),
        format!(
            "{{\"valid\":false,\"error\":\"TWDIW_ERROR_EXPIRED\",\"error_code\":{},\"message\":\"{}\"}}",
            result.error_code(),
            result.message()
        )
    );
    assert!(result.credential().is_none());
}

#[test]
fn refuses_text_that_is_not_a_credential_with_a_result_not_an_error() {
    let texts = [
        String::new(),
        "not a credential".to_owned(),
        "\0".to_owned(),
        "\u{1f642}".repeat(100),
        "\u{fffd}".to_owned(),
    ];

    for text in texts {
        let result = verify_credential(&text, &at(NOW)).unwrap();

        assert!(!result.valid(), "{text}");
        assert!(result.credential().is_none(), "{text}");
    }
}

#[test]
fn keeps_the_value_of_a_claim_as_text_as_well_as_parsed() {
    let result = verify_credential(
        read_text("inputs/credential-claim-white-space.txt"),
        &at(NOW),
    )
    .unwrap();
    let credential = result.credential().expect("The credential is valid.");
    let claim = |name: &str| {
        credential
            .claims()
            .iter()
            .find(|claim| claim.name() == name)
            .unwrap_or_else(|| panic!("The credential has no claim {name}."))
    };
    let numbers = claim("numbers");
    let repeated_names = claim("repeatedNames");
    let written: Vec<String> = credential
        .claims()
        .iter()
        .map(|claim| {
            format!(
                "{{\"name\":\"{}\",\"value\":{}}}",
                claim.name(),
                claim.raw_value()
            )
        })
        .collect();
    let document = result.json_text();
    let claims_start = document
        .find("\"claims\":[")
        .expect("The document has claims.")
        + 10;

    assert_eq!(numbers.raw_value(), NUMBERS);
    assert_eq!(
        numbers.value(),
        &Value::Array(vec![
            Value::Float(f64::INFINITY),
            Value::Integer(0),
            Value::Float(100.0),
            Value::Float(0.1),
            Value::Float(1.2345678901234568e29),
            Value::Float(-0.0),
        ])
    );
    assert_eq!(numbers.value().as_array().map(<[Value]>::len), Some(6));
    assert_eq!(
        numbers
            .value()
            .as_array()
            .and_then(|elements| elements[1].as_i64()),
        Some(0)
    );
    assert_eq!(
        numbers
            .value()
            .as_array()
            .and_then(|elements| elements[1].as_f64()),
        Some(0.0)
    );
    assert_eq!(
        numbers
            .value()
            .as_array()
            .and_then(|elements| elements[0].as_i64()),
        None
    );
    assert_eq!(
        repeated_names.raw_value(),
        r#"{"a":1,"a":2,"b":{"a":3,"a":null}}"#
    );
    assert_eq!(
        repeated_names.value().as_object(),
        Some(
            &[
                ("a".to_owned(), Value::Integer(1)),
                ("a".to_owned(), Value::Integer(2)),
                (
                    "b".to_owned(),
                    Value::Object(vec![
                        ("a".to_owned(), Value::Integer(3)),
                        ("a".to_owned(), Value::Null)
                    ])
                ),
            ][..]
        )
    );
    assert_eq!(claim("emptyArray").raw_value(), "[]");
    assert_eq!(claim("emptyArray").value(), &Value::Array(Vec::new()));
    assert_eq!(claim("literal").value().as_bool(), Some(true));
    assert_eq!(claim("literal").value().as_str(), None);
    assert_eq!(
        written.join(","),
        document[claims_start..document.len() - 2]
    );
}

#[test]
fn gives_a_time_beyond_2_to_the_53_in_full() {
    let result = run_case(&get_case("credential_largest_expiry")).credential();
    let credential = result.credential().expect("The case is valid.");

    assert_eq!(credential.expires_at(), 9223372036854775807);
    assert_eq!(credential.not_before(), 1767225600);
}

#[test]
fn hands_a_time_beyond_32_bits_to_the_library_unchanged() {
    let text = read_text("inputs/credential.txt");
    let far_future = get_case("credential_far_future_expired_but_for_clock_skew");

    assert!(verify_credential(&text, &at(NOW)).unwrap().valid());

    for now in [NOW + (1 << 32), NOW + (1 << 62), i64::MAX] {
        assert_eq!(
            verify_credential(&text, &at(now)).unwrap().error_name(),
            "TWDIW_ERROR_EXPIRED",
            "{now}"
        );
    }

    assert!(far_future.now > 1 << 40);
    assert!(run_case(&far_future).valid());
    assert_eq!(
        run_case_at(&far_future, far_future.now + 1).error_name(),
        "TWDIW_ERROR_EXPIRED"
    );
}

#[test]
fn hands_a_negative_time_to_the_library_which_refuses_it() {
    let text = read_text("inputs/credential.txt");

    for now in [-1, NOW - (1 << 32), NOW.wrapping_sub(i64::MIN), i64::MIN] {
        let result = verify_credential(&text, &at(now)).unwrap();

        assert!(!result.valid(), "{now}");
        assert_eq!(result.error_name(), "TWDIW_ERROR_INVALID_ARGUMENT", "{now}");
    }
}

#[test]
fn takes_every_clock_skew_up_to_one_day_and_no_other() {
    let text = read_text("inputs/credential.txt");
    let verify = |now: i64, clock_skew: u32| {
        verify_credential(&text, &at(now).clock_skew(clock_skew)).unwrap()
    };
    let out_of_range = Error::ClockSkewOutOfRange {
        clock_skew: MAX_CLOCK_SKEW + 1,
    };

    assert_eq!(MAX_CLOCK_SKEW, 86400);
    assert!(verify(1767139200, 86400).valid());
    assert_eq!(
        verify(1767139200, 86399).error_name(),
        "TWDIW_ERROR_NOT_YET_VALID"
    );
    assert!(verify(1798847998, 86400).valid());
    assert_eq!(verify(0, 1).error_name(), "TWDIW_ERROR_NOT_YET_VALID");
    assert!(verify(1798761599, 1).valid());
    assert_eq!(
        verify_credential(&text, &at(NOW).clock_skew(MAX_CLOCK_SKEW + 1)),
        Err(out_of_range.clone())
    );
    assert_eq!(
        verify_presentation("", &presentation_options().clock_skew(MAX_CLOCK_SKEW + 1)),
        Err(out_of_range.clone())
    );
    assert_eq!(
        check_status_list(
            "",
            "",
            "",
            "",
            "",
            &StatusListOptions::new().clock_skew(u32::MAX)
        ),
        Err(Error::ClockSkewOutOfRange {
            clock_skew: u32::MAX
        })
    );
    assert_eq!(
        out_of_range.to_string(),
        "clock_skew must be from 0 to 86400, and is 86401."
    );
}

#[test]
fn reads_the_clock_when_no_time_is_set() {
    let credential = read_text("inputs/credential.txt");
    let presentation = read_text("inputs/presentation.txt");
    let status_list = StatusList::clear();
    let mut compared = false;

    for _ in 0..10 {
        let before = read_clock();
        let credential_result = verify_credential(&credential, &CredentialOptions::new()).unwrap();
        let presentation_result = verify(
            &presentation,
            PresentationOptions::new()
                .skip_audience_check(true)
                .skip_nonce_check(true),
        );
        let status_list_result = status_list.check(StatusListOptions::new()).unwrap();

        if read_clock() == before {
            assert_eq!(
                credential_result,
                verify_credential(&credential, &at(before)).unwrap()
            );
            assert_eq!(
                presentation_result,
                verify(
                    &presentation,
                    PresentationOptions::new()
                        .skip_audience_check(true)
                        .skip_nonce_check(true)
                        .now(before),
                )
            );
            assert_eq!(
                status_list_result,
                status_list
                    .check(StatusListOptions::new().now(before))
                    .unwrap()
            );
            assert_ne!(
                credential_result.error_name(),
                "TWDIW_ERROR_INVALID_ARGUMENT"
            );
            compared = true;

            break;
        }
    }

    assert!(
        compared,
        "The clock moved to another second during each of 10 attempts."
    );
}

#[test]
fn gives_what_a_valid_presentation_says() {
    let result = verify(read_text("inputs/presentation.txt"), presentation_options());

    assert!(result.valid());
    assert_eq!(result.error_name(), "TWDIW_SUCCESS");
    assert_eq!(result.error_code(), 0);
    assert_eq!(
        result.json(),
        read_bytes("expected/presentation_valid.json")
    );

    let presentation = result
        .presentation()
        .expect("A valid result holds the presentation.");
    let [credential] = presentation.credentials() else {
        panic!("The presentation carries one credential.");
    };

    assert!(presentation.holder().starts_with("did:key:z"));
    assert_eq!(
        presentation.audience(),
        "https://verifier.example/api/oidvp/response"
    );
    assert_eq!(presentation.nonce(), "n-0S6_WzA2Mj");
    assert!(!presentation.id().is_empty());
    assert!(presentation.not_before() < presentation.expires_at());
    assert_eq!(presentation.holder_public_key().len(), 128);
    assert!(credential.issuer().starts_with("did:key:z"));
    assert_eq!(
        credential.holder_public_key(),
        presentation.holder_public_key()
    );
    assert!(!credential.claims().is_empty());
    assert_eq!(result.clone(), result);
}

#[test]
fn gives_every_credential_of_a_presentation_each_with_its_claims_as_text() {
    let most = run_case(&get_case("presentation_most_credentials")).presentation();
    let values = run_case(&get_case("presentation_claim_white_space")).presentation();
    let numbers = values
        .presentation()
        .expect("The case is valid.")
        .credentials()
        .iter()
        .flat_map(Credential::claims)
        .find(|claim| claim.name() == "numbers")
        .expect("The presentation has the claim.");

    assert_eq!(
        most.presentation()
            .expect("The case is valid.")
            .credentials()
            .len(),
        16
    );
    assert_eq!(numbers.raw_value(), NUMBERS);
}

#[test]
fn compares_an_audience_and_a_nonce_outside_ascii_byte_for_byte() {
    let case = get_case("presentation_audience_and_nonce_outside_ascii");
    let text = read_text(&case.input);
    let audience = case.audience.expect("The case has an audience.");
    let nonce = case.nonce.expect("The case has a nonce.");
    let decomposed_audience = audience.replace('\u{e9}', "e\u{301}");
    let options = PresentationOptions::new()
        .audience(&audience)
        .nonce(&nonce)
        .now(case.now);
    let result = verify(&text, options);
    let presentation = result.presentation().expect("The case is valid.");

    assert_ne!(audience.len(), audience.chars().count());
    assert_ne!(nonce.len(), nonce.chars().count());
    assert_ne!(audience, decomposed_audience);
    assert_eq!(presentation.audience(), audience);
    assert_eq!(presentation.nonce(), nonce);
    assert!(verify(
        text.as_bytes(),
        options
            .audience(audience.as_bytes())
            .nonce(nonce.as_bytes())
    )
    .valid());
    assert!(verify(
        text.clone().into_bytes(),
        options.audience(&audience.clone().into_bytes())
    )
    .valid());
    assert_eq!(
        verify(&text, options.audience(&decomposed_audience)).error_name(),
        "TWDIW_ERROR_AUDIENCE_MISMATCH"
    );
    assert_eq!(
        verify(
            &text,
            options.audience(&audience.as_bytes()[..audience.len() - 1])
        )
        .error_name(),
        "TWDIW_ERROR_AUDIENCE_MISMATCH"
    );
    assert_eq!(
        verify(&text, options.nonce(&nonce.as_bytes()[..nonce.len() - 1])).error_name(),
        "TWDIW_ERROR_NONCE_MISMATCH"
    );
    assert_eq!(
        verify(&text, options.nonce(&format!("{nonce}\u{301}"))).error_name(),
        "TWDIW_ERROR_NONCE_MISMATCH"
    );
}

#[test]
fn skips_a_check_only_when_asked_to() {
    let text = read_text("inputs/presentation.txt");
    let options = presentation_options();
    let without_audience = PresentationOptions::new().nonce("n-0S6_WzA2Mj").now(NOW);
    let without_nonce = PresentationOptions::new()
        .audience("https://verifier.example/api/oidvp/response")
        .now(NOW);

    assert_eq!(
        verify(&text, options.audience("https://other.example")).error_name(),
        "TWDIW_ERROR_AUDIENCE_MISMATCH"
    );
    assert_eq!(
        verify(&text, options.nonce("other")).error_name(),
        "TWDIW_ERROR_NONCE_MISMATCH"
    );
    assert_eq!(
        verify(&text, options.nonce("")).error_name(),
        "TWDIW_ERROR_INVALID_ARGUMENT"
    );
    assert_eq!(
        verify(&text, options.audience("")).error_name(),
        "TWDIW_ERROR_INVALID_ARGUMENT"
    );
    assert!(verify(&text, options.audience("")).presentation().is_none());
    assert!(verify(&text, without_audience.skip_audience_check(true)).valid());
    assert!(verify(&text, without_nonce.skip_nonce_check(true)).valid());
    assert!(verify(
        &text,
        PresentationOptions::new()
            .skip_audience_check(true)
            .skip_nonce_check(true)
            .now(NOW)
    )
    .valid());
    assert!(verify(
        &text,
        options
            .audience("https://other.example")
            .skip_audience_check(true)
    )
    .valid());
    assert!(verify(&text, options.nonce("other").skip_nonce_check(true)).valid());
    assert!(verify(&text, options.audience("").skip_audience_check(true)).valid());
    assert_eq!(
        verify(&text, options.nonce("other").skip_audience_check(true)).error_name(),
        "TWDIW_ERROR_NONCE_MISMATCH"
    );
    assert_eq!(
        verify(
            &text,
            options
                .audience("https://other.example")
                .skip_nonce_check(true)
        )
        .error_name(),
        "TWDIW_ERROR_AUDIENCE_MISMATCH"
    );
    assert!(verify(
        &text,
        options.skip_audience_check(true).skip_audience_check(false)
    )
    .valid());
}

#[test]
fn takes_no_audience_and_no_nonce_only_when_the_check_is_skipped() {
    let text = read_text("inputs/presentation.txt");
    let without_audience = PresentationOptions::new().nonce("n-0S6_WzA2Mj").now(NOW);
    let without_nonce = PresentationOptions::new()
        .audience("https://verifier.example/api/oidvp/response")
        .now(NOW);

    assert_eq!(
        verify_presentation(&text, &PresentationOptions::new()),
        Err(Error::MissingAudience)
    );
    assert_eq!(
        verify_presentation(&text, &without_audience),
        Err(Error::MissingAudience)
    );
    assert_eq!(
        verify_presentation(&text, &without_nonce),
        Err(Error::MissingNonce)
    );
    assert_eq!(
        verify_presentation(&text, &without_audience.skip_nonce_check(true)),
        Err(Error::MissingAudience)
    );
    assert_eq!(
        verify_presentation(&text, &without_nonce.skip_audience_check(true)),
        Err(Error::MissingNonce)
    );
    assert_eq!(
        verify_presentation("", &PresentationOptions::new().skip_audience_check(true)),
        Err(Error::MissingNonce)
    );
}

#[test]
fn hands_big_and_negative_times_of_a_presentation_to_the_library_unchanged() {
    let text = read_text("inputs/presentation.txt");
    let options = presentation_options();

    for now in [NOW + (1 << 32), i64::MAX] {
        assert_eq!(
            verify(&text, options.now(now)).error_name(),
            "TWDIW_ERROR_EXPIRED",
            "{now}"
        );
    }

    for now in [-1, NOW - (1 << 32), i64::MIN] {
        assert_eq!(
            verify(&text, options.now(now)).error_name(),
            "TWDIW_ERROR_INVALID_ARGUMENT",
            "{now}"
        );
    }
}

#[test]
fn tells_whether_the_bit_of_a_status_entry_is_set() {
    let status_list = StatusList::clear();
    let clear = status_list.check(status_list_options()).unwrap();
    let set = status_list
        .check_with(
            0,
            &read_bytes("inputs/status-list-revocation-set.json"),
            status_list_options(),
        )
        .unwrap();

    assert!(clear.valid());
    assert!(!clear.set());
    assert_eq!(clear.error_name(), "TWDIW_SUCCESS");
    assert_eq!(clear.error_code(), 0);
    assert_eq!(clear.message(), "Successful operation.");
    assert_eq!(clear.json(), read_bytes("expected/status_list_clear.json"));
    assert_eq!(
        clear.json_text(),
        read_text("expected/status_list_clear.json")
    );
    assert!(set.valid());
    assert!(set.set());
    assert_eq!(set.json(), read_bytes("expected/status_list_set.json"));
    assert_ne!(clear, set);
}

#[test]
fn takes_the_key_id_as_given_or_from_the_list_and_an_empty_one_as_given() {
    let status_list = StatusList::clear();
    let check = |options: StatusListOptions<'_>| status_list.check(options).unwrap();

    assert!(check(status_list_options().key_id("key-2")).valid());
    assert!(check(status_list_options().key_id(b"key-2")).valid());
    assert!(check(status_list_options()).valid());
    assert_eq!(
        check(status_list_options().key_id("key-1")).error_name(),
        "TWDIW_ERROR_INVALID_SIGNATURE"
    );
    assert!(!check(status_list_options().key_id("")).valid());
    assert_eq!(
        check(status_list_options().key_id("鑰匙")).error_name(),
        "TWDIW_ERROR_ELEMENT_NOT_FOUND"
    );
    assert_eq!(
        check(status_list_options().key_id(b"\xff\xfe\x00\xc0\x80")).error_name(),
        "TWDIW_ERROR_ELEMENT_NOT_FOUND"
    );
}

#[test]
fn fails_closed() {
    let status_list = StatusList::clear();
    let options = status_list_options();
    let refused = [
        status_list.check_with(4, b"suspension", options),
        status_list.check_with(3, b"", options),
        status_list.check_with(3, b"seven", options),
        status_list.check_with(2, b"", options),
        status_list.check_with(0, b"", options),
        status_list.check_with(1, b"", options),
        status_list.check(options.now(-1)),
        status_list.check(options.now(NOW + (1 << 32))),
        status_list.check(options.now(i64::MAX)),
    ]
    .map(|result| result.expect("The call is not misuse."));

    for result in &refused {
        assert!(!result.valid());
        assert!(result.set());
        assert_eq!(
            result.json_text(),
            format!(
                "{{\"valid\":false,\"error\":\"{}\",\"error_code\":{},\"message\":\"{}\",\"set\":true}}",
                result.error_name(),
                result.error_code(),
                result.message()
            )
        );
    }

    assert_eq!(refused[6].error_name(), "TWDIW_ERROR_INVALID_ARGUMENT");
    assert_eq!(refused[7].error_name(), "TWDIW_ERROR_EXPIRED");
    assert_eq!(refused[8].error_name(), "TWDIW_ERROR_EXPIRED");
}

#[test]
fn has_an_input_limit_of_1_mib_for_each_text_unless_another_is_set() {
    let at_limit = "a".repeat(DEFAULT_MAX_INPUT_LENGTH);
    let beyond = format!("{at_limit}a");
    let too_long = Error::InputTooLong {
        name: "text",
        limit: DEFAULT_MAX_INPUT_LENGTH,
    };

    assert_eq!(DEFAULT_MAX_INPUT_LENGTH, 1024 * 1024);
    assert_eq!(LARGEST_MAX_INPUT_LENGTH, 4 * 1024 * 1024);
    assert!(!verify_credential(&at_limit, &at(NOW)).unwrap().valid());
    assert!(!verify_credential(at_limit.as_bytes(), &at(NOW))
        .unwrap()
        .valid());
    assert_eq!(verify_credential(&beyond, &at(NOW)), Err(too_long.clone()));
    assert_eq!(
        verify_credential(beyond.as_bytes(), &at(NOW)),
        Err(too_long)
    );
    assert!(!verify_credential(
        &beyond,
        &at(NOW).max_input_length(DEFAULT_MAX_INPUT_LENGTH + 1)
    )
    .unwrap()
    .valid());
}

#[test]
fn counts_bytes_not_the_characters_of_a_str() {
    let text = "王".repeat(4);
    let verify =
        |text: &str, limit: usize| verify_credential(text, &at(NOW).max_input_length(limit));

    assert!(!verify(&text, 12).unwrap().valid());

    for limit in [11, 4, 3] {
        assert_eq!(
            verify(&text, limit),
            Err(Error::InputTooLong {
                name: "text",
                limit
            })
        );
    }

    assert!(!verify("\u{1f642}", 4).unwrap().valid());
    assert_eq!(
        verify("\u{1f642}", 3),
        Err(Error::InputTooLong {
            name: "text",
            limit: 3
        })
    );
    assert!(verify_credential("é".repeat(DEFAULT_MAX_INPUT_LENGTH / 2 + 1), &at(NOW)).is_err());
    assert!(
        !verify_credential("é".repeat(DEFAULT_MAX_INPUT_LENGTH / 2), &at(NOW))
            .unwrap()
            .valid()
    );
}

#[test]
fn has_an_input_limit_that_can_be_lowered_to_nothing_and_says_what_it_is() {
    let text = read_text("inputs/credential.txt");
    let verify =
        |text: &str, limit: usize| verify_credential(text, &at(NOW).max_input_length(limit));

    assert!(!verify("", 0).unwrap().valid());
    assert!(verify(&text, text.len()).unwrap().valid());
    assert_eq!(
        verify("a", 0),
        Err(Error::InputTooLong {
            name: "text",
            limit: 0
        })
    );
    assert_eq!(
        verify(&text, text.len() - 1).unwrap_err().to_string(),
        format!(
            "text is longer than the limit of {} bytes of UTF-8. \
             Set max_input_length to change the limit, up to 4194304.",
            text.len() - 1
        )
    );
}

#[test]
fn applies_the_input_limit_to_every_text_of_every_function() {
    let presentation = read_text("inputs/presentation.txt");
    let status_list = StatusList::clear();
    let long = "a".repeat(101);
    let beyond_default = vec![b'a'; DEFAULT_MAX_INPUT_LENGTH + 1];
    let short = |position: usize, text: &[u8], key_id: &[u8]| {
        let mut texts: [&[u8]; 5] = [b"a", b"a", b"a", b"7", b"a"];

        texts[position] = text;

        check_status_list(
            texts[0],
            texts[1],
            texts[2],
            texts[3],
            texts[4],
            &StatusListOptions::new()
                .key_id(key_id)
                .now(NOW)
                .max_input_length(100),
        )
    };
    let names = [
        "text",
        "key",
        "status_list",
        "status_index",
        "status_purpose",
    ];

    assert_eq!(
        verify_credential(&long, &at(NOW).max_input_length(100)),
        too_long("text", 100)
    );
    assert_eq!(
        verify_presentation(&long, &presentation_options().max_input_length(100)),
        too_long("text", 100)
    );
    assert_eq!(
        verify(&presentation, presentation_options().audience(&long)).error_name(),
        "TWDIW_ERROR_AUDIENCE_MISMATCH"
    );
    assert_eq!(
        verify_presentation(
            "a",
            &presentation_options().audience(&long).max_input_length(100)
        ),
        too_long("audience", 100)
    );
    assert_eq!(
        verify_presentation(
            "a",
            &presentation_options().nonce(&long).max_input_length(100)
        ),
        too_long("nonce", 100)
    );
    assert_eq!(
        verify_presentation(
            "a",
            &presentation_options()
                .nonce(&long)
                .skip_nonce_check(true)
                .max_input_length(100)
        ),
        too_long("nonce", 100)
    );
    assert!(!short(0, b"a", b"a").unwrap().valid());
    assert_eq!(short(0, b"a", long.as_bytes()), too_long("key_id", 100));
    assert_eq!(
        status_list.check(status_list_options().key_id(&beyond_default)),
        too_long("key_id", DEFAULT_MAX_INPUT_LENGTH)
    );

    for (position, name) in names.into_iter().enumerate() {
        assert_eq!(short(position, long.as_bytes(), b"a"), too_long(name, 100));
        assert_eq!(
            status_list.check_with(position, &beyond_default, status_list_options()),
            too_long(name, DEFAULT_MAX_INPUT_LENGTH)
        );
    }
}

#[test]
fn takes_the_largest_texts_the_input_limit_can_allow_and_no_larger_limit() {
    let largest = "a".repeat(LARGEST_MAX_INPUT_LENGTH);
    let limit = LARGEST_MAX_INPUT_LENGTH;
    let out_of_range = Error::MaxInputLengthOutOfRange {
        max_input_length: limit + 1,
    };

    assert!(
        !verify_credential(&largest, &at(NOW).max_input_length(limit))
            .unwrap()
            .valid()
    );
    assert!(!verify(
        &largest,
        PresentationOptions::new()
            .audience(&largest)
            .nonce(&largest)
            .now(NOW)
            .max_input_length(limit)
    )
    .valid());
    assert!(!check_status_list(
        &largest,
        &largest,
        &largest,
        &largest,
        &largest,
        &StatusListOptions::new()
            .key_id(&largest)
            .now(NOW)
            .max_input_length(limit)
    )
    .unwrap()
    .valid());
    assert_eq!(
        verify_credential("", &at(NOW).max_input_length(limit + 1)),
        Err(out_of_range.clone())
    );
    assert_eq!(
        verify_presentation("", &presentation_options().max_input_length(limit + 1)),
        Err(out_of_range.clone())
    );
    assert_eq!(
        check_status_list(
            "",
            "",
            "",
            "",
            "",
            &StatusListOptions::new().max_input_length(usize::MAX)
        ),
        Err(Error::MaxInputLengthOutOfRange {
            max_input_length: usize::MAX
        })
    );
    assert_eq!(
        out_of_range.to_string(),
        "max_input_length must be from 0 to 4194304, and is 4194305."
    );
    assert!(
        verify_credential(read_text("inputs/credential.txt"), &at(NOW))
            .unwrap()
            .valid()
    );
}

#[test]
fn gives_the_same_document_for_a_str_a_string_a_slice_and_a_vector() {
    let credential = read_bytes("inputs/credential.txt");
    let text = read_text("inputs/credential.txt");
    let expected = read_bytes("expected/credential_valid.json");
    let padded = [&b"~~~~~~~~"[..], &credential, b"~~~~~~~~"].concat();
    let terminated = [&credential[..], b"\0"].concat();

    assert_eq!(
        verify_credential(text.as_str(), &at(NOW)).unwrap().json(),
        expected
    );
    assert_eq!(verify_credential(&text, &at(NOW)).unwrap().json(), expected);
    assert_eq!(
        verify_credential(text.clone(), &at(NOW)).unwrap().json(),
        expected
    );
    assert_eq!(
        verify_credential(credential.as_slice(), &at(NOW))
            .unwrap()
            .json(),
        expected
    );
    assert_eq!(
        verify_credential(&credential, &at(NOW)).unwrap().json(),
        expected
    );
    assert_eq!(
        verify_credential(credential.clone(), &at(NOW))
            .unwrap()
            .json(),
        expected
    );
    assert_eq!(
        verify_credential(&padded[8..padded.len() - 8], &at(NOW))
            .unwrap()
            .json(),
        expected
    );
    assert!(!verify_credential(&padded, &at(NOW)).unwrap().valid());
    assert!(!verify_credential(&terminated, &at(NOW)).unwrap().valid());
}

#[test]
fn hands_bytes_to_the_library_unchanged_so_bytes_that_are_not_utf_8_are_for_it_to_refuse() {
    let presentation = read_bytes("inputs/presentation.txt");
    let status_list = StatusList::clear();

    for bytes in NOT_TEXT {
        assert!(!verify_credential(bytes, &at(NOW)).unwrap().valid());
        assert!(!verify(bytes, presentation_options()).valid());
        assert!(!verify(&presentation, presentation_options().audience(bytes)).valid());
        assert!(!verify(&presentation, presentation_options().nonce(bytes)).valid());

        for position in 0..5 {
            let result = status_list
                .check_with(position, bytes, status_list_options())
                .unwrap();

            assert!(!result.valid());
            assert!(result.set());
        }
    }

    assert_eq!(
        verify(&presentation, presentation_options().nonce(NOT_TEXT[0])).error_name(),
        "TWDIW_ERROR_NONCE_MISMATCH"
    );
    assert_eq!(
        verify(&presentation, presentation_options().nonce(NOT_TEXT[1])).error_name(),
        "TWDIW_ERROR_NONCE_MISMATCH"
    );
    assert!(verify(&presentation, presentation_options().nonce(b"n-0S6_WzA2Mj")).valid());
}
