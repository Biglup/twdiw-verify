// \file manifest.rs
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

//! Runs every case of the shared test data and compares each document byte for byte.

mod common;

use common::{get_case, read_bytes, read_cases, run_case};
use twdiw_verify::MAX_CLOCK_SKEW;

/// The operations a case can name.
const OPERATIONS: [&str; 3] = ["credential", "presentation", "status_list"];

/// Every case gives its expected document, byte for byte, and a typed result that agrees
/// with it.
#[test]
fn reproduces_every_case_byte_for_byte() {
    let cases = read_cases();
    let mut wrong = Vec::new();

    for case in &cases {
        let expected = read_bytes(&case.expected);
        let result = run_case(case);

        if result.json() != expected
            || result.json_text().as_bytes() != expected
            || result.error_name() != case.result
            || result.valid() != (case.result == "TWDIW_SUCCESS")
            || (case.operation != "status_list"
                && result.holds_what_was_verified() != result.valid())
        {
            wrong.push(case.name.as_str());
        }
    }

    for operation in OPERATIONS {
        assert!(
            cases.iter().any(|case| case.operation == operation),
            "{operation}"
        );
    }

    assert_eq!(wrong, Vec::<&str>::new());
    println!("manifest: {} cases reproduced byte for byte", cases.len());
}

/// The names of the cases are unique, so no case hides another.
#[test]
fn has_cases_with_unique_names_that_are_refused_as_well_as_accepted() {
    let cases = read_cases();
    let mut names: Vec<&str> = cases.iter().map(|case| case.name.as_str()).collect();

    names.sort_unstable();
    names.dedup();

    assert_eq!(names.len(), cases.len());
    assert!(cases.iter().any(|case| case.result == "TWDIW_SUCCESS"));
    assert!(cases.iter().any(|case| case.result != "TWDIW_SUCCESS"));
    assert!(cases.iter().any(|case| case.now > i64::from(u32::MAX)));
    assert!(cases.iter().any(|case| case.now < 0));
    assert!(cases.iter().any(|case| case.clock_skew == MAX_CLOCK_SKEW));
}

/// The same text in two normalization forms stays the different bytes it is.
#[test]
fn keeps_the_same_text_in_two_normalization_forms_as_the_different_bytes_it_is() {
    let result = run_case(&get_case("credential_claim_normalization_forms")).credential();
    let credential = result.credential().expect("The case is valid.");
    let [composed, decomposed, mixed] = credential.claims() else {
        panic!("The case has three claims.");
    };

    assert!(composed.value().as_str().is_some());
    assert_ne!(composed.raw_value(), decomposed.raw_value());
    assert_ne!(composed.value(), decomposed.value());
    assert!(composed.raw_value().len() < decomposed.raw_value().len());
    assert_eq!(Some(mixed.name()), decomposed.value().as_str());
    assert_eq!(mixed.value(), composed.value());
}

/// A status list whose compressed data ends early takes the inflater through its `longjmp`,
/// and the next call works.
#[test]
fn leaves_the_inflater_when_its_input_ends_early_and_works_on_the_next_call() {
    let cut_short = get_case("status_list_deflate_stream_cut_short");
    let clear = get_case("status_list_clear");

    for _ in 0..3 {
        let refused = run_case(&cut_short).status_list();
        let accepted = run_case(&clear).status_list();

        assert_eq!(refused.error_name(), "TWDIW_ERROR_DECODING");
        assert!(!refused.valid());
        assert!(refused.set());
        assert_eq!(refused.json(), read_bytes(&cut_short.expected));
        assert!(accepted.valid());
        assert!(!accepted.set());
        assert_eq!(accepted.json(), read_bytes(&clear.expected));
    }
}
