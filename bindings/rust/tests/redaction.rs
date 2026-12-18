// \file redaction.rs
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

//! Tests that a result writes nothing a credential discloses when it is printed, however it is
//! held.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::fmt::{Debug, Display, Write};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use common::{get_case, run_case};
use twdiw_verify::{Credential, CredentialResult, PresentationResult, StatusListResult};

/// Number of ways [`hold`] holds a result.
const HOLDINGS: usize = 16;

/// The length in bytes of the shortest name of a claim that is searched for. The shorter names
/// of the shared test data, name and level, are words a result prints as labels.
const SHORTEST_NAME: usize = 8;

/// A way of printing a value with its `Debug` implementation.
type Rendering = (&'static str, fn(&dyn Debug) -> String);

/// The ways a value is printed with its `Debug` implementation: the forms `{:?}` takes, with
/// the flags that print numbers as hexadecimal digits, `{:#?}`, which is what `dbg!` writes,
/// and `write!` into a `String`.
const RENDERINGS: [Rendering; 9] = [
    ("{:?}", |value| format!("{value:?}")),
    ("{:#?}", |value| format!("{value:#?}")),
    ("{:x?}", |value| format!("{value:x?}")),
    ("{:X?}", |value| format!("{value:X?}")),
    ("{:#x?}", |value| format!("{value:#x?}")),
    ("{:#X?}", |value| format!("{value:#X?}")),
    ("{:>300.2?}", |value| format!("{value:>300.2?}")),
    ("{:#?} as dbg! writes it", |value| {
        format!("[{}:{}] {} = {:#?}", file!(), line!(), "value", value)
    }),
    ("write! with {:?}", |value| {
        let mut written = String::new();

        write!(written, "{value:?}").expect("Writing to a String does not fail.");

        written
    }),
];

/// A way of printing a value with its `Display` implementation.
type DisplayRendering = (&'static str, fn(&dyn Display) -> String);

/// The ways a value is printed with its `Display` implementation: `{}` on its own and with a
/// width and a precision, `to_string` and `write!` into a `String`.
const DISPLAY_RENDERINGS: [DisplayRendering; 4] = [
    ("{}", |value| format!("{value}")),
    ("{:>300.200}", |value| format!("{value:>300.200}")),
    ("to_string", |value| value.to_string()),
    ("write! with {}", |value| {
        let mut written = String::new();

        write!(written, "{value}").expect("Writing to a String does not fail.");

        written
    }),
];

/// A value an application logs, with a result in one of its fields.
#[allow(dead_code)]
#[derive(Debug)]
struct Context<T> {
    count: u32,
    result: T,
}

/// One of the outcomes an application has, with a result in it.
#[allow(dead_code)]
#[derive(Debug)]
enum Event<T> {
    Verified(T),
    Checked { result: T },
}

/// One way a result is held by the value that is printed.
struct Held<'a> {
    how: &'static str,
    value: Box<dyn Debug + 'a>,
}

/// Gives every way a result is held: on its own, behind a reference and the smart pointers, in
/// the types of the standard library that hold a value, and in the fields of a struct and of
/// an enum with a derived `Debug`.
fn hold<'a, T: Debug + Clone + 'a>(result: &'a T) -> Vec<Held<'a>> {
    let holds: Vec<(&'static str, Box<dyn Debug + 'a>)> = vec![
        ("a value", Box::new(result.clone())),
        ("a reference", Box::new(result)),
        ("a box", Box::new(Box::new(result.clone()))),
        ("a counted pointer", Box::new(Rc::new(result.clone()))),
        (
            "a shared pointer to a mutex",
            Box::new(Arc::new(Mutex::new(result.clone()))),
        ),
        ("an option", Box::new(Some(result.clone()))),
        (
            "the value of a result",
            Box::new(Ok::<T, String>(result.clone())),
        ),
        (
            "the error of a result",
            Box::new(Err::<u32, T>(result.clone())),
        ),
        ("a vector", Box::new(vec![result.clone()])),
        ("an array of references", Box::new([result, result])),
        ("a tuple", Box::new((1, result.clone(), "context"))),
        (
            "the value of a hash map",
            Box::new(HashMap::from([("result", result.clone())])),
        ),
        (
            "the value of an ordered map",
            Box::new(BTreeMap::from([(1, Some(result))])),
        ),
        (
            "a field of a struct",
            Box::new(Context {
                count: 1,
                result: result.clone(),
            }),
        ),
        (
            "a field of a struct in a field of a struct",
            Box::new(Context {
                count: 1,
                result: Context {
                    count: 2,
                    result: Box::new(result),
                },
            }),
        ),
        (
            "the variants of an enum",
            Box::new((Event::Verified(result.clone()), Event::Checked { result })),
        ),
    ];

    assert_eq!(holds.len(), HOLDINGS);

    holds
        .into_iter()
        .map(|(how, value)| Held { how, value })
        .collect()
}

/// Gives every way a result is held by a value that has a `Display` implementation: on its
/// own, behind a reference and behind the smart pointers.
fn hold_for_display<'a, T: Display + Clone + 'a>(result: &'a T) -> Vec<Box<dyn Display + 'a>> {
    vec![
        Box::new(result.clone()),
        Box::new(result),
        Box::new(Box::new(result.clone())),
        Box::new(Rc::new(result.clone())),
        Box::new(Arc::new(result.clone())),
    ]
}

/// Leaves the white space out of what was printed, so that a list `{:#?}` writes one element
/// to a line is searched as the list `{:?}` writes.
fn without_white_space(printed: &str) -> String {
    printed
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

/// Gives the forms a text can be printed in: the text itself, the text with its characters
/// escaped, and its bytes as a list of decimal numbers and of hexadecimal digits, as `{:?}`,
/// `{:x?}` and `{:X?}` write a slice of bytes, and as hexadecimal digits with nothing between
/// them. The lists are given without white space.
fn forms(text: &str) -> Vec<String> {
    let join = |numbers: Vec<String>| numbers.join(",");
    let bytes = text.as_bytes();

    vec![
        text.to_owned(),
        without_white_space(text),
        text.escape_debug().to_string(),
        text.escape_default().to_string(),
        text.escape_unicode().to_string(),
        join(bytes.iter().map(|byte| byte.to_string()).collect()),
        join(bytes.iter().map(|byte| format!("{byte:x}")).collect()),
        join(bytes.iter().map(|byte| format!("{byte:X}")).collect()),
        join(bytes.iter().map(|byte| format!("{byte:#x}")).collect()),
        join(bytes.iter().map(|byte| format!("{byte:#X}")).collect()),
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<String>>()
            .concat(),
        bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<String>>()
            .concat(),
    ]
}

/// Texts that must not be printed.
struct Sensitive {
    texts: Vec<String>,
}

impl Sensitive {
    /// Gives what a document and the credentials read from it disclose: the document as a
    /// whole and, of each credential, the issuer, the holder, the key of the holder, the
    /// identifier, the value of every claim and the name of every claim that is not shorter
    /// than [`SHORTEST_NAME`].
    fn of(document: &str, credentials: &[Credential]) -> Self {
        let mut texts = vec![document.to_owned()];

        for credential in credentials {
            texts.extend([
                credential.issuer().to_owned(),
                credential.subject().to_owned(),
                credential.holder_public_key().to_owned(),
                credential.id().to_owned(),
            ]);

            for claim in credential.claims() {
                if claim.name().len() >= SHORTEST_NAME {
                    texts.push(claim.name().to_owned());
                }

                texts.push(claim.raw_value().trim_matches('"').to_owned());
            }
        }

        Self { texts }
    }

    /// Finds the first sensitive text that is in what was printed, in any of its forms.
    fn find_in(&self, printed: &str) -> Option<String> {
        let compact = without_white_space(printed);

        self.texts
            .iter()
            .flat_map(|text| forms(text))
            .find(|form| printed.contains(form.as_str()) || compact.contains(form.as_str()))
    }
}

/// A result of one kind, every way it is held and what it must not disclose.
struct Subject<'a> {
    kind: &'static str,
    holds: Vec<Held<'a>>,
    displayed: Vec<Box<dyn Display + 'a>>,
    sensitive: Sensitive,
}

/// The valid results of the shared test data, one of each kind.
struct Results {
    credential: CredentialResult,
    presentation: PresentationResult,
    status_list: StatusListResult,
}

impl Results {
    /// Verifies the credential, the presentation and the status list of the shared test data.
    fn verify() -> Self {
        let results = Self {
            credential: run_case(&get_case("credential_valid")).credential(),
            presentation: run_case(&get_case("presentation_valid")).presentation(),
            status_list: run_case(&get_case("status_list_set")).status_list(),
        };

        assert!(results.credential.valid());
        assert!(results.presentation.valid());
        assert!(results.status_list.valid());

        results
    }

    /// Gives each result with the ways it is held and what it must not disclose. A status
    /// list result discloses no claim, and what it must not write is its document.
    fn subjects(&self) -> Vec<Subject<'_>> {
        let credential = self.credential.credential().expect("The result is valid.");
        let presentation = self
            .presentation
            .presentation()
            .expect("The result is valid.");
        let mut presented =
            Sensitive::of(self.presentation.json_text(), presentation.credentials());

        presented.texts.extend([
            presentation.holder().to_owned(),
            presentation.holder_public_key().to_owned(),
            presentation.id().to_owned(),
            presentation.audience().to_owned(),
            presentation.nonce().to_owned(),
        ]);

        vec![
            Subject {
                kind: "a credential result",
                holds: hold(&self.credential),
                displayed: hold_for_display(&self.credential),
                sensitive: Sensitive::of(
                    self.credential.json_text(),
                    std::slice::from_ref(credential),
                ),
            },
            Subject {
                kind: "a presentation result",
                holds: hold(&self.presentation),
                displayed: hold_for_display(&self.presentation),
                sensitive: presented,
            },
            Subject {
                kind: "a status list result",
                holds: hold(&self.status_list),
                displayed: hold_for_display(&self.status_list),
                sensitive: Sensitive::of(self.status_list.json_text(), &[]),
            },
        ]
    }
}

/// The search the other tests rely on finds a claim, an identifier and the document in what
/// every rendering prints for a value that does not hide them, as text and as bytes.
#[test]
fn finds_what_a_printed_credential_discloses() {
    let results = Results::verify();
    let credential = results
        .credential
        .credential()
        .expect("The result is valid.");
    let sensitive = Sensitive::of(
        results.credential.json_text(),
        std::slice::from_ref(credential),
    );

    assert_eq!(sensitive.texts.len(), 9);
    assert!(sensitive.texts.contains(&"王小明".to_owned()));
    assert!(sensitive.texts.contains(&"memberId".to_owned()));

    for (how, render) in RENDERINGS {
        let printed = render(credential);

        for text in &sensitive.texts[1..] {
            assert!(
                printed.contains(text.as_str()),
                "{text} is not found in what {how} prints for a credential"
            );
        }

        for text in &sensitive.texts {
            let alone = Sensitive {
                texts: vec![text.clone()],
            };
            let as_text = Context {
                count: 1,
                result: text.as_str(),
            };
            let as_bytes = Context {
                count: 1,
                result: text.as_bytes(),
            };

            assert!(
                alone.find_in(&render(&as_text)).is_some(),
                "{text} is not found in what {how} prints for it"
            );
            assert!(
                alone.find_in(&render(&as_bytes)).is_some(),
                "{text} is not found in what {how} prints for its bytes"
            );
        }
    }
}

/// No rendering of `Debug` writes anything a credential discloses, for each kind of result and
/// every way it is held.
#[test]
fn prints_nothing_a_result_discloses_however_it_is_held() {
    let results = Results::verify();
    let mut combinations = 0;
    let mut leaks = Vec::new();

    for subject in results.subjects() {
        for held in &subject.holds {
            for (how, render) in RENDERINGS {
                let printed = render(held.value.as_ref());

                if let Some(found) = subject.sensitive.find_in(&printed) {
                    let found: String = found.chars().take(40).collect();

                    leaks.push(format!(
                        "{how} for {} as {} writes {found}",
                        subject.kind, held.how
                    ));
                }

                combinations += 1;
            }
        }
    }

    assert_eq!(combinations, 3 * HOLDINGS * RENDERINGS.len());
    assert!(
        leaks.is_empty(),
        "{} of {combinations} combinations disclose something:\n{}",
        leaks.len(),
        leaks.join("\n")
    );
}

/// No rendering of `Display` writes anything a credential discloses, for each kind of result
/// and every way it is held.
#[test]
fn displays_nothing_a_result_discloses_however_it_is_held() {
    let results = Results::verify();
    let mut combinations = 0;

    for subject in results.subjects() {
        for held in &subject.displayed {
            for (how, render) in DISPLAY_RENDERINGS {
                let printed = render(held.as_ref());

                assert_eq!(
                    subject.sensitive.find_in(&printed),
                    None,
                    "{how} for {} writes {printed}",
                    subject.kind
                );

                combinations += 1;
            }
        }
    }

    assert_eq!(combinations, 3 * 5 * DISPLAY_RENDERINGS.len());
}

/// `Debug` and `Display` give the type, the validity, the name of the result code and the
/// result code, in the forms the documentation shows.
#[test]
fn prints_a_result_as_its_type_and_its_result_code() {
    let results = Results::verify();
    let refused = run_case(&get_case("credential_expired")).credential();

    assert_eq!(
        format!("{:?}", results.credential),
        r#"CredentialResult { valid: true, error_name: "TWDIW_SUCCESS", error_code: 0, .. }"#
    );
    assert_eq!(
        format!("{refused:?}"),
        r#"CredentialResult { valid: false, error_name: "TWDIW_ERROR_EXPIRED", error_code: 10, .. }"#
    );
    assert_eq!(
        format!("{:?}", results.presentation),
        r#"PresentationResult { valid: true, error_name: "TWDIW_SUCCESS", error_code: 0, .. }"#
    );
    assert_eq!(
        format!("{:?}", results.status_list),
        r#"StatusListResult { valid: true, error_name: "TWDIW_SUCCESS", error_code: 0, .. }"#
    );
    assert_eq!(
        format!("{refused:#?}"),
        "CredentialResult {\n    valid: false,\n    error_name: \"TWDIW_ERROR_EXPIRED\",\n    error_code: 10,\n    ..\n}"
    );
    assert_eq!(
        results.credential.to_string(),
        "CredentialResult { valid: true, error_name: TWDIW_SUCCESS, error_code: 0 }"
    );
    assert_eq!(
        refused.to_string(),
        "CredentialResult { valid: false, error_name: TWDIW_ERROR_EXPIRED, error_code: 10 }"
    );
    assert_eq!(
        results.presentation.to_string(),
        "PresentationResult { valid: true, error_name: TWDIW_SUCCESS, error_code: 0 }"
    );
    assert_eq!(
        results.status_list.to_string(),
        "StatusListResult { valid: true, error_name: TWDIW_SUCCESS, error_code: 0 }"
    );
}

/// A clone of a result prints as the result does, and what `into_credential` and
/// `into_presentation` hand over is the verified data, which discloses.
#[test]
fn keeps_a_copy_of_a_result_safe_and_hands_over_what_discloses_only_when_asked() {
    let results = Results::verify();
    let subjects = results.subjects();
    let copy = results.credential.clone();

    assert_eq!(format!("{copy:?}"), format!("{:?}", results.credential));
    assert_eq!(copy.to_string(), results.credential.to_string());
    assert_eq!(subjects[0].sensitive.find_in(&format!("{copy:#?}")), None);

    let credential = copy.into_credential().expect("The result is valid.");
    let presentation = results
        .presentation
        .clone()
        .into_presentation()
        .expect("The result is valid.");

    assert!(subjects[0]
        .sensitive
        .find_in(&format!("{credential:?}"))
        .is_some());
    assert!(subjects[1]
        .sensitive
        .find_in(&format!("{presentation:?}"))
        .is_some());
}
