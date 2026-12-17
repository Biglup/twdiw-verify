// \file mod.rs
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

//! Reads the shared test data and runs its cases through the binding.

#![allow(dead_code)]

use std::fs;
use std::iter::Peekable;
use std::path::{Path, PathBuf};
use std::str::Chars;

use twdiw_verify::{
    check_status_list, verify_credential, verify_presentation, CredentialOptions, CredentialResult,
    PresentationOptions, PresentationResult, StatusListOptions, StatusListResult,
};

/// The time the samples of the shared test data are valid at.
pub const NOW: i64 = 1781000000;

/// One case of the shared test data, as testdata/README.md describes it.
#[derive(Debug, Clone)]
pub struct Case {
    pub name: String,
    pub operation: String,
    pub input: String,
    pub now: i64,
    pub clock_skew: u32,
    pub audience: Option<String>,
    pub nonce: Option<String>,
    pub skip_audience_check: bool,
    pub skip_nonce_check: bool,
    pub key: Option<String>,
    pub key_id: Option<String>,
    pub status_list: Option<String>,
    pub status_index: Option<String>,
    pub status_purpose: Option<String>,
    pub result: String,
    pub expected: String,
}

/// What running a case gives.
#[derive(Debug, Clone)]
pub enum CaseResult {
    Credential(CredentialResult),
    Presentation(PresentationResult),
    StatusList(StatusListResult),
}

impl CaseResult {
    /// The document of the result.
    pub fn json(&self) -> &[u8] {
        match self {
            Self::Credential(result) => result.json(),
            Self::Presentation(result) => result.json(),
            Self::StatusList(result) => result.json(),
        }
    }

    /// The document of the result as a `str`.
    pub fn json_text(&self) -> &str {
        match self {
            Self::Credential(result) => result.json_text(),
            Self::Presentation(result) => result.json_text(),
            Self::StatusList(result) => result.json_text(),
        }
    }

    /// The name of the result code.
    pub fn error_name(&self) -> &str {
        match self {
            Self::Credential(result) => result.error_name(),
            Self::Presentation(result) => result.error_name(),
            Self::StatusList(result) => result.error_name(),
        }
    }

    /// Whether the check succeeded.
    pub fn valid(&self) -> bool {
        match self {
            Self::Credential(result) => result.valid(),
            Self::Presentation(result) => result.valid(),
            Self::StatusList(result) => result.valid(),
        }
    }

    /// Whether the result holds what was verified: always for a status list, and only when the
    /// check succeeded for a credential and a presentation.
    pub fn holds_what_was_verified(&self) -> bool {
        match self {
            Self::Credential(result) => result.credential().is_some(),
            Self::Presentation(result) => result.presentation().is_some(),
            Self::StatusList(_) => true,
        }
    }

    /// The result of a credential.
    pub fn credential(self) -> CredentialResult {
        match self {
            Self::Credential(result) => result,
            _ => panic!("The case is not a credential."),
        }
    }

    /// The result of a presentation.
    pub fn presentation(self) -> PresentationResult {
        match self {
            Self::Presentation(result) => result,
            _ => panic!("The case is not a presentation."),
        }
    }

    /// The result of a status list check.
    pub fn status_list(self) -> StatusListResult {
        match self {
            Self::StatusList(result) => result,
            _ => panic!("The case is not a status list."),
        }
    }
}

/// A JSON value of the manifest, which holds objects, arrays, strings, whole numbers and
/// literals.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(i64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Gets a member of an object.
    fn member(&self, name: &str) -> &Json {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(member, _)| member == name)
                .map(|(_, value)| value)
                .unwrap_or_else(|| panic!("The manifest has no member {name}.")),
            _ => panic!("The manifest has another value where an object with {name} is expected."),
        }
    }

    /// Reads a member that is a string.
    fn string(&self, name: &str) -> String {
        self.optional_string(name)
            .unwrap_or_else(|| panic!("The member {name} of the manifest is null."))
    }

    /// Reads a member that is a string or null.
    fn optional_string(&self, name: &str) -> Option<String> {
        match self.member(name) {
            Self::String(string) => Some(string.clone()),
            Self::Null => None,
            _ => panic!("The member {name} of the manifest is not a string."),
        }
    }

    /// Reads a member that is a whole number.
    fn number(&self, name: &str) -> i64 {
        match self.member(name) {
            Self::Number(number) => *number,
            _ => panic!("The member {name} of the manifest is not a number."),
        }
    }

    /// Reads a member that is true or false.
    fn boolean(&self, name: &str) -> bool {
        match self.member(name) {
            Self::Bool(boolean) => *boolean,
            _ => panic!("The member {name} of the manifest is not a boolean."),
        }
    }
}

/// Skips the white space JSON allows between the parts of a value.
fn skip_white_space(characters: &mut Peekable<Chars<'_>>) {
    while characters
        .next_if(|character| " \t\r\n".contains(*character))
        .is_some()
    {}
}

/// Reads a JSON string of the manifest, which starts at the next character.
fn parse_string(characters: &mut Peekable<Chars<'_>>) -> String {
    let mut string = String::new();

    assert_eq!(characters.next(), Some('"'));

    loop {
        match characters
            .next()
            .expect("A string of the manifest does not end.")
        {
            '"' => return string,
            '\\' => match characters.next() {
                Some(escaped @ ('"' | '\\' | '/')) => string.push(escaped),
                other => panic!(
                    "The manifest has an escape sequence this reader does not take: {other:?}."
                ),
            },
            character => string.push(character),
        }
    }
}

/// Reads a JSON value of the manifest, which starts at the next character.
fn parse_json(characters: &mut Peekable<Chars<'_>>) -> Json {
    skip_white_space(characters);

    let value = match characters
        .peek()
        .copied()
        .expect("The manifest ends early.")
    {
        '"' => Json::String(parse_string(characters)),
        '[' => {
            let mut elements = Vec::new();

            characters.next();
            skip_white_space(characters);

            while characters.next_if_eq(&']').is_none() {
                elements.push(parse_json(characters));
                characters.next_if_eq(&',');
            }

            Json::Array(elements)
        }
        '{' => {
            let mut members = Vec::new();

            characters.next();
            skip_white_space(characters);

            while characters.next_if_eq(&'}').is_none() {
                skip_white_space(characters);

                let name = parse_string(characters);

                skip_white_space(characters);
                assert_eq!(characters.next(), Some(':'));
                members.push((name, parse_json(characters)));
                characters.next_if_eq(&',');
            }

            Json::Object(members)
        }
        _ => {
            let mut word = String::new();

            while let Some(character) =
                characters.next_if(|character| !",]} \t\r\n".contains(*character))
            {
                word.push(character);
            }

            match word.as_str() {
                "null" => Json::Null,
                "true" => Json::Bool(true),
                "false" => Json::Bool(false),
                number => Json::Number(number.parse().unwrap_or_else(|_| {
                    panic!("The manifest has a value this reader does not take: {number}.")
                })),
            }
        }
    };

    skip_white_space(characters);

    value
}

/// Finds the folder of the shared test data: the copy a packaged crate carries in its vendor
/// folder, and the folder at the root of the repository in a checkout.
pub fn testdata_folder() -> PathBuf {
    let crate_folder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let vendored = crate_folder.join("vendor/testdata");

    if vendored.is_dir() {
        vendored
    } else {
        crate_folder.join("../../testdata")
    }
}

/// Reads the version of the library from the VERSION file, which lies next to the folder of
/// the shared test data.
pub fn read_version_file() -> String {
    let path = testdata_folder().join("../VERSION");

    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{} cannot be read: {error}.", path.display()))
        .trim()
        .to_owned()
}

/// Reads the bytes of the value a file of the shared test data holds: the bytes of the file
/// but for the single line feed it ends with.
pub fn read_bytes(path: &str) -> Vec<u8> {
    let path = testdata_folder().join(path);
    let mut content = fs::read(&path)
        .unwrap_or_else(|error| panic!("{} cannot be read: {error}.", path.display()));

    assert_eq!(
        content.pop(),
        Some(b'\n'),
        "{} does not end with a line feed.",
        path.display()
    );

    content
}

/// Reads the value a file of the shared test data holds as a `String`.
pub fn read_text(path: &str) -> String {
    String::from_utf8(read_bytes(path)).unwrap_or_else(|_| panic!("{path} is not UTF-8."))
}

/// Reads the cases of the shared test data, in the order of the manifest.
pub fn read_cases() -> Vec<Case> {
    let manifest = read_text("manifest.json");
    let mut characters = manifest.chars().peekable();
    let document = parse_json(&mut characters);

    assert_eq!(
        characters.next(),
        None,
        "The manifest holds more than one value."
    );

    let Json::Array(cases) = document.member("cases") else {
        panic!("The cases of the manifest are not an array.");
    };

    cases
        .iter()
        .map(|case| Case {
            name: case.string("name"),
            operation: case.string("operation"),
            input: case.string("input"),
            now: case.number("now"),
            clock_skew: u32::try_from(case.number("clock_skew"))
                .expect("A clock skew has 32 bits."),
            audience: case.optional_string("audience"),
            nonce: case.optional_string("nonce"),
            skip_audience_check: case.boolean("skip_audience_check"),
            skip_nonce_check: case.boolean("skip_nonce_check"),
            key: case.optional_string("key"),
            key_id: case.optional_string("key_id"),
            status_list: case.optional_string("status_list"),
            status_index: case.optional_string("status_index"),
            status_purpose: case.optional_string("status_purpose"),
            result: case.string("result"),
            expected: case.string("expected"),
        })
        .collect()
}

/// Finds a case of the shared test data by its name.
pub fn get_case(name: &str) -> Case {
    read_cases()
        .into_iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("The shared test data has no case named {name}."))
}

/// Gives the member of a case that its operation always has.
fn required<'a>(member: &'a Option<String>, name: &str) -> &'a str {
    member
        .as_deref()
        .unwrap_or_else(|| panic!("The case has no {name}."))
}

/// Runs a case through the function of the binding its operation names, with its texts as
/// `str`.
pub fn run_case(case: &Case) -> CaseResult {
    run_case_at(case, case.now)
}

/// Runs a case at another time than its own.
pub fn run_case_at(case: &Case, now: i64) -> CaseResult {
    let text = read_text(&case.input);

    match case.operation.as_str() {
        "credential" => CaseResult::Credential(
            verify_credential(
                &text,
                &CredentialOptions::new()
                    .now(now)
                    .clock_skew(case.clock_skew),
            )
            .expect("A case is not misuse."),
        ),
        "presentation" => {
            let mut options = PresentationOptions::new()
                .skip_audience_check(case.skip_audience_check)
                .skip_nonce_check(case.skip_nonce_check)
                .now(now)
                .clock_skew(case.clock_skew);

            if let Some(audience) = &case.audience {
                options = options.audience(audience);
            }

            if let Some(nonce) = &case.nonce {
                options = options.nonce(nonce);
            }

            CaseResult::Presentation(
                verify_presentation(&text, &options).expect("A case is not misuse."),
            )
        }
        "status_list" => {
            let key = read_text(required(&case.key, "key"));
            let mut options = StatusListOptions::new()
                .now(now)
                .clock_skew(case.clock_skew);

            if let Some(key_id) = &case.key_id {
                options = options.key_id(key_id);
            }

            CaseResult::StatusList(
                check_status_list(
                    &text,
                    &key,
                    required(&case.status_list, "status_list"),
                    required(&case.status_index, "status_index"),
                    required(&case.status_purpose, "status_purpose"),
                    &options,
                )
                .expect("A case is not misuse."),
            )
        }
        operation => panic!("The shared test data has a case with the operation {operation}."),
    }
}
