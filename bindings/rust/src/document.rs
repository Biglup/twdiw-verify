// \file document.rs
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

//! Reads the JSON documents the library writes into the typed results.
//!
//! A document has no white space outside its strings and its members always come in the same
//! order, see `twdiw/simple/simple.h`. It is split into the JSON texts of its parts here, so
//! that the value of a claim is also given out as the text the issuer wrote.

use crate::types::{
    Claim, Credential, CredentialResult, Outcome, Presentation, PresentationResult, StatusEntry,
    StatusListResult, Value,
};

/// The deepest nesting of arrays and objects the value of a claim has, which the library names
/// `TWDIW_SIMPLE_MAX_CLAIM_DEPTH`. The library refuses a credential with a claim nested deeper.
const MAX_CLAIM_DEPTH: usize = 32;

/// A document that is not what the library writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

/// What reading a part of a document gives.
type Read<T> = Result<T, Malformed>;

/// The members of a JSON object of a document: the name of each and the JSON text of its
/// value, in the order they were written.
struct Members<'a>(Vec<(String, &'a str)>);

impl<'a> Members<'a> {
    /// Gets the JSON text of the value of a member.
    fn text(&self, name: &str) -> Read<&'a str> {
        self.0
            .iter()
            .find(|(member, _)| member == name)
            .map(|(_, text)| *text)
            .ok_or(Malformed)
    }

    /// Reads a member whose value is a string.
    fn string(&self, name: &str) -> Read<String> {
        read_string(self.text(name)?)
    }

    /// Reads a member whose value is `true` or `false`.
    fn boolean(&self, name: &str) -> Read<bool> {
        match self.text(name)? {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(Malformed),
        }
    }

    /// Reads a member whose value is a whole number, such as a time or a result code. The
    /// library writes it in full, so no digit is lost.
    fn integer<T: std::str::FromStr>(&self, name: &str) -> Read<T> {
        let text = self.text(name)?;

        if !is_number(text) {
            return Err(Malformed);
        }

        text.parse().map_err(|_| Malformed)
    }
}

/// Gets the byte at a position of a text.
fn byte_at(text: &str, position: usize) -> Read<u8> {
    text.as_bytes().get(position).copied().ok_or(Malformed)
}

/// Finds the end of a JSON string that starts at a position: the position after the quotation
/// mark that closes it.
fn skip_string(text: &str, start: usize) -> Read<usize> {
    if byte_at(text, start)? != b'"' {
        return Err(Malformed);
    }

    let mut position = start + 1;

    loop {
        match byte_at(text, position)? {
            b'"' => return Ok(position + 1),
            b'\\' => position += 2,
            _ => position += 1,
        }
    }
}

/// Finds the end of a JSON value that starts at a position: the position after its last
/// character.
fn skip_value(text: &str, start: usize) -> Read<usize> {
    let bytes = text.as_bytes();
    let first = byte_at(text, start)?;

    if first == b'"' {
        return skip_string(text, start);
    }

    if first != b'[' && first != b'{' {
        let length = bytes[start..]
            .iter()
            .position(|byte| matches!(byte, b',' | b']' | b'}'))
            .unwrap_or(bytes.len() - start);

        return if length == 0 {
            Err(Malformed)
        } else {
            Ok(start + length)
        };
    }

    let mut position = start + 1;
    let mut depth = 1_usize;

    while depth > 0 {
        match byte_at(text, position)? {
            b'"' => position = skip_string(text, position)?,
            b'[' | b'{' => {
                depth += 1;
                position += 1;
            }
            b']' | b'}' => {
                depth -= 1;
                position += 1;
            }
            _ => position += 1,
        }
    }

    Ok(position)
}

/// Finds where the element or the member after a value starts, given the position the value
/// ends at: after a comma, or at the bracket that closes the array or the object.
fn skip_separator(text: &str, end: usize, closing: u8) -> Read<usize> {
    match byte_at(text, end)? {
        b',' if byte_at(text, end + 1)? != closing => Ok(end + 1),
        byte if byte == closing => Ok(end),
        _ => Err(Malformed),
    }
}

/// Checks that a text starts and ends with the brackets of an array or of an object, and gives
/// the position of the closing one.
fn find_closing(text: &str, opening: u8, closing: u8) -> Read<usize> {
    let bytes = text.as_bytes();

    if bytes.len() < 2 || bytes[0] != opening || bytes[bytes.len() - 1] != closing {
        return Err(Malformed);
    }

    Ok(bytes.len() - 1)
}

/// Splits the JSON text of an array into the JSON texts of its elements.
fn read_elements(text: &str) -> Read<Vec<&str>> {
    let last = find_closing(text, b'[', b']')?;
    let mut elements = Vec::new();
    let mut position = 1;

    while position < last {
        let end = skip_value(text, position)?;

        elements.push(text.get(position..end).ok_or(Malformed)?);
        position = skip_separator(text, end, b']')?;
    }

    if position == last {
        Ok(elements)
    } else {
        Err(Malformed)
    }
}

/// Splits the JSON text of an object into its members.
fn read_members(text: &str) -> Read<Members<'_>> {
    let last = find_closing(text, b'{', b'}')?;
    let mut members = Vec::new();
    let mut position = 1;

    while position < last {
        let name_end = skip_string(text, position)?;

        if byte_at(text, name_end)? != b':' {
            return Err(Malformed);
        }

        let value_end = skip_value(text, name_end + 1)?;
        let name = read_string(text.get(position..name_end).ok_or(Malformed)?)?;

        members.push((name, text.get(name_end + 1..value_end).ok_or(Malformed)?));
        position = skip_separator(text, value_end, b'}')?;
    }

    if position == last {
        Ok(Members(members))
    } else {
        Err(Malformed)
    }
}

/// Reads the four hexadecimal digits of a `\u` escape sequence as a UTF-16 code unit.
fn read_code_unit(characters: &mut std::str::Chars<'_>) -> Read<u32> {
    let mut unit = 0;

    for _ in 0..4 {
        unit = unit * 16
            + characters
                .next()
                .and_then(|digit| digit.to_digit(16))
                .ok_or(Malformed)?;
    }

    Ok(unit)
}

/// Reads what follows `\u` in a string: one character, which takes a second escape sequence
/// when the first one is the high half of a surrogate pair.
fn read_unicode_escape(characters: &mut std::str::Chars<'_>) -> Read<char> {
    let high = read_code_unit(characters)?;

    if !(0xD800..0xDC00).contains(&high) {
        return char::from_u32(high).ok_or(Malformed);
    }

    if characters.next() != Some('\\') || characters.next() != Some('u') {
        return Err(Malformed);
    }

    let low = read_code_unit(characters)?;

    if !(0xDC00..0xE000).contains(&low) {
        return Err(Malformed);
    }

    char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)).ok_or(Malformed)
}

/// Reads the JSON text of a string, decoding its escape sequences.
fn read_string(text: &str) -> Read<String> {
    let inside = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or(Malformed)?;
    let mut string = String::with_capacity(inside.len());
    let mut characters = inside.chars();

    while let Some(character) = characters.next() {
        match character {
            '"' => return Err(Malformed),
            '\\' => string.push(match characters.next().ok_or(Malformed)? {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => read_unicode_escape(&mut characters)?,
                _ => return Err(Malformed),
            }),
            _ => string.push(character),
        }
    }

    Ok(string)
}

/// Counts the decimal digits a text starts with.
fn count_digits(text: &[u8]) -> usize {
    text.iter().take_while(|byte| byte.is_ascii_digit()).count()
}

/// Tells whether a text is a JSON number, and nothing else the number reader of the language
/// would take, such as `inf` or `+1`.
fn is_number(text: &str) -> bool {
    let mut rest = text.as_bytes();

    rest = rest.strip_prefix(b"-").unwrap_or(rest);

    let digits = count_digits(rest);

    if digits == 0 || (digits > 1 && rest[0] == b'0') {
        return false;
    }

    rest = &rest[digits..];

    if let Some(fraction) = rest.strip_prefix(b".") {
        let digits = count_digits(fraction);

        if digits == 0 {
            return false;
        }

        rest = &fraction[digits..];
    }

    if let Some(exponent) = rest.strip_prefix(b"e").or_else(|| rest.strip_prefix(b"E")) {
        let exponent = exponent
            .strip_prefix(b"+")
            .or_else(|| exponent.strip_prefix(b"-"))
            .unwrap_or(exponent);
        let digits = count_digits(exponent);

        if digits == 0 {
            return false;
        }

        rest = &exponent[digits..];
    }

    rest.is_empty()
}

/// Reads the JSON text of a number: as an `i64` when it is a whole number that fits in one,
/// and as the nearest `f64` otherwise.
fn read_number(text: &str) -> Read<Value> {
    if !is_number(text) {
        return Err(Malformed);
    }

    if let Ok(number) = text.parse() {
        return Ok(Value::Integer(number));
    }

    text.parse().map(Value::Float).map_err(|_| Malformed)
}

/// Reads a JSON text into a value.
///
/// `depth` is the number of arrays and objects of the value of the claim the text is inside
/// of. The reader calls itself for each of them, and the limit of the library on their nesting
/// keeps that within a stack of any size, also for a document the library should not have
/// written.
fn read_value(text: &str, depth: usize) -> Read<Value> {
    let first = byte_at(text, 0)?;

    if matches!(first, b'[' | b'{') && depth == MAX_CLAIM_DEPTH {
        return Err(Malformed);
    }

    match first {
        b'"' => read_string(text).map(Value::String),
        b'[' => read_elements(text)?
            .into_iter()
            .map(|element| read_value(element, depth + 1))
            .collect::<Read<_>>()
            .map(Value::Array),
        b'{' => read_members(text)?
            .0
            .into_iter()
            .map(|(name, value)| Ok((name, read_value(value, depth + 1)?)))
            .collect::<Read<_>>()
            .map(Value::Object),
        _ => match text {
            "null" => Ok(Value::Null),
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => read_number(text),
        },
    }
}

/// Reads a document: the members every document starts with, and whatever `read` gets from
/// the others, which is told whether the document says the check succeeded.
///
/// The document is moved into the outcome, not copied.
fn read_document<T>(
    json: String,
    read: impl FnOnce(&Members<'_>, bool) -> Read<T>,
) -> Read<(Outcome, T)> {
    let members = read_members(&json)?;
    let valid = members.boolean("valid")?;
    let error_name = members.string("error")?;
    let error_code = members.integer("error_code")?;
    let message = members.string("message")?;
    let rest = read(&members, valid)?;

    Ok((
        Outcome {
            valid,
            error_name,
            error_code,
            message,
            json,
        },
        rest,
    ))
}

/// Reads one claim, keeping its value as text as well.
fn read_claim(text: &str) -> Read<Claim> {
    let members = read_members(text)?;
    let raw_value = members.text("value")?;

    Ok(Claim {
        name: members.string("name")?,
        value: read_value(raw_value, 0)?,
        raw_value: raw_value.to_owned(),
    })
}

/// Reads one status entry.
fn read_status_entry(text: &str) -> Read<StatusEntry> {
    let members = read_members(text)?;

    Ok(StatusEntry {
        list: members.string("list")?,
        index: members.string("index")?,
        purpose: members.string("purpose")?,
    })
}

/// Reads the elements of a member whose value is an array, each with the same reader.
fn read_each<T>(members: &Members<'_>, name: &str, read: impl Fn(&str) -> Read<T>) -> Read<Vec<T>> {
    read_elements(members.text(name)?)?
        .into_iter()
        .map(read)
        .collect()
}

/// Reads the members of a credential: of the document of a credential, or of one credential
/// of a presentation.
fn read_credential(members: &Members<'_>) -> Read<Credential> {
    let schema = members.text("schema")?;

    Ok(Credential {
        issuer: members.string("issuer")?,
        subject: members.string("subject")?,
        id: members.string("id")?,
        not_before: members.integer("not_before")?,
        expires_at: members.integer("expires_at")?,
        types: read_each(members, "types", read_string)?,
        schema: if schema == "null" {
            None
        } else {
            Some(read_string(schema)?)
        },
        status: read_each(members, "status", read_status_entry)?,
        holder_public_key: members.string("holder_public_key")?,
        claims: read_each(members, "claims", read_claim)?,
    })
}

/// Reads the members of a presentation.
fn read_presentation(members: &Members<'_>) -> Read<Presentation> {
    Ok(Presentation {
        holder: members.string("holder")?,
        audience: members.string("audience")?,
        nonce: members.string("nonce")?,
        id: members.string("id")?,
        not_before: members.integer("not_before")?,
        expires_at: members.integer("expires_at")?,
        holder_public_key: members.string("holder_public_key")?,
        credentials: read_each(members, "credentials", |text| {
            read_credential(&read_members(text)?)
        })?,
    })
}

/// Reads the document the library writes for a credential.
pub(crate) fn read_credential_document(json: String) -> Read<CredentialResult> {
    let (outcome, credential) = read_document(json, |members, valid| {
        valid.then(|| read_credential(members)).transpose()
    })?;

    Ok(CredentialResult {
        outcome,
        credential,
    })
}

/// Reads the document the library writes for a presentation.
pub(crate) fn read_presentation_document(json: String) -> Read<PresentationResult> {
    let (outcome, presentation) = read_document(json, |members, valid| {
        valid.then(|| read_presentation(members)).transpose()
    })?;

    Ok(PresentationResult {
        outcome,
        presentation,
    })
}

/// Reads the document the library writes for a status list check.
pub(crate) fn read_status_list_document(json: String) -> Read<StatusListResult> {
    let (outcome, set) = read_document(json, |members, _| members.boolean("set"))?;

    Ok(StatusListResult { outcome, set })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failure document as the library writes it.
    const REFUSED: &str =
        r#"{"valid":false,"error":"TWDIW_ERROR_EXPIRED","error_code":12,"message":"Expired."}"#;

    /// A document of a valid credential in the form the library writes, with a claim of every
    /// kind of value.
    const ACCEPTED: &str = concat!(
        r#"{"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation.","#,
        r#""issuer":"did:key:issuer","subject":"did:key:subject","id":"urn:id","not_before":1767225600,"#,
        r#""expires_at":1798761599,"types":["VerifiableCredential"],"schema":null,"#,
        r#""status":[{"list":"https://issuer.example/r0","index":"7","purpose":"revocation"}],"#,
        r#""holder_public_key":"00ff","claims":[{"name":"name","value":"王\u5c0f\"明"},"#,
        r#"{"name":"nested","value":{"a":[1,-2.5e3,true,null,{"b":[]}],"a":"}]"}}]}"#
    );

    /// Reads the JSON text of the value of a claim.
    fn read_claim_value(text: &str) -> Read<Value> {
        read_value(text, 0)
    }

    /// Wraps a number in arrays, one inside the other.
    fn nest(arrays: usize) -> String {
        format!("{}1{}", "[".repeat(arrays), "]".repeat(arrays))
    }

    /// A string keeps what its escape sequences stand for.
    #[test]
    fn decodes_the_escape_sequences_of_a_string() {
        assert_eq!(
            read_string(r#""a\"\\\/\b\f\n\r\tAé王🙂z""#),
            Ok("a\"\\/\u{8}\u{c}\n\r\tA\u{e9}\u{738b}\u{1f642}z".to_owned())
        );
        assert_eq!(read_string(r#""王小明""#), Ok("王小明".to_owned()));
        assert_eq!(read_string(r#""""#), Ok(String::new()));
    }

    /// A text that is not one whole string is not read as one.
    #[test]
    fn refuses_what_is_not_a_string() {
        let texts = [
            "",
            "\"",
            "abc",
            r#""a"b""#,
            r#""\x""#,
            r#""\u12""#,
            r#""\ud800""#,
            r#""\ud800A""#,
            r#""\udc00""#,
            r#""\"#,
        ];

        for text in texts {
            assert_eq!(read_string(text), Err(Malformed), "{text}");
        }
    }

    /// A number is an integer when it fits in one and is written as one, and a float otherwise.
    #[test]
    fn reads_numbers_without_inventing_digits() {
        assert_eq!(read_claim_value("0"), Ok(Value::Integer(0)));
        assert_eq!(read_claim_value("-0"), Ok(Value::Integer(0)));
        assert_eq!(
            read_claim_value("9223372036854775807"),
            Ok(Value::Integer(i64::MAX))
        );
        assert_eq!(
            read_claim_value("-9223372036854775808"),
            Ok(Value::Integer(i64::MIN))
        );
        assert_eq!(
            read_claim_value("9223372036854775808"),
            Ok(Value::Float(9223372036854775808.0))
        );
        assert_eq!(
            read_claim_value("123456789012345678901234567890"),
            Ok(Value::Float(1.2345678901234568e29))
        );
        assert_eq!(read_claim_value("1e999"), Ok(Value::Float(f64::INFINITY)));
        assert_eq!(read_claim_value("-1E-400"), Ok(Value::Float(-0.0)));
        assert_eq!(read_claim_value("1.0E+2"), Ok(Value::Float(100.0)));
        assert_eq!(read_claim_value("0.1"), Ok(Value::Float(0.1)));
    }

    /// The number reader of the language takes texts JSON does not, which are refused.
    #[test]
    fn refuses_what_is_not_a_json_number() {
        let texts = [
            "inf", "NaN", "+1", "01", "1.", ".5", "1e", "1e+", "-", "0x10", "1 ", "nul", "True",
        ];

        for text in texts {
            assert_eq!(read_claim_value(text), Err(Malformed), "{text}");
        }
    }

    /// An object keeps its members in order, also one whose name is repeated.
    #[test]
    fn keeps_the_order_and_the_repeated_names_of_an_object() {
        assert_eq!(
            read_claim_value(r#"{"a":1,"a":[true,null,"}"],"b":{"a\"":{}}}"#),
            Ok(Value::Object(vec![
                ("a".to_owned(), Value::Integer(1)),
                (
                    "a".to_owned(),
                    Value::Array(vec![
                        Value::Bool(true),
                        Value::Null,
                        Value::String("}".to_owned())
                    ])
                ),
                (
                    "b".to_owned(),
                    Value::Object(vec![("a\"".to_owned(), Value::Object(Vec::new()))])
                ),
            ]))
        );
        assert_eq!(read_claim_value("[]"), Ok(Value::Array(Vec::new())));
    }

    /// An array or an object that is cut short or has a stray comma is not read.
    #[test]
    fn refuses_arrays_and_objects_that_are_not_well_formed() {
        let texts = [
            "[",
            "[1",
            "[1,",
            "[1,]",
            "[,1]",
            "[1 2]",
            "[1]]",
            "{",
            r#"{"a"}"#,
            r#"{"a":}"#,
            r#"{"a":1,}"#,
            r#"{a:1}"#,
            r#"{"a":1"#,
            r#"{"a":1}}"#,
            r#"{"a":"b}"#,
        ];

        for text in texts {
            assert_eq!(read_claim_value(text), Err(Malformed), "{text}");
        }
    }

    /// A document that says a check failed holds nothing else, and none of it is made up.
    #[test]
    fn reads_a_document_that_says_a_check_failed() {
        let credential = read_credential_document(REFUSED.to_owned()).unwrap();
        let presentation = read_presentation_document(REFUSED.to_owned()).unwrap();

        assert!(!credential.valid());
        assert_eq!(credential.error_name(), "TWDIW_ERROR_EXPIRED");
        assert_eq!(credential.error_code(), 12);
        assert_eq!(credential.message(), "Expired.");
        assert_eq!(credential.json_text(), REFUSED);
        assert_eq!(credential.credential(), None);
        assert_eq!(presentation.presentation(), None);
        assert_eq!(
            read_status_list_document(REFUSED.to_owned()),
            Err(Malformed)
        );
    }

    /// A document that lacks a member the library always writes is a defect, not a result.
    #[test]
    fn refuses_a_document_the_library_does_not_write() {
        let documents = [
            "",
            "[]",
            "{}",
            r#"{"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation."}"#,
            r#"{"valid":1,"error":"TWDIW_SUCCESS","error_code":0,"message":""}"#,
            r#"{"valid":false,"error":"E","error_code":1.5,"message":""}"#,
            r#"{"valid":false,"error":"E","error_code":4294967296,"message":""}"#,
            r#"{"valid":false,"error":7,"error_code":1,"message":""}"#,
        ];

        for document in documents {
            assert_eq!(
                read_credential_document(document.to_owned()),
                Err(Malformed),
                "{document}"
            );
            assert_eq!(
                read_presentation_document(document.to_owned()),
                Err(Malformed),
                "{document}"
            );
        }
    }

    /// The status list document carries the bit next to the common members.
    #[test]
    fn reads_the_bit_of_a_status_list_document() {
        let document = r#"{"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation.","set":false}"#;
        let result = read_status_list_document(document.to_owned()).unwrap();

        assert!(result.valid());
        assert!(!result.set());
        assert_eq!(result.json(), document.as_bytes());
    }

    /// The document of a valid credential is read in full, and the result keeps the very
    /// `String` it was read from, not a copy.
    #[test]
    fn reads_a_valid_document_and_keeps_it_without_a_copy() {
        let json = ACCEPTED.to_owned();
        let address = json.as_ptr();
        let result = read_credential_document(json).unwrap();
        let credential = result.credential().unwrap();

        assert_eq!(result.json_text(), ACCEPTED);
        assert_eq!(result.json().as_ptr(), address);
        assert_eq!(credential.schema(), None);
        assert_eq!(credential.status()[0].index(), "7");
        assert_eq!(credential.claims()[0].value().as_str(), Some("王小\"明"));
        assert_eq!(credential.claims()[0].raw_value(), r#""王\u5c0f\"明""#);
        assert_eq!(
            credential.claims()[1].raw_value(),
            r#"{"a":[1,-2.5e3,true,null,{"b":[]}],"a":"}]"}"#
        );
    }

    /// The value of a claim is read down to the deepest nesting the library allows. A value
    /// nested deeper is refused before the reader goes into it, however deep it is.
    #[test]
    fn refuses_a_value_nested_deeper_than_the_library_allows() {
        assert!(read_claim_value(&nest(MAX_CLAIM_DEPTH)).is_ok());
        assert_eq!(read_claim_value(&nest(MAX_CLAIM_DEPTH + 1)), Err(Malformed));
        assert_eq!(read_claim_value(&nest(1_000_000)), Err(Malformed));
        assert_eq!(
            read_claim_value(&"{\"a\":".repeat(1_000_000)),
            Err(Malformed)
        );
    }

    /// A document that is cut short or has a character replaced is read or refused, never a
    /// panic: every cut and every replacement of a valid document is tried.
    #[test]
    fn reads_or_refuses_every_damaged_document() {
        let replacements = [
            "", "\"", "\\", "{", "}", "[", "]", ",", ":", "0", "e", "\u{0}", "é",
        ];
        let boundaries: Vec<usize> = ACCEPTED
            .char_indices()
            .map(|(position, _)| position)
            .chain([ACCEPTED.len()])
            .collect();
        let mut read = 0_usize;
        let mut refused = 0_usize;

        for window in boundaries.windows(2) {
            let (start, end) = (window[0], window[1]);
            let mut documents = vec![ACCEPTED[..start].to_owned()];

            for replacement in replacements {
                documents.push(format!(
                    "{}{replacement}{}",
                    &ACCEPTED[..start],
                    &ACCEPTED[end..]
                ));
            }

            for document in documents {
                let _ = read_presentation_document(document.clone());
                let _ = read_status_list_document(document.clone());

                match read_credential_document(document) {
                    Ok(_) => read += 1,
                    Err(Malformed) => refused += 1,
                }
            }
        }

        assert!(read > 0 && refused > read);
    }
}
