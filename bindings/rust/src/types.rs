// \file types.rs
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

//! The types of the results the functions give.

use std::fmt;

/// A JSON value: what the value of a claim is read into.
///
/// It is plain data: its `Debug` writes the value.
///
/// The value of a claim is JSON the issuer wrote. Reading it keeps everything JSON can say but
/// the exact text of a number: one with a fraction or an exponent, and a whole one that does
/// not fit in an `i64`, becomes a `f64`, which loses digits or becomes infinite outside the
/// range of a double. Read [`Claim::raw_value`] when the value is needed exactly.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// The literal `null`.
    Null,
    /// The literal `true` or `false`.
    Bool(bool),
    /// A number without a fraction and without an exponent that fits in an `i64`.
    Integer(i64),
    /// Every other number, as the nearest `f64`. A number beyond the range of a double is an
    /// infinity.
    Float(f64),
    /// A string, with its escape sequences decoded.
    String(String),
    /// An array, with its elements in order.
    Array(Vec<Value>),
    /// An object, with its members in the order they were written. A member name that is
    /// repeated stays repeated.
    Object(Vec<(String, Value)>),
}

impl Value {
    /// Gives the string when the value is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(string) => Some(string),
            _ => None,
        }
    }

    /// Gives the number when the value is a whole number that fits in an `i64`.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(number) => Some(*number),
            _ => None,
        }
    }

    /// Gives the number when the value is one. A whole number is converted to the nearest
    /// `f64`.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(number) => Some(*number as f64),
            Self::Float(number) => Some(*number),
            _ => None,
        }
    }

    /// Gives the boolean when the value is `true` or `false`.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(boolean) => Some(*boolean),
            _ => None,
        }
    }

    /// Gives the elements when the value is an array.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(elements) => Some(elements),
            _ => None,
        }
    }

    /// Gives the members when the value is an object, in the order they were written.
    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Self::Object(members) => Some(members),
            _ => None,
        }
    }
}

/// One claim a credential discloses.
///
/// It is plain data: its `Debug` writes the name and the value of the claim.
#[derive(Debug, Clone, PartialEq)]
pub struct Claim {
    pub(crate) name: String,
    pub(crate) value: Value,
    pub(crate) raw_value: String,
}

impl Claim {
    /// The name of the claim.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value of the claim, read from its JSON text. A number may lose digits on the way,
    /// see [`Value`].
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// The value of the claim as JSON text, as the issuer wrote it but for the white space
    /// outside its strings. Read this one when the value is needed exactly.
    pub fn raw_value(&self) -> &str {
        &self.raw_value
    }
}

/// One status entry of a credential: where its revocation or suspension status is published.
///
/// It is plain data: its `Debug` writes its members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusEntry {
    pub(crate) list: String,
    pub(crate) index: String,
    pub(crate) purpose: String,
}

impl StatusEntry {
    /// The address of the status list.
    pub fn list(&self) -> &str {
        &self.list
    }

    /// The position of the credential in the list, as decimal digits.
    pub fn index(&self) -> &str {
        &self.index
    }

    /// What the list tells, such as revocation or suspension.
    pub fn purpose(&self) -> &str {
        &self.purpose
    }
}

/// What a verified credential says.
///
/// It is what the caller asked for, and its `Debug` discloses it: printing a `Credential` with
/// `{:?}` or `dbg!` writes every claim, the identifiers of the issuer and of the holder and the
/// key of the holder. Only a result is safe to log, see [`CredentialResult`].
#[derive(Debug, Clone, PartialEq)]
pub struct Credential {
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) id: String,
    pub(crate) not_before: i64,
    pub(crate) expires_at: i64,
    pub(crate) types: Vec<String>,
    pub(crate) schema: Option<String>,
    pub(crate) status: Vec<StatusEntry>,
    pub(crate) holder_public_key: String,
    pub(crate) claims: Vec<Claim>,
}

impl Credential {
    /// The identifier of the issuer. Whether the issuer is trusted is for the caller to decide.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The identifier of the holder the credential was issued to.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The identifier of the credential.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The time the credential becomes valid, in seconds since the Unix epoch.
    pub fn not_before(&self) -> i64 {
        self.not_before
    }

    /// The time the credential expires, in seconds since the Unix epoch.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// The types of the credential.
    pub fn types(&self) -> &[String] {
        &self.types
    }

    /// The identifier of the schema, or `None` when the credential names none. The schema is
    /// not checked.
    pub fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    /// The status entries of the credential. They are not looked up, see
    /// [`check_status_list`](crate::check_status_list).
    pub fn status(&self) -> &[StatusEntry] {
        &self.status
    }

    /// The public key of the holder: 128 lowercase hexadecimal digits, X then Y.
    pub fn holder_public_key(&self) -> &str {
        &self.holder_public_key
    }

    /// The disclosed claims, in the order of the disclosures in the credential.
    pub fn claims(&self) -> &[Claim] {
        &self.claims
    }
}

/// What a verified presentation says.
///
/// It is what the caller asked for, and its `Debug` discloses it: printing a `Presentation`
/// with `{:?}` or `dbg!` writes the identifier and the key of the holder, the audience, the
/// nonce and every credential with its claims. Only a result is safe to log, see
/// [`PresentationResult`].
#[derive(Debug, Clone, PartialEq)]
pub struct Presentation {
    pub(crate) holder: String,
    pub(crate) audience: String,
    pub(crate) nonce: String,
    pub(crate) id: String,
    pub(crate) not_before: i64,
    pub(crate) expires_at: i64,
    pub(crate) holder_public_key: String,
    pub(crate) credentials: Vec<Credential>,
}

impl Presentation {
    /// The identifier of the holder: the `sub` the issuer signed into the credentials, which all
    /// of them share. The presentation may write the same key in another way in its own `sub`.
    pub fn holder(&self) -> &str {
        &self.holder
    }

    /// The audience the presentation was made for.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The nonce the presentation carries.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// The identifier of the presentation.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The time the presentation becomes valid, in seconds since the Unix epoch.
    pub fn not_before(&self) -> i64 {
        self.not_before
    }

    /// The time the presentation expires, in seconds since the Unix epoch.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// The key that signed the presentation and that every credential is bound to: 128 lowercase
    /// hexadecimal digits, X then Y. It is the stable identity of the holder key: one key can be
    /// written as more than one identifier, but it has one `holder_public_key`.
    pub fn holder_public_key(&self) -> &str {
        &self.holder_public_key
    }

    /// The credentials the presentation carries, in its order. Each of them was verified.
    pub fn credentials(&self) -> &[Credential] {
        &self.credentials
    }
}

/// The members every result starts with, and the document they were read from.
///
/// It has no `Debug`, so that no result can print its document by deriving one.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub(crate) valid: bool,
    pub(crate) error_name: String,
    pub(crate) error_code: i32,
    pub(crate) message: String,
    pub(crate) json: String,
}

impl Outcome {
    /// Writes what `Debug` gives for a result: its type, the validity, the name of the result
    /// code and the result code, and two dots for what is left out.
    fn fmt_debug(&self, name: &str, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct(name)
            .field("valid", &self.valid)
            .field("error_name", &self.error_name)
            .field("error_code", &self.error_code)
            .finish_non_exhaustive()
    }

    /// Writes what `Display` gives for a result: its type, the validity, the name of the
    /// result code and the result code.
    fn fmt_display(&self, name: &str, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{name} {{ valid: {}, error_name: {}, error_code: {} }}",
            self.valid, self.error_name, self.error_code
        )
    }
}

/// Gives a result the methods every result has, and the `Debug` and the `Display` that make it
/// safe to print.
macro_rules! outcome_methods {
    ($result:ident) => {
        /// Writes the type, the validity, the name of the result code and the result code, as
        /// `CredentialResult { valid: false, error_name: "TWDIW_ERROR_INVALID_SIGNATURE", error_code: 6, .. }`,
        /// and nothing a credential discloses.
        impl fmt::Debug for $result {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.outcome.fmt_debug(stringify!($result), formatter)
            }
        }

        /// Writes the type, the validity, the name of the result code and the result code, as
        /// `CredentialResult { valid: false, error_name: TWDIW_ERROR_INVALID_SIGNATURE, error_code: 6 }`,
        /// and nothing a credential discloses.
        impl fmt::Display for $result {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.outcome.fmt_display(stringify!($result), formatter)
            }
        }

        impl $result {
            /// Whether the check succeeded. It is true only when the result code is
            /// `TWDIW_SUCCESS`.
            pub fn valid(&self) -> bool {
                self.outcome.valid
            }

            /// The name of the result code, such as `TWDIW_ERROR_INVALID_SIGNATURE`. It does
            /// not change between versions of the library, so it can be compared.
            pub fn error_name(&self) -> &str {
                &self.outcome.error_name
            }

            /// The result code as a number.
            pub fn error_code(&self) -> i32 {
                self.outcome.error_code
            }

            /// A sentence that describes the result code. It is for people and may be
            /// reworded.
            pub fn message(&self) -> &str {
                &self.outcome.message
            }

            /// The JSON document exactly as the library wrote it, as its UTF-8 bytes. Every
            /// binding of the library gives the same document for the same input, byte for
            /// byte. The document of a valid result holds everything that was verified, so
            /// printing it writes that out.
            pub fn json(&self) -> &[u8] {
                self.outcome.json.as_bytes()
            }

            /// The JSON document as a `str`: the same bytes as [`json`](Self::json).
            pub fn json_text(&self) -> &str {
                &self.outcome.json
            }
        }
    };
}

/// The result of [`verify_credential`](crate::verify_credential).
///
/// A result is safe to print: its `Debug` and its `Display` write the type, the validity, the
/// name of the result code and the result code, and never the document, a claim, an identifier
/// or a key, however the result is held. What [`credential`](Self::credential) and [`json`](Self::json) give is
/// another matter: it is everything the credential discloses, and printing it writes that out.
#[derive(Clone, PartialEq)]
pub struct CredentialResult {
    pub(crate) outcome: Outcome,
    pub(crate) credential: Option<Credential>,
}

outcome_methods!(CredentialResult);

impl CredentialResult {
    /// What the credential says when the result is valid, and `None` otherwise: a result holds
    /// nothing from a text the library refused.
    pub fn credential(&self) -> Option<&Credential> {
        self.credential.as_ref()
    }

    /// Takes what the credential says out of the result, without copying it: `Some` when the
    /// result is valid and `None` otherwise, as [`credential`](Self::credential) gives. The
    /// rest of the result, the document included, is dropped, so read what is needed of it
    /// first.
    ///
    /// ```
    /// use twdiw_verify::{verify_credential, CredentialOptions};
    ///
    /// let result = verify_credential("not a credential", &CredentialOptions::new().now(1781000000))?;
    ///
    /// assert!(result.into_credential().is_none());
    /// # Ok::<(), twdiw_verify::Error>(())
    /// ```
    pub fn into_credential(self) -> Option<Credential> {
        self.credential
    }
}

/// The result of [`verify_presentation`](crate::verify_presentation).
///
/// A result is safe to print: its `Debug` and its `Display` write the type, the validity, the
/// name of the result code and the result code, and never the document, a claim, an identifier
/// or a key, however the result is held. What [`presentation`](Self::presentation) and [`json`](Self::json) give is
/// another matter: it is everything the presentation discloses, and printing it writes that out.
#[derive(Clone, PartialEq)]
pub struct PresentationResult {
    pub(crate) outcome: Outcome,
    pub(crate) presentation: Option<Presentation>,
}

outcome_methods!(PresentationResult);

impl PresentationResult {
    /// What the presentation says when the result is valid, and `None` otherwise: a result
    /// holds nothing from a text the library refused.
    pub fn presentation(&self) -> Option<&Presentation> {
        self.presentation.as_ref()
    }

    /// Takes what the presentation says out of the result, without copying it: `Some` when the
    /// result is valid and `None` otherwise, as [`presentation`](Self::presentation) gives.
    /// The rest of the result, the document included, is dropped, so read what is needed of it
    /// first.
    ///
    /// ```
    /// use twdiw_verify::{verify_presentation, PresentationOptions};
    ///
    /// let options = PresentationOptions::new()
    ///     .skip_audience_check(true)
    ///     .skip_nonce_check(true)
    ///     .now(1781000000);
    /// let result = verify_presentation("not a presentation", &options)?;
    ///
    /// assert!(result.into_presentation().is_none());
    /// # Ok::<(), twdiw_verify::Error>(())
    /// ```
    pub fn into_presentation(self) -> Option<Presentation> {
        self.presentation
    }
}

/// The result of [`check_status_list`](crate::check_status_list).
///
/// It is safe to print in the way a [`CredentialResult`] is: its `Debug` and its `Display`
/// write the type, the validity, the name of the result code and the result code, and never
/// the document.
#[derive(Clone, PartialEq, Eq)]
pub struct StatusListResult {
    pub(crate) outcome: Outcome,
    pub(crate) set: bool,
}

outcome_methods!(StatusListResult);

impl StatusListResult {
    /// Whether the bit of the status entry is 1, which means revoked in a revocation list and
    /// suspended in a suspension list. It is false only when the result is valid and the bit
    /// is 0: on every failure it is true, so a caller that reads it alone fails closed.
    pub fn set(&self) -> bool {
        self.set
    }
}
