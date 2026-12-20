// \file types.go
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

package twdiwverify

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
)

// Claim is one claim a credential discloses.
//
// It is plain data: printing, logging or encoding it writes the name and the value of the
// claim.
type Claim struct {
	// Name is the name of the claim.
	Name string
	// RawValue is the value of the claim as JSON text, as the issuer wrote it but for the
	// white space outside its strings. Read this one when the value is needed exactly.
	RawValue string
	// Value is the value of the claim, read from its JSON text the way encoding/json reads
	// into an any: nil, bool, string, []any and map[string]any. A number is a json.Number,
	// which keeps the text of the number, so no digit is lost before the caller chooses a
	// type for it. An object does not keep the order of its members, and of a member name
	// that is repeated it keeps the last one.
	Value any
}

// StatusEntry is one status entry of a credential: where its revocation or suspension status
// is published.
//
// It is plain data: printing, logging or encoding it writes its members.
type StatusEntry struct {
	// List is the address of the status list.
	List string
	// Index is the position of the credential in the list, as decimal digits.
	Index string
	// Purpose is what the list tells, such as revocation or suspension.
	Purpose string
}

// Credential is what a verified credential says.
//
// It is plain data, and it is what the caller asked for: printing, logging or encoding a
// Credential, or a pointer to one, writes everything in it, which is every claim, the
// identifiers of the issuer and of the holder and the key of the holder. Only a result is safe
// to log, see [CredentialResult].
type Credential struct {
	// Issuer is the identifier of the issuer. Whether the issuer is trusted is for the
	// caller to decide.
	Issuer string
	// Subject is the identifier of the holder the credential was issued to.
	Subject string
	// ID is the identifier of the credential.
	ID string
	// NotBefore is the time the credential becomes valid, in seconds since the Unix epoch.
	NotBefore int64
	// ExpiresAt is the time the credential expires, in seconds since the Unix epoch.
	ExpiresAt int64
	// Types holds the types of the credential.
	Types []string
	// Schema is the identifier of the schema, or nil when the credential names none. The
	// schema is not checked.
	Schema *string
	// Status holds the status entries of the credential. They are not looked up, see
	// [CheckStatusList].
	Status []StatusEntry
	// HolderPublicKey is the public key of the holder: 128 lowercase hexadecimal digits, X
	// then Y.
	HolderPublicKey string
	// Claims holds the disclosed claims, in the order of the disclosures in the credential.
	Claims []Claim
}

// Presentation is what a verified presentation says.
//
// It is plain data, and it is what the caller asked for: printing, logging or encoding a
// Presentation, or a pointer to one, writes everything in it, which is the identifier and the
// key of the holder, the audience, the nonce and every credential with its claims. Only a
// result is safe to log, see [PresentationResult].
type Presentation struct {
	// Holder is the identifier of the holder: the sub the issuer signed into the credentials,
	// which all of them share. The presentation may write the same key in another way in its
	// own sub.
	Holder string
	// Audience is the audience the presentation was made for.
	Audience string
	// Nonce is the nonce the presentation carries.
	Nonce string
	// ID is the identifier of the presentation.
	ID string
	// NotBefore is the time the presentation becomes valid, in seconds since the Unix epoch.
	NotBefore int64
	// ExpiresAt is the time the presentation expires, in seconds since the Unix epoch.
	ExpiresAt int64
	// HolderPublicKey is the key that signed the presentation and that every credential is
	// bound to: 128 lowercase hexadecimal digits, X then Y. It is the stable identity of the
	// holder key: one key can be written as more than one identifier, but it has one
	// HolderPublicKey.
	HolderPublicKey string
	// Credentials holds the credentials the presentation carries, in its order. Each of them
	// was verified.
	Credentials []Credential
}

// sealed is how a result holds what it must not print: behind a function.
//
// A result is safe to print because of its methods, and there are places where the methods are
// not asked. Package fmt cannot call the methods of a value it reaches through an unexported
// field of another struct, and prints that value field by field instead. It reads unexported
// fields as well as exported ones, follows a pointer to a struct and prints a slice of bytes
// as text or as numbers, and so does every printer and encoder that walks a value by
// reflection. An unexported field with an accessor therefore hides nothing.
//
// A function is the one kind of value reflection cannot look into: all a printer gets from it
// is the type of the function and the address of its code. So the document and the verified
// data are captured by a function, and the accessors of the result call it. The function
// always gives the same value. A nil function, which the zero value of a result has, holds
// nothing.
type sealed[T any] func() T

// seal puts a value behind a function.
func seal[T any](value T) sealed[T] {
	return func() T {
		return value
	}
}

// open gives the value behind the function, or the zero value when there is no function.
func (s sealed[T]) open() T {
	if s == nil {
		var nothing T

		return nothing
	}

	return s()
}

// copyOf gives a copy of a document, so that a caller that changes what it was given does not
// change the result. No document stays nil.
func copyOf(document []byte) []byte {
	if document == nil {
		return nil
	}

	copied := make([]byte, len(document))

	copy(copied, document)

	return copied
}

// CredentialResult is the result of [VerifyCredential].
//
// A result is safe to print, to log and to encode, and what was verified is not. However a
// result is reached, as a value or through a pointer, on its own or inside a struct, a slice,
// a map or an interface, in an exported field or in an unexported one, the verbs of fmt, the
// handlers of log/slog and encoding/json write at most its type, validity, error name, error
// code and message, and the addresses of functions. They never write the document, a claim,
// an identifier or a key: those are held behind a function, where no printer and no encoder
// that reads a value by reflection finds them, and the String, GoString, Format, LogValue,
// MarshalJSON and MarshalText methods leave them out.
//
// What JSON, JSONText and Credential return is another matter. It is everything the
// credential discloses, and printing, logging or encoding it writes that out.
//
// A result is read through its methods and has no exported field. It is not changed after it
// is returned, so goroutines can share it. The zero value is a result that is not valid, with
// no document and no credential.
//
// A result is not an error of Go: it has no Error method, so it cannot be returned or
// compared as one by mistake. The name of the result code is given by ErrorName, and the error
// of a call is the second value a function returns.
type CredentialResult struct {
	outcome    outcome
	document   sealed[[]byte]
	credential sealed[*Credential]
}

// Valid tells whether the check succeeded. It is true only when the result code is
// TWDIW_SUCCESS.
func (r CredentialResult) Valid() bool {
	return r.outcome.valid
}

// ErrorName gives the name of the result code, such as TWDIW_ERROR_INVALID_SIGNATURE. It does
// not change between versions of the library, so it can be compared.
func (r CredentialResult) ErrorName() string {
	return r.outcome.errorName
}

// ErrorCode gives the result code as a number.
func (r CredentialResult) ErrorCode() int32 {
	return r.outcome.errorCode
}

// Message gives a sentence that describes the result code. It is for people and may be
// reworded.
func (r CredentialResult) Message() string {
	return r.outcome.message
}

// JSON gives the JSON document exactly as the library wrote it, as its UTF-8 bytes. Every
// binding of the library gives the same document for the same input, byte for byte.
//
// Each call gives a new copy, which the caller may change. The document holds everything the
// credential discloses, so printing or logging it writes that out.
func (r CredentialResult) JSON() []byte {
	return copyOf(r.document.open())
}

// JSONText gives the JSON document as a string, with the same bytes JSON gives. The document
// holds everything the credential discloses, so printing or logging it writes that out.
func (r CredentialResult) JSONText() string {
	return string(r.document.open())
}

// Credential gives what the credential says when the result is valid, and nil otherwise: a
// result holds nothing from a text the library refused.
//
// Every call gives the same pointer, to the data the result holds, so do not change it while
// the result is shared. Printing or logging what it points to writes the claims, the
// identifiers and the key of the holder.
func (r CredentialResult) Credential() *Credential {
	return r.credential.open()
}

// String gives the type, the validity, the error name and the error code of the result, and
// nothing else.
func (r CredentialResult) String() string {
	return formatResult("CredentialResult", r.outcome)
}

// GoString gives what String gives, in the syntax of Go.
func (r CredentialResult) GoString() string {
	return formatGoResult("CredentialResult", r.outcome)
}

// Format prints the result for every verb of fmt: what GoString gives for %#v, what String
// gives for %v, %+v and %s, that quoted for %q, and String inside a note of a wrong verb for
// any other.
func (r CredentialResult) Format(state fmt.State, verb rune) {
	formatVerb(state, verb, r.String(), r.GoString())
}

// LogValue gives the validity, the error name and the error code as the attributes of a log
// record of log/slog, and nothing else.
func (r CredentialResult) LogValue() slog.Value {
	return logResult(r.outcome)
}

// MarshalJSON gives a JSON object with the type, the validity, the error name and the error
// code of the result, and nothing else. It is not the document of the library, which JSON
// gives.
func (r CredentialResult) MarshalJSON() ([]byte, error) {
	return marshalResult("CredentialResult", r.outcome)
}

// MarshalText gives what String gives, for the encoders that write a value as text.
func (r CredentialResult) MarshalText() ([]byte, error) {
	return []byte(r.String()), nil
}

// PresentationResult is the result of [VerifyPresentation].
//
// A result is safe to print, to log and to encode, and what was verified is not. However a
// result is reached, as a value or through a pointer, on its own or inside a struct, a slice,
// a map or an interface, in an exported field or in an unexported one, the verbs of fmt, the
// handlers of log/slog and encoding/json write at most its type, validity, error name, error
// code and message, and the addresses of functions. They never write the document, a claim,
// an identifier or a key: those are held behind a function, where no printer and no encoder
// that reads a value by reflection finds them, and the String, GoString, Format, LogValue,
// MarshalJSON and MarshalText methods leave them out.
//
// What JSON, JSONText and Presentation return is another matter. It is everything the
// presentation discloses, and printing, logging or encoding it writes that out.
//
// A result is read through its methods and has no exported field. It is not changed after it
// is returned, so goroutines can share it. The zero value is a result that is not valid, with
// no document and no presentation.
//
// A result is not an error of Go: it has no Error method, so it cannot be returned or
// compared as one by mistake. The name of the result code is given by ErrorName, and the error
// of a call is the second value a function returns.
type PresentationResult struct {
	outcome      outcome
	document     sealed[[]byte]
	presentation sealed[*Presentation]
}

// Valid tells whether the check succeeded. It is true only when the result code is
// TWDIW_SUCCESS.
func (r PresentationResult) Valid() bool {
	return r.outcome.valid
}

// ErrorName gives the name of the result code, such as TWDIW_ERROR_INVALID_SIGNATURE. It does
// not change between versions of the library, so it can be compared.
func (r PresentationResult) ErrorName() string {
	return r.outcome.errorName
}

// ErrorCode gives the result code as a number.
func (r PresentationResult) ErrorCode() int32 {
	return r.outcome.errorCode
}

// Message gives a sentence that describes the result code. It is for people and may be
// reworded.
func (r PresentationResult) Message() string {
	return r.outcome.message
}

// JSON gives the JSON document exactly as the library wrote it, as its UTF-8 bytes. Every
// binding of the library gives the same document for the same input, byte for byte.
//
// Each call gives a new copy, which the caller may change. The document holds everything the
// presentation discloses, so printing or logging it writes that out.
func (r PresentationResult) JSON() []byte {
	return copyOf(r.document.open())
}

// JSONText gives the JSON document as a string, with the same bytes JSON gives. The document
// holds everything the presentation discloses, so printing or logging it writes that out.
func (r PresentationResult) JSONText() string {
	return string(r.document.open())
}

// Presentation gives what the presentation says when the result is valid, and nil otherwise:
// a result holds nothing from a text the library refused.
//
// Every call gives the same pointer, to the data the result holds, so do not change it while
// the result is shared. Printing or logging what it points to writes the identifiers, the
// key of the holder and every credential with its claims.
func (r PresentationResult) Presentation() *Presentation {
	return r.presentation.open()
}

// String gives the type, the validity, the error name and the error code of the result, and
// nothing else.
func (r PresentationResult) String() string {
	return formatResult("PresentationResult", r.outcome)
}

// GoString gives what String gives, in the syntax of Go.
func (r PresentationResult) GoString() string {
	return formatGoResult("PresentationResult", r.outcome)
}

// Format prints the result for every verb of fmt: what GoString gives for %#v, what String
// gives for %v, %+v and %s, that quoted for %q, and String inside a note of a wrong verb for
// any other.
func (r PresentationResult) Format(state fmt.State, verb rune) {
	formatVerb(state, verb, r.String(), r.GoString())
}

// LogValue gives the validity, the error name and the error code as the attributes of a log
// record of log/slog, and nothing else.
func (r PresentationResult) LogValue() slog.Value {
	return logResult(r.outcome)
}

// MarshalJSON gives a JSON object with the type, the validity, the error name and the error
// code of the result, and nothing else. It is not the document of the library, which JSON
// gives.
func (r PresentationResult) MarshalJSON() ([]byte, error) {
	return marshalResult("PresentationResult", r.outcome)
}

// MarshalText gives what String gives, for the encoders that write a value as text.
func (r PresentationResult) MarshalText() ([]byte, error) {
	return []byte(r.String()), nil
}

// StatusListResult is the result of [CheckStatusList].
//
// It is safe to print, to log and to encode in the way a [CredentialResult] is: its String,
// GoString, Format, LogValue, MarshalJSON and MarshalText methods give the type, the validity,
// the error name and the error code, and the document is held behind a function.
//
// A result is read through its methods and has no exported field. It is not changed after it
// is returned, so goroutines can share it. The zero value is a result that is not valid, with
// no document and with the bit set, so that it fails closed.
//
// A result is not an error of Go: it has no Error method, so it cannot be returned or
// compared as one by mistake. The name of the result code is given by ErrorName, and the error
// of a call is the second value a function returns.
type StatusListResult struct {
	outcome  outcome
	document sealed[[]byte]
	clear    bool
}

// Valid tells whether the check itself succeeded, whatever the bit is. It is true only when
// the result code is TWDIW_SUCCESS.
func (r StatusListResult) Valid() bool {
	return r.outcome.valid
}

// ErrorName gives the name of the result code, such as TWDIW_ERROR_INVALID_SIGNATURE. It does
// not change between versions of the library, so it can be compared.
func (r StatusListResult) ErrorName() string {
	return r.outcome.errorName
}

// ErrorCode gives the result code as a number.
func (r StatusListResult) ErrorCode() int32 {
	return r.outcome.errorCode
}

// Message gives a sentence that describes the result code. It is for people and may be
// reworded.
func (r StatusListResult) Message() string {
	return r.outcome.message
}

// JSON gives the JSON document exactly as the library wrote it, as its UTF-8 bytes. Every
// binding of the library gives the same document for the same input, byte for byte.
//
// Each call gives a new copy, which the caller may change.
func (r StatusListResult) JSON() []byte {
	return copyOf(r.document.open())
}

// JSONText gives the JSON document as a string, with the same bytes JSON gives.
func (r StatusListResult) JSONText() string {
	return string(r.document.open())
}

// Set tells whether the bit of the status entry is 1, which means revoked in a revocation list
// and suspended in a suspension list. It is false only when Valid is true and the bit is 0. On
// every failure it is true: the status is not known, which is a reason not to accept the
// credential, so a caller that reads Set alone fails closed.
func (r StatusListResult) Set() bool {
	return !r.clear
}

// String gives the type, the validity, the error name and the error code of the result, and
// nothing else.
func (r StatusListResult) String() string {
	return formatResult("StatusListResult", r.outcome)
}

// GoString gives what String gives, in the syntax of Go.
func (r StatusListResult) GoString() string {
	return formatGoResult("StatusListResult", r.outcome)
}

// Format prints the result for every verb of fmt: what GoString gives for %#v, what String
// gives for %v, %+v and %s, that quoted for %q, and String inside a note of a wrong verb for
// any other.
func (r StatusListResult) Format(state fmt.State, verb rune) {
	formatVerb(state, verb, r.String(), r.GoString())
}

// LogValue gives the validity, the error name and the error code as the attributes of a log
// record of log/slog, and nothing else.
func (r StatusListResult) LogValue() slog.Value {
	return logResult(r.outcome)
}

// MarshalJSON gives a JSON object with the type, the validity, the error name and the error
// code of the result, and nothing else. It is not the document of the library, which JSON
// gives.
func (r StatusListResult) MarshalJSON() ([]byte, error) {
	return marshalResult("StatusListResult", r.outcome)
}

// MarshalText gives what String gives, for the encoders that write a value as text.
func (r StatusListResult) MarshalText() ([]byte, error) {
	return []byte(r.String()), nil
}

// redactedResult holds the members a result is encoded with.
type redactedResult struct {
	Type      string `json:"type"`
	Valid     bool   `json:"valid"`
	Error     string `json:"error"`
	ErrorCode int32  `json:"error_code"`
}

// formatResult gives the form a result is printed in: its type, validity, error name and
// error code.
func formatResult(name string, o outcome) string {
	return fmt.Sprintf("%s{Valid: %t, ErrorName: %s, ErrorCode: %d}", name, o.valid, o.errorName, o.errorCode)
}

// formatGoResult gives the form a result is printed in with %#v.
func formatGoResult(name string, o outcome) string {
	return fmt.Sprintf("twdiwverify.%s{Valid:%t, ErrorName:%q, ErrorCode:%d}", name, o.valid, o.errorName, o.errorCode)
}

// formatVerb writes a result for a verb of fmt: its form in the syntax of Go for %#v, its
// plain form for %v and %s, that form quoted for %q, and that form inside a note of a wrong
// verb for any other.
func formatVerb(state fmt.State, verb rune, plain, goSyntax string) {
	switch {
	case verb == 'v' && state.Flag('#'):
		_, _ = io.WriteString(state, goSyntax)
	case verb == 'v' || verb == 's':
		_, _ = io.WriteString(state, plain)
	case verb == 'q':
		_, _ = fmt.Fprintf(state, "%q", plain)
	default:
		_, _ = fmt.Fprintf(state, "%%!%c(%s)", verb, plain)
	}
}

// logResult gives the attributes a result is logged with: its validity, error name and error
// code.
func logResult(o outcome) slog.Value {
	return slog.GroupValue(
		slog.Bool("valid", o.valid),
		slog.String("error", o.errorName),
		slog.Int("error_code", int(o.errorCode)))
}

// marshalResult gives the JSON object a result is encoded as: its type, validity, error name
// and error code.
func marshalResult(name string, o outcome) ([]byte, error) {
	return json.Marshal(redactedResult{Type: name, Valid: o.valid, Error: o.errorName, ErrorCode: o.errorCode})
}
