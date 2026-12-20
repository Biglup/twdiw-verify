// \file twdiwverify.go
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
	"time"

	"github.com/Biglup/twdiw-verify/bindings/go/internal/native"
)

// checkLimit gives the input limit of a call: the one the options set, or the default one
// when they set none.
func checkLimit(maxInputLength int) (int, error) {
	if maxInputLength < 0 || maxInputLength > LargestMaxInputLength {
		return 0, &MaxInputLengthError{MaxInputLength: maxInputLength}
	}

	if maxInputLength == 0 {
		return DefaultMaxInputLength, nil
	}

	return maxInputLength, nil
}

// checkClockSkew refuses a clock skew beyond [MaxClockSkew].
func checkClockSkew(clockSkew uint32) error {
	if clockSkew > MaxClockSkew {
		return &ClockSkewError{ClockSkew: clockSkew}
	}

	return nil
}

// checkText checks that a text is not longer than the input limit of a call.
func checkText(text native.Text, name string, limit int) error {
	if text.Len() > limit {
		return &InputTooLongError{Name: name, Limit: limit}
	}

	return nil
}

// timeOf gives the time of a call: the one the options set, or the clock of the platform, in
// whole seconds rounded down, when they set none.
func timeOf(now *int64) int64 {
	if now != nil {
		return *now
	}

	return time.Now().Unix()
}

// toError gives the error of the package for a call that gave no document.
func toError(err error) error {
	switch err := err.(type) {
	case *native.OutOfMemoryError:
		return &OutOfMemoryError{Size: err.Size}
	case *native.DefectError:
		return &InternalError{Code: err.Code}
	default:
		return &InternalError{Code: native.Success}
	}
}

// readDocument reads the document of a call into its typed result, which keeps the document.
//
// A call that gave no document is an error. So is a document that is not one the library
// writes: that is a defect, reported with the result code of the call and with nothing of the
// document.
func readDocument[T any](document native.Document, err error, read func([]byte) (*T, error)) (*T, error) {
	if err != nil {
		return nil, toError(err)
	}

	result, err := read(document.JSON)

	if err != nil {
		return nil, &InternalError{Code: document.Code}
	}

	return result, nil
}

// Version gets the version of the C library the package was built from, such as 0.1.0.
func Version() string {
	return native.Version()
}

// VerifyCredential verifies a wallet credential.
//
// The checks are the issuer signature, the validity period, that sub and cnf.jwk name the same key,
// and the disclosures. Only a presentation proves that the presenter holds that key. Issuer
// trust, revocation, suspension and the schema are not checked and stay with the caller.
//
// text is the credential in SD-JWT compact form. Its bytes reach the library unchanged:
// nothing is decoded, normalized or repaired. The library reads a copy of them, made once the
// input limit is checked, so a write to the slice while the call runs does not change what is
// verified. That holds for every text a function takes as a []byte and for the texts of the
// options. opts may be nil, which means the zero value of the options.
//
// A credential that does not verify is a result with Valid false and a nil error. The error is
// not nil when the input limit is out of range ([ErrMaxInputLengthOutOfRange]), when the clock
// skew is beyond [MaxClockSkew] ([ErrClockSkewOutOfRange]), when the text is longer than the
// input limit ([ErrInputTooLong]), when there is no memory for the buffers of the call
// ([ErrOutOfMemory]) and when the library has a defect, which no input is meant to cause
// ([ErrInternal]). The result is then nil.
func VerifyCredential(text []byte, opts *CredentialOptions) (*CredentialResult, error) {
	return verifyCredential(native.Bytes(text), opts)
}

// VerifyCredentialString is [VerifyCredential] for a credential held in a string. The bytes
// of the string reach the library unchanged, UTF-8 or not, and are not copied.
func VerifyCredentialString(text string, opts *CredentialOptions) (*CredentialResult, error) {
	return verifyCredential(native.String(text), opts)
}

// verifyCredential verifies a credential held in a slice or in a string.
func verifyCredential(text native.Text, opts *CredentialOptions) (*CredentialResult, error) {
	if opts == nil {
		opts = &CredentialOptions{}
	}

	limit, err := checkLimit(opts.MaxInputLength)

	if err != nil {
		return nil, err
	}

	if err := checkClockSkew(opts.ClockSkew); err != nil {
		return nil, err
	}

	if err := checkText(text, "text", limit); err != nil {
		return nil, err
	}

	document, err := native.VerifyCredential(text, timeOf(opts.Now), opts.ClockSkew)

	return readDocument(document, err, readCredentialDocument)
}

// VerifyPresentation verifies a wallet presentation and every credential it carries.
//
// The checks are the holder signature, the audience, the nonce, the validity period and each
// credential as [VerifyCredential] does.
//
// text is the presentation JWT. The audience and the nonce it is checked against are set in
// the options, and so is skipping either check.
//
// A presentation that does not verify is a result with Valid false and a nil error. Options
// that name no audience or no nonce without skipping its check are misuse, which is an error
// ([ErrMissingAudience], [ErrMissingNonce]), and so are nil options. The other errors are the
// ones of [VerifyCredential], where the input limit applies to the presentation, to the
// audience and to the nonce. The result is nil whenever the error is not.
func VerifyPresentation(text []byte, opts *PresentationOptions) (*PresentationResult, error) {
	return verifyPresentation(native.Bytes(text), opts)
}

// VerifyPresentationString is [VerifyPresentation] for a presentation held in a string. The
// bytes of the string reach the library unchanged, UTF-8 or not, and are not copied.
func VerifyPresentationString(text string, opts *PresentationOptions) (*PresentationResult, error) {
	return verifyPresentation(native.String(text), opts)
}

// verifyPresentation verifies a presentation held in a slice or in a string.
func verifyPresentation(text native.Text, opts *PresentationOptions) (*PresentationResult, error) {
	if opts == nil {
		opts = &PresentationOptions{}
	}

	limit, err := checkLimit(opts.MaxInputLength)

	if err != nil {
		return nil, err
	}

	if err := checkClockSkew(opts.ClockSkew); err != nil {
		return nil, err
	}

	arguments := native.PresentationArguments{
		Text:      text,
		Audience:  native.OptionalBytes(opts.Audience),
		Nonce:     native.OptionalBytes(opts.Nonce),
		Now:       timeOf(opts.Now),
		ClockSkew: opts.ClockSkew,
	}

	if err := checkText(arguments.Text, "text", limit); err != nil {
		return nil, err
	}

	if err := checkText(arguments.Audience, "Audience", limit); err != nil {
		return nil, err
	}

	if err := checkText(arguments.Nonce, "Nonce", limit); err != nil {
		return nil, err
	}

	if opts.SkipAudienceCheck {
		arguments.Flags |= native.SkipAudienceCheck
	} else if !arguments.Audience.Present() {
		return nil, ErrMissingAudience
	}

	if opts.SkipNonceCheck {
		arguments.Flags |= native.SkipNonceCheck
	} else if !arguments.Nonce.Present() {
		return nil, ErrMissingNonce
	}

	document, err := native.VerifyPresentation(&arguments)

	return readDocument(document, err, readPresentationDocument)
}

// CheckStatusList verifies a status list and reads the bit of one status entry in it.
//
// This is the offline half of the revocation and suspension check: the caller downloads the
// list and obtains the key, and decides whether the key is to be trusted.
//
//   - text is the status list as it was downloaded: the answer of the issuer, which is a JSON
//     object whose statusList member is the token, or the token on its own.
//   - key is the key the list must be signed with, as the JSON text of one JSON Web Key or of
//     a JSON Web Key Set. With a set, the key id of the options chooses the key.
//   - statusList, statusIndex and statusPurpose are the List, the Index and the Purpose of a
//     [StatusEntry] of a verified credential.
//
// A check that fails is a result with Valid false, Set true and a nil error. The errors are
// the ones of [VerifyCredential], where the input limit applies to each of the five texts and
// to the key id. The result is nil whenever the error is not, and a caller that gets no
// result must not take the credential for one in good standing.
func CheckStatusList(text, key, statusList, statusIndex, statusPurpose []byte, opts *StatusListOptions) (*StatusListResult, error) {
	return checkStatusList(&native.StatusListArguments{
		List:          native.Bytes(text),
		Key:           native.Bytes(key),
		StatusList:    native.Bytes(statusList),
		StatusIndex:   native.Bytes(statusIndex),
		StatusPurpose: native.Bytes(statusPurpose),
	}, opts)
}

// CheckStatusListString is [CheckStatusList] for texts held in strings, which is how a
// [StatusEntry] holds its members. The bytes of the strings reach the library unchanged,
// UTF-8 or not, and are not copied.
func CheckStatusListString(text, key, statusList, statusIndex, statusPurpose string, opts *StatusListOptions) (*StatusListResult, error) {
	return checkStatusList(&native.StatusListArguments{
		List:          native.String(text),
		Key:           native.String(key),
		StatusList:    native.String(statusList),
		StatusIndex:   native.String(statusIndex),
		StatusPurpose: native.String(statusPurpose),
	}, opts)
}

// checkStatusList checks a status entry against a status list whose texts are held in slices
// or in strings.
func checkStatusList(arguments *native.StatusListArguments, opts *StatusListOptions) (*StatusListResult, error) {
	if opts == nil {
		opts = &StatusListOptions{}
	}

	limit, err := checkLimit(opts.MaxInputLength)

	if err != nil {
		return nil, err
	}

	if err := checkClockSkew(opts.ClockSkew); err != nil {
		return nil, err
	}

	arguments.KeyID = native.OptionalBytes(opts.KeyID)
	arguments.Now = timeOf(opts.Now)
	arguments.ClockSkew = opts.ClockSkew

	texts := []struct {
		text native.Text
		name string
	}{
		{arguments.List, "text"},
		{arguments.Key, "key"},
		{arguments.KeyID, "KeyID"},
		{arguments.StatusList, "statusList"},
		{arguments.StatusIndex, "statusIndex"},
		{arguments.StatusPurpose, "statusPurpose"},
	}

	for _, checked := range texts {
		if err := checkText(checked.text, checked.name, limit); err != nil {
			return nil, err
		}
	}

	document, err := native.CheckStatusList(arguments)

	return readDocument(document, err, readStatusListDocument)
}
