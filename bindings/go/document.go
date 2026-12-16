// \file document.go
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
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// maxClaimDepth is the deepest nesting of arrays and objects the value of a claim has, which
// the library names TWDIW_SIMPLE_MAX_CLAIM_DEPTH. The library refuses a credential with a
// claim nested deeper.
const maxClaimDepth = 32

// errMalformed reports a document that is not what the library writes.
var errMalformed = errors.New("twdiwverify: the document is not one the library writes")

// outcomeMembers holds the members every document starts with. A member the document does
// not have stays nil.
type outcomeMembers struct {
	Valid     *bool   `json:"valid"`
	Error     *string `json:"error"`
	ErrorCode *int32  `json:"error_code"`
	Message   *string `json:"message"`
}

// statusEntryMembers holds the members of one status entry of a document.
type statusEntryMembers struct {
	List    *string `json:"list"`
	Index   *string `json:"index"`
	Purpose *string `json:"purpose"`
}

// claimMembers holds the members of one claim of a document. The value is kept as the JSON
// text the library wrote.
type claimMembers struct {
	Name  *string         `json:"name"`
	Value json.RawMessage `json:"value"`
}

// credentialMembers holds the members of a credential: of the document of a credential, or
// of one credential of a presentation. The schema is kept as JSON text, because it is a
// string or null.
type credentialMembers struct {
	Issuer          *string              `json:"issuer"`
	Subject         *string              `json:"subject"`
	ID              *string              `json:"id"`
	NotBefore       *int64               `json:"not_before"`
	ExpiresAt       *int64               `json:"expires_at"`
	Types           []*string            `json:"types"`
	Schema          json.RawMessage      `json:"schema"`
	Status          []statusEntryMembers `json:"status"`
	HolderPublicKey *string              `json:"holder_public_key"`
	Claims          []claimMembers       `json:"claims"`
}

// presentationMembers holds the members of a presentation.
type presentationMembers struct {
	Holder          *string             `json:"holder"`
	Audience        *string             `json:"audience"`
	Nonce           *string             `json:"nonce"`
	ID              *string             `json:"id"`
	NotBefore       *int64              `json:"not_before"`
	ExpiresAt       *int64              `json:"expires_at"`
	HolderPublicKey *string             `json:"holder_public_key"`
	Credentials     []credentialMembers `json:"credentials"`
}

// credentialDocument is the document the library writes for a credential.
type credentialDocument struct {
	outcomeMembers
	credentialMembers
}

// presentationDocument is the document the library writes for a presentation.
type presentationDocument struct {
	outcomeMembers
	presentationMembers
}

// statusListDocument is the document the library writes for a status list check.
type statusListDocument struct {
	outcomeMembers
	Set *bool `json:"set"`
}

// outcome holds the members every result starts with.
type outcome struct {
	valid     bool
	errorName string
	errorCode int32
	message   string
}

// readMembers reads a document into the members of its kind. A document that is not UTF-8,
// that is not one JSON object, that has a member of another kind or of another type, or that
// is followed by anything, is not one the library writes.
func readMembers(document []byte, members any) error {
	if !utf8.Valid(document) {
		return errMalformed
	}

	decoder := json.NewDecoder(bytes.NewReader(document))

	decoder.DisallowUnknownFields()

	if err := decoder.Decode(members); err != nil {
		return errMalformed
	}

	if _, err := decoder.Token(); err != io.EOF {
		return errMalformed
	}

	return nil
}

// read reads the members every document starts with. The library says that a check succeeded
// with the result code 0 and with no other, so a document in which the two disagree is not
// one it writes.
func (m *outcomeMembers) read() (outcome, error) {
	if m.Valid == nil || m.Error == nil || m.ErrorCode == nil || m.Message == nil {
		return outcome{}, errMalformed
	}

	if *m.Valid != (*m.ErrorCode == 0) {
		return outcome{}, errMalformed
	}

	return outcome{valid: *m.Valid, errorName: *m.Error, errorCode: *m.ErrorCode, message: *m.Message}, nil
}

// depthOf counts how deep the arrays and objects of a value are nested: 0 for a string, a
// number or a literal, and one more for each array or object around one.
func depthOf(value any) int {
	deepest := 0

	switch value := value.(type) {
	case []any:
		for _, element := range value {
			deepest = max(deepest, depthOf(element))
		}

		return deepest + 1
	case map[string]any:
		for _, member := range value {
			deepest = max(deepest, depthOf(member))
		}

		return deepest + 1
	default:
		return 0
	}
}

// readValue reads the JSON text of the value of a claim. A number keeps its text.
func readValue(text json.RawMessage) (any, error) {
	if text == nil {
		return nil, errMalformed
	}

	decoder := json.NewDecoder(bytes.NewReader(text))

	decoder.UseNumber()

	var value any

	if err := decoder.Decode(&value); err != nil {
		return nil, errMalformed
	}

	if depthOf(value) > maxClaimDepth {
		return nil, errMalformed
	}

	return value, nil
}

// read reads one claim, keeping its value as text as well.
func (m *claimMembers) read() (Claim, error) {
	if m.Name == nil {
		return Claim{}, errMalformed
	}

	value, err := readValue(m.Value)

	if err != nil {
		return Claim{}, err
	}

	return Claim{Name: *m.Name, RawValue: string(m.Value), Value: value}, nil
}

// read reads one status entry.
func (m *statusEntryMembers) read() (StatusEntry, error) {
	if m.List == nil || m.Index == nil || m.Purpose == nil {
		return StatusEntry{}, errMalformed
	}

	return StatusEntry{List: *m.List, Index: *m.Index, Purpose: *m.Purpose}, nil
}

// isEmpty tells whether the document has none of the members of a credential, which is how
// the library writes a credential it refused.
func (m *credentialMembers) isEmpty() bool {
	return m.Issuer == nil && m.Subject == nil && m.ID == nil && m.NotBefore == nil && m.ExpiresAt == nil &&
		m.Types == nil && m.Schema == nil && m.Status == nil && m.HolderPublicKey == nil && m.Claims == nil
}

// read reads the members of a credential, every one of which a verified credential has.
func (m *credentialMembers) read() (*Credential, error) {
	if m.Issuer == nil || m.Subject == nil || m.ID == nil || m.NotBefore == nil || m.ExpiresAt == nil ||
		m.Types == nil || m.Schema == nil || m.Status == nil || m.HolderPublicKey == nil || m.Claims == nil {
		return nil, errMalformed
	}

	credential := &Credential{
		Issuer:          *m.Issuer,
		Subject:         *m.Subject,
		ID:              *m.ID,
		NotBefore:       *m.NotBefore,
		ExpiresAt:       *m.ExpiresAt,
		Types:           make([]string, 0, len(m.Types)),
		Status:          make([]StatusEntry, 0, len(m.Status)),
		HolderPublicKey: *m.HolderPublicKey,
		Claims:          make([]Claim, 0, len(m.Claims)),
	}

	for _, name := range m.Types {
		if name == nil {
			return nil, errMalformed
		}

		credential.Types = append(credential.Types, *name)
	}

	if !bytes.Equal(m.Schema, []byte("null")) {
		var schema *string

		if err := json.Unmarshal(m.Schema, &schema); err != nil || schema == nil {
			return nil, errMalformed
		}

		credential.Schema = schema
	}

	for index := range m.Status {
		entry, err := m.Status[index].read()

		if err != nil {
			return nil, err
		}

		credential.Status = append(credential.Status, entry)
	}

	for index := range m.Claims {
		claim, err := m.Claims[index].read()

		if err != nil {
			return nil, err
		}

		credential.Claims = append(credential.Claims, claim)
	}

	return credential, nil
}

// isEmpty tells whether the document has none of the members of a presentation, which is how
// the library writes a presentation it refused.
func (m *presentationMembers) isEmpty() bool {
	return m.Holder == nil && m.Audience == nil && m.Nonce == nil && m.ID == nil && m.NotBefore == nil &&
		m.ExpiresAt == nil && m.HolderPublicKey == nil && m.Credentials == nil
}

// read reads the members of a presentation, every one of which a verified presentation has.
func (m *presentationMembers) read() (*Presentation, error) {
	if m.Holder == nil || m.Audience == nil || m.Nonce == nil || m.ID == nil || m.NotBefore == nil ||
		m.ExpiresAt == nil || m.HolderPublicKey == nil || m.Credentials == nil {
		return nil, errMalformed
	}

	presentation := &Presentation{
		Holder:          *m.Holder,
		Audience:        *m.Audience,
		Nonce:           *m.Nonce,
		ID:              *m.ID,
		NotBefore:       *m.NotBefore,
		ExpiresAt:       *m.ExpiresAt,
		HolderPublicKey: *m.HolderPublicKey,
		Credentials:     make([]Credential, 0, len(m.Credentials)),
	}

	for index := range m.Credentials {
		credential, err := m.Credentials[index].read()

		if err != nil {
			return nil, err
		}

		presentation.Credentials = append(presentation.Credentials, *credential)
	}

	return presentation, nil
}

// readCredentialDocument reads the document the library writes for a credential. The result
// keeps the document, and holds the credential only when the document says it is valid.
func readCredentialDocument(document []byte) (*CredentialResult, error) {
	var members credentialDocument

	if err := readMembers(document, &members); err != nil {
		return nil, err
	}

	outcome, err := members.outcomeMembers.read()

	if err != nil {
		return nil, err
	}

	result := &CredentialResult{outcome: outcome, document: seal(document)}

	if !outcome.valid {
		if !members.credentialMembers.isEmpty() {
			return nil, errMalformed
		}

		return result, nil
	}

	credential, err := members.credentialMembers.read()

	if err != nil {
		return nil, err
	}

	result.credential = seal(credential)

	return result, nil
}

// readPresentationDocument reads the document the library writes for a presentation. The
// result keeps the document, and holds the presentation only when the document says it is
// valid.
func readPresentationDocument(document []byte) (*PresentationResult, error) {
	var members presentationDocument

	if err := readMembers(document, &members); err != nil {
		return nil, err
	}

	outcome, err := members.outcomeMembers.read()

	if err != nil {
		return nil, err
	}

	result := &PresentationResult{outcome: outcome, document: seal(document)}

	if !outcome.valid {
		if !members.presentationMembers.isEmpty() {
			return nil, errMalformed
		}

		return result, nil
	}

	presentation, err := members.presentationMembers.read()

	if err != nil {
		return nil, err
	}

	result.presentation = seal(presentation)

	return result, nil
}

// readStatusListDocument reads the document the library writes for a status list check. The
// library writes a check that failed with the bit set, so that a caller fails closed, and a
// document that says otherwise is not one it writes.
func readStatusListDocument(document []byte) (*StatusListResult, error) {
	var members statusListDocument

	if err := readMembers(document, &members); err != nil {
		return nil, err
	}

	outcome, err := members.outcomeMembers.read()

	if err != nil {
		return nil, err
	}

	if members.Set == nil || (!outcome.valid && !*members.Set) {
		return nil, errMalformed
	}

	return &StatusListResult{outcome: outcome, document: seal(document), clear: !*members.Set}, nil
}
