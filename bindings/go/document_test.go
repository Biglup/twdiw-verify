// \file document_test.go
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
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Biglup/twdiw-verify/bindings/go/internal/native"
)

// refusedDocument is a failure document as the library writes it.
const refusedDocument = `{"valid":false,"error":"TWDIW_ERROR_EXPIRED","error_code":10,"message":"Expired."}`

// outcomeText is the start of a document of a check that succeeded.
const outcomeText = `"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation."`

// credentialText holds the members of a verified credential in the form the library writes,
// with a claim of every kind of value.
var credentialText = escape(`"issuer":"did:key:issuer","subject":"did:key:subject","id":"urn:id","not_before":1767225600,` +
	`"expires_at":9223372036854775807,"types":["VerifiableCredential"],"schema":null,` +
	`"status":[{"list":"https://issuer.example/r0","index":"7","purpose":"revocation"}],` +
	`"holder_public_key":"00ff","claims":[{"name":"name","value":"王%u5c0f%"明"},` +
	`{"name":"nested","value":{"a":[1,-2.5e3,true,null,{"b":[]}],"a":"}]"}},{"name":"nothing","value":null}]`)

// acceptedDocument is the document of a valid credential.
var acceptedDocument = "{" + outcomeText + "," + credentialText + "}"

// presentedDocument is the document of a valid presentation of two credentials.
var presentedDocument = "{" + outcomeText + `,"holder":"did:key:subject","audience":"https://verifier.example","nonce":"n",` +
	`"id":"urn:presentation","not_before":1,"expires_at":2,"holder_public_key":"00ff","credentials":[{` +
	credentialText + "},{" + credentialText + "}]}"

// clearDocument is the document of a status list check that succeeded with the bit clear.
var clearDocument = "{" + outcomeText + `,"set":false}`

// nest wraps a number in arrays, one inside the other.
func nest(arrays int) string {
	return strings.Repeat("[", arrays) + "1" + strings.Repeat("]", arrays)
}

// withClaimValue gives the document of a valid credential whose one claim has a value.
func withClaimValue(value string) string {
	start := strings.Index(acceptedDocument, `"claims":`)

	return acceptedDocument[:start] + `"claims":[{"name":"n","value":` + value + "}]}"
}

// readAll reads a text as the document of each kind, and tells for each whether it was read.
func readAll(document string) [3]bool {
	_, credentialError := readCredentialDocument([]byte(document))
	_, presentationError := readPresentationDocument([]byte(document))
	_, statusError := readStatusListDocument([]byte(document))

	for _, err := range []error{credentialError, presentationError, statusError} {
		if err != nil && err != errMalformed {
			panic(err)
		}
	}

	return [3]bool{credentialError == nil, presentationError == nil, statusError == nil}
}

// TestReadsADocumentTheLibraryWrites checks the typed results of the three kinds of document,
// which keep the document they were read from.
func TestReadsADocumentTheLibraryWrites(t *testing.T) {
	refused, err := readCredentialDocument([]byte(refusedDocument))

	if err != nil || refused.Valid() || refused.ErrorName() != "TWDIW_ERROR_EXPIRED" || refused.ErrorCode() != 10 ||
		refused.Message() != "Expired." || string(refused.JSON()) != refusedDocument || refused.Credential() != nil {
		t.Errorf("the refused document was read as %+v, %v", refused, err)
	}

	accepted, err := readCredentialDocument([]byte(acceptedDocument))

	if err != nil || !accepted.Valid() || string(accepted.JSON()) != acceptedDocument {
		t.Fatalf("the accepted document was read as %+v, %v", accepted, err)
	}

	expected := &Credential{
		Issuer:          "did:key:issuer",
		Subject:         "did:key:subject",
		ID:              "urn:id",
		NotBefore:       1767225600,
		ExpiresAt:       9223372036854775807,
		Types:           []string{"VerifiableCredential"},
		Status:          []StatusEntry{{List: "https://issuer.example/r0", Index: "7", Purpose: "revocation"}},
		HolderPublicKey: "00ff",
		Claims: []Claim{
			{Name: "name", RawValue: escape(`"王%u5c0f%"明"`), Value: `王小"明`},
			{
				Name:     "nested",
				RawValue: `{"a":[1,-2.5e3,true,null,{"b":[]}],"a":"}]"}`,
				Value:    map[string]any{"a": "}]"},
			},
			{Name: "nothing", RawValue: "null", Value: nil},
		},
	}

	if !reflect.DeepEqual(accepted.Credential(), expected) {
		t.Errorf("the credential was read as %+v", accepted.Credential())
	}

	presented, err := readPresentationDocument([]byte(presentedDocument))

	if err != nil || !presented.Valid() || string(presented.JSON()) != presentedDocument {
		t.Fatalf("the presentation was read as %+v, %v", presented, err)
	}

	if presentation := presented.Presentation(); presentation.Holder != "did:key:subject" || presentation.Audience != "https://verifier.example" ||
		presentation.Nonce != "n" || presentation.ID != "urn:presentation" || presentation.NotBefore != 1 || presentation.ExpiresAt != 2 ||
		presentation.HolderPublicKey != "00ff" || !reflect.DeepEqual(presentation.Credentials, []Credential{*expected, *expected}) {
		t.Errorf("the presentation was read as %+v", presentation)
	}

	refusedPresentation, err := readPresentationDocument([]byte(refusedDocument))

	if err != nil || refusedPresentation.Valid() || refusedPresentation.Presentation() != nil {
		t.Errorf("the refused presentation was read as %+v, %v", refusedPresentation, err)
	}

	for document, set := range map[string]bool{
		clearDocument:                      false,
		"{" + outcomeText + `,"set":true}`: true,
		refusedDocument[:len(refusedDocument)-1] + `,"set":true}`: true,
	} {
		status, err := readStatusListDocument([]byte(document))

		if err != nil || status.Set() != set || string(status.JSON()) != document || status.Valid() != (status.ErrorCode() == 0) {
			t.Errorf("%s was read as %+v, %v", document, status, err)
		}
	}

	withSchema, err := readCredentialDocument([]byte(strings.Replace(acceptedDocument, `"schema":null`, `"schema":"urn:schema"`, 1)))

	if err != nil || withSchema.Credential().Schema == nil || *withSchema.Credential().Schema != "urn:schema" {
		t.Errorf("the document with a schema was read as %+v, %v", withSchema, err)
	}
}

// TestRefusesADocumentTheLibraryNeverWrites checks texts that are not a document of the
// library: each is refused, as the document of every kind.
func TestRefusesADocumentTheLibraryNeverWrites(t *testing.T) {
	documents := []string{
		"",
		"{}",
		"[]",
		"null",
		"true",
		`"valid"`,
		`{"valid":true}`,
		"\xff",
		refusedDocument + refusedDocument,
		refusedDocument + "x",
		refusedDocument[:len(refusedDocument)-1],
		refusedDocument[:len(refusedDocument)-1] + `,"other":1}`,
		strings.Replace(refusedDocument, "Expired.", "Expired\xff", 1),
		strings.Replace(refusedDocument, "false", "true", 1),
		strings.Replace(refusedDocument, "false", `"false"`, 1),
		strings.Replace(refusedDocument, "false", "null", 1),
		strings.Replace(refusedDocument, "10", "0", 1),
		strings.Replace(refusedDocument, "10", "10.5", 1),
		strings.Replace(refusedDocument, "10", `"10"`, 1),
		strings.Replace(refusedDocument, "10", "2147483648", 1),
		strings.Replace(refusedDocument, `"TWDIW_ERROR_EXPIRED"`, "7", 1),
		strings.Replace(refusedDocument, `"Expired."`, "null", 1),
		"[" + refusedDocument + "]",
	}

	for _, member := range []string{`"valid":false,`, `"error":"TWDIW_ERROR_EXPIRED",`, `"error_code":10,`} {
		documents = append(documents, strings.Replace(refusedDocument, member, "", 1))
	}

	documents = append(documents, strings.Replace(refusedDocument, `,"message":"Expired."`, "", 1))

	for _, document := range documents {
		if read := readAll(document); read != [3]bool{} {
			t.Errorf("%q was read: %v", document, read)
		}

		if read := readAll(strings.Replace(document, "}", `,"set":true}`, 1)); read[0] || read[1] {
			t.Errorf("%q with a bit was read as a credential or a presentation: %v", document, read)
		}
	}

	if read := readAll(refusedDocument); read != [3]bool{true, true, false} {
		t.Errorf("the refused document was read as %v", read)
	}

	if read := readAll(acceptedDocument); read != [3]bool{true, false, false} {
		t.Errorf("the document of a credential was read as %v", read)
	}

	if read := readAll(presentedDocument); read != [3]bool{false, true, false} {
		t.Errorf("the document of a presentation was read as %v", read)
	}

	if read := readAll(clearDocument); read != [3]bool{false, false, true} {
		t.Errorf("the document of a status list was read as %v", read)
	}

	if read := readAll(refusedDocument[:len(refusedDocument)-1] + `,"set":false}`); read != [3]bool{} {
		t.Errorf("a check that failed with a bit that is not set was read: %v", read)
	}

	if read := readAll(refusedDocument[:len(refusedDocument)-1] + "," + credentialText + "}"); read != [3]bool{} {
		t.Errorf("a refused document with the members of a credential was read: %v", read)
	}
}

// TestRefusesACredentialThatLacksAMember checks that a valid document without one of the
// members of a credential or of a presentation, or with one of another type, is refused.
func TestRefusesACredentialThatLacksAMember(t *testing.T) {
	members := []string{
		`"issuer":"did:key:issuer",`,
		`"subject":"did:key:subject",`,
		`"id":"urn:id",`,
		`"not_before":1767225600,`,
		`"expires_at":9223372036854775807,`,
		`"types":["VerifiableCredential"],`,
		`"schema":null,`,
		`"status":[{"list":"https://issuer.example/r0","index":"7","purpose":"revocation"}],`,
		`"holder_public_key":"00ff",`,
		`"list":"https://issuer.example/r0",`,
		`"index":"7",`,
		`"name":"name",`,
		`"holder":"did:key:subject",`,
		`"audience":"https://verifier.example",`,
		`"nonce":"n",`,
		`"id":"urn:presentation",`,
		`"not_before":1,`,
		`"expires_at":2,`,
	}

	for _, member := range members {
		for _, document := range []string{acceptedDocument, presentedDocument} {
			if !strings.Contains(document, member) {
				continue
			}

			if read := readAll(strings.Replace(document, member, "", 1)); read != [3]bool{} {
				t.Errorf("a document without %s was read: %v", member, read)
			}
		}
	}

	changes := [][2]string{
		{`"schema":null`, `"schema":7`},
		{`"schema":null`, `"schema":["urn:schema"]`},
		{`"types":["VerifiableCredential"]`, `"types":null`},
		{`"types":["VerifiableCredential"]`, `"types":[null]`},
		{`"types":["VerifiableCredential"]`, `"types":[7]`},
		{`"types":["VerifiableCredential"]`, `"types":"VerifiableCredential"`},
		{`"status":[{`, `"status":[null,{`},
		{`"status":[{`, `"status":[{"other":1,`},
		{`"index":"7"`, `"index":7`},
		{`"claims":[{`, `"claims":[{"name":"n"},{`},
		{`"claims":[{`, `"claims":[{"value":1},{`},
		{`"claims":[{`, `"claims":[7,{`},
		{`"not_before":1767225600`, `"not_before":"1767225600"`},
		{`"not_before":1767225600`, `"not_before":1767225600.5`},
		{`"not_before":1767225600`, `"not_before":9223372036854775808`},
		{`"expires_at":9223372036854775807`, `"expires_at":1e3`},
		{`"issuer":"did:key:issuer"`, `"issuer":null`},
		{`"holder_public_key":"00ff"`, `"holder_public_key":255`},
		{`,"claims":[`, `,"other":1,"claims":[`},
	}

	for _, change := range changes {
		if read := readAll(strings.Replace(acceptedDocument, change[0], change[1], 1)); read != [3]bool{} {
			t.Errorf("a document with %s was read: %v", change[1], read)
		}

		if read := readAll(strings.Replace(presentedDocument, change[0], change[1], 1)); read != [3]bool{} {
			t.Errorf("a presentation with %s was read: %v", change[1], read)
		}
	}

	if read := readAll(strings.Replace(presentedDocument, `"credentials":[{`, `"credentials":[null,{`, 1)); read != [3]bool{} {
		t.Errorf("a presentation with a credential that is null was read: %v", read)
	}

	withoutCredentials := presentedDocument[:strings.Index(presentedDocument, `,"credentials"`)] + "}"

	if read := readAll(withoutCredentials); read != [3]bool{} {
		t.Errorf("a presentation without credentials was read: %v", read)
	}
}

// TestReadsTheValueOfAClaimUpToTheDepthOfTheLibrary checks the kinds of value a claim has,
// the deepest nesting the library writes, and that a deeper value or a text that is not one
// JSON value is refused.
func TestReadsTheValueOfAClaimUpToTheDepthOfTheLibrary(t *testing.T) {
	values := map[string]any{
		"null":                           nil,
		"true":                           true,
		"false":                          false,
		`""`:                             "",
		`"a"`:                            "a",
		"0":                              json.Number("0"),
		"-0":                             json.Number("-0"),
		"1e999":                          json.Number("1e999"),
		"0.1":                            json.Number("0.1"),
		"[]":                             []any{},
		"{}":                             map[string]any{},
		`{"a":{}}`:                       map[string]any{"a": map[string]any{}},
		`[[],[1]]`:                       []any{[]any{}, []any{json.Number("1")}},
		"123456789012345678901234567890": json.Number("123456789012345678901234567890"),
	}

	for text, expected := range values {
		result, err := readCredentialDocument([]byte(withClaimValue(text)))

		if err != nil {
			t.Errorf("the value %s was refused", text)

			continue
		}

		if claim := result.Credential().Claims[0]; claim.RawValue != text || !reflect.DeepEqual(claim.Value, expected) {
			t.Errorf("the value %s was read as %s, %#v", text, claim.RawValue, claim.Value)
		}
	}

	atLimit, err := readCredentialDocument([]byte(withClaimValue(nest(maxClaimDepth))))

	if err != nil || atLimit.Credential().Claims[0].RawValue != nest(maxClaimDepth) || depthOf(atLimit.Credential().Claims[0].Value) != maxClaimDepth {
		t.Errorf("a value at the deepest nesting was read as %+v, %v", atLimit, err)
	}

	for _, text := range []string{nest(maxClaimDepth + 1), nest(200), `{"a":` + nest(maxClaimDepth) + "}", "", "tru", "01", "1 2", "[1,]", `{"a"}`, `"a`, "nul", "+1", "'a'"} {
		if result, err := readCredentialDocument([]byte(withClaimValue(text))); err != errMalformed {
			t.Errorf("the value %q was read as %+v, %v", text, result, err)
		}
	}

	if maxClaimDepth != 32 {
		t.Errorf("the deepest nesting is %d", maxClaimDepth)
	}

	for value, depth := range map[string]int{"1": 0, `"a"`: 0, "null": 0, "[]": 1, "{}": 1, "[[1]]": 2, `{"a":[{}]}`: 3, `[1,[2,[3]],{"a":4}]`: 3} {
		var read any

		if err := json.Unmarshal([]byte(value), &read); err != nil || depthOf(read) != depth {
			t.Errorf("the depth of %s is %d, %v", value, depthOf(read), err)
		}
	}
}

// TestReadsOrRefusesAChangedDocumentWithoutAPanic cuts valid documents at every byte and
// replaces every byte of them, and requires that each text is read or refused: a text that
// is cut is never read, and what is read holds what it was read from.
func TestReadsOrRefusesAChangedDocumentWithoutAPanic(t *testing.T) {
	replacements := []byte{'"', '\\', '{', '}', '[', ']', ',', ':', '0', 'x', ' ', 0, 0xff}
	texts := 0

	for _, document := range []string{refusedDocument, acceptedDocument, presentedDocument, clearDocument} {
		for length := 0; length < len(document); length++ {
			if read := readAll(document[:length]); read != [3]bool{} {
				t.Errorf("%q was read: %v", document[:length], read)
			}

			texts++
		}

		for position := 0; position < len(document); position++ {
			for _, replacement := range replacements {
				changed := []byte(document)
				changed[position] = replacement
				texts++

				credential, credentialError := readCredentialDocument(changed)
				presentation, presentationError := readPresentationDocument(changed)
				status, statusError := readStatusListDocument(changed)

				if credentialError == nil && (string(credential.JSON()) != string(changed) || credential.Valid() != (credential.Credential() != nil)) {
					t.Errorf("%q was read as %+v", changed, credential)
				}

				if presentationError == nil && (string(presentation.JSON()) != string(changed) || presentation.Valid() != (presentation.Presentation() != nil)) {
					t.Errorf("%q was read as %+v", changed, presentation)
				}

				if statusError == nil && (string(status.JSON()) != string(changed) || (!status.Valid() && !status.Set())) {
					t.Errorf("%q was read as %+v", changed, status)
				}
			}
		}
	}

	t.Logf("reader: %d changed documents read or refused", texts)
}

// TestReportsADocumentTheLibraryNeverWritesAsADefect checks that a document that cannot be
// read and a call that gave none are errors of the package with the result code of the call,
// never a panic, and that the error holds nothing of the document.
func TestReportsADocumentTheLibraryNeverWritesAsADefect(t *testing.T) {
	for _, document := range []string{"", "{}", "[]", `{"valid":true}`, "\xff", `{"secret":"王小明"}`} {
		for _, code := range []int32{native.Success, 10} {
			given := native.Document{Code: code, JSON: []byte(document)}

			_, credentialError := readDocument(given, nil, readCredentialDocument)
			_, presentationError := readDocument(given, nil, readPresentationDocument)
			_, statusError := readDocument(given, nil, readStatusListDocument)

			for _, err := range []error{credentialError, presentationError, statusError} {
				var internal *InternalError

				if !errors.As(err, &internal) || !errors.Is(err, ErrInternal) || internal.Code != code {
					t.Errorf("%q with the code %d gave %v", document, code, err)

					continue
				}

				if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "王小明") {
					t.Errorf("the error holds the document: %v", err)
				}
			}
		}
	}

	result, err := readDocument(native.Document{Code: 10, JSON: []byte(refusedDocument)}, nil, readCredentialDocument)

	if err != nil || result.ErrorCode() != 10 || string(result.JSON()) != refusedDocument {
		t.Errorf("a document the library writes gave %+v, %v", result, err)
	}

	var internal *InternalError
	var outOfMemory *OutOfMemoryError

	result, err = readDocument(native.Document{}, &native.DefectError{Code: 9}, readCredentialDocument)

	if result != nil || !errors.As(err, &internal) || internal.Code != 9 {
		t.Errorf("a defect of the library gave %+v, %v", result, err)
	}

	result, err = readDocument(native.Document{}, &native.OutOfMemoryError{Size: 77}, readCredentialDocument)

	if result != nil || !errors.As(err, &outOfMemory) || !errors.Is(err, ErrOutOfMemory) || outOfMemory.Size != 77 {
		t.Errorf("a call without memory gave %+v, %v", result, err)
	}

	result, err = readDocument(native.Document{}, errors.New("another error"), readCredentialDocument)

	if result != nil || !errors.Is(err, ErrInternal) || strings.Contains(err.Error(), "another") {
		t.Errorf("an error of another kind gave %+v, %v", result, err)
	}
}
