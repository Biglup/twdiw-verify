// \file redaction_test.go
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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

// verbs holds the verbs a result is printed with. The last one is no verb of fmt.
var verbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%c", "%U", "%e", "%p", "%t", "%b", "%o", "%z"}

// held is one way a value that is printed, logged or encoded holds a result.
type held struct {
	name  string
	value any
}

// hold gives every way a result is held: on its own, behind pointers, in a field that is
// exported or not, by value and by pointer, and inside a slice, a map and an interface.
func hold[T any](result *T) []held {
	pointer := &result

	return []held{
		{"a value", *result},
		{"a pointer", result},
		{"a pointer to a pointer", pointer},
		{"an exported field", struct {
			Count  int
			Result T
		}{1, *result}},
		{"an exported field that is a pointer", struct {
			Count  int
			Result *T
		}{1, result}},
		{"a pointer to a struct with an exported field", &struct {
			Count  int
			Result T
		}{1, *result}},
		{"an unexported field", struct {
			count  int
			result T
		}{1, *result}},
		{"an unexported field that is a pointer", struct {
			count  int
			result *T
		}{1, result}},
		{"an unexported field that is a pointer to a pointer", struct {
			count  int
			result **T
		}{1, pointer}},
		{"a pointer to a struct with an unexported field", &struct {
			count  int
			result T
		}{1, *result}},
		{"a struct in an unexported field of a struct", struct {
			count int
			inner struct{ result T }
		}{1, struct{ result T }{*result}}},
		{"a slice", []T{*result}},
		{"a slice of pointers", []*T{result}},
		{"an array in an unexported field", struct{ results [1]T }{[1]T{*result}}},
		{"a slice in an unexported field", struct{ results []T }{[]T{*result}}},
		{"a map value", map[string]T{"result": *result}},
		{"a map value that is a pointer", map[string]*T{"result": result}},
		{"a map in an unexported field", struct{ results map[string]T }{map[string]T{"result": *result}}},
		{"an interface", []any{*result}},
		{"an interface that holds a pointer", struct{ Result any }{result}},
		{"an interface in an unexported field", struct{ result any }{*result}},
		{"an interface that holds a pointer in an unexported field", struct{ result any }{result}},
	}
}

// renderings gives the forms fmt prints a text in: the text itself, and its bytes as each
// verb prints them, which is as hexadecimal digits, as numbers and as characters.
func renderings(text string) []string {
	forms := []string{text}

	for _, verb := range verbs {
		if verb == "%p" {
			continue
		}

		form := fmt.Sprintf(verb, []byte(text))

		form = strings.TrimSuffix(strings.TrimPrefix(form, "[]byte{"), "}")
		forms = append(forms, strings.Trim(form, `[]"`))
	}

	return forms
}

// sensitive holds texts that must not be printed, logged or encoded, with the document they
// are from.
type sensitive struct {
	texts    []string
	document []byte
}

// sensitiveOf gives what a credential discloses: the value of every claim, the name of one,
// the issuer, the holder, the key of the holder, the identifier of the credential and the
// document as a whole.
func sensitiveOf(document []byte, credentials ...Credential) sensitive {
	texts := []string{string(document)}

	for index := range credentials {
		credential := &credentials[index]

		texts = append(texts, credential.Issuer, credential.Subject, credential.HolderPublicKey, credential.ID)

		for _, claim := range credential.Claims {
			texts = append(texts, strings.Trim(claim.RawValue, `"`))
		}
	}

	return sensitive{texts: append(texts, "memberId"), document: document}
}

// findIn gives the first sensitive text that is in what was written, in any of the forms fmt
// prints it in or, for the document, in the base64 encoding/json writes bytes in. It gives
// an empty string when there is none.
func (s sensitive) findIn(written string) string {
	for _, text := range s.texts {
		for _, form := range renderings(text) {
			if strings.Contains(written, form) {
				return form
			}
		}
	}

	if encoded := base64.StdEncoding.EncodeToString(s.document); strings.Contains(written, encoded) {
		return encoded
	}

	return ""
}

// requireNoneIn requires that nothing sensitive is in what was written.
func (s sensitive) requireNoneIn(t *testing.T, written, how string) {
	t.Helper()

	if found := s.findIn(written); found != "" {
		t.Errorf("%s writes %.80q, which is in: %.400s", how, found, written)
	}
}

// subject is a result of one kind, every way it is held and what it must not disclose.
type subject struct {
	name      string
	holds     []held
	sensitive sensitive
}

// subjects gives a valid result of each kind. The status list result discloses no claim, and
// what it must not write is its document.
func subjects(t *testing.T) []subject {
	t.Helper()

	credential := verifySample(t)
	presentation := verifyPresentationWith(t, sampleOptions())
	status := checkSampleStatusList(t, "inputs/status-list-revocation-set.json", &StatusListOptions{Now: At(sampleNow)})
	presented := sensitiveOf(presentation.JSON(), presentation.Presentation().Credentials...)

	presented.texts = append(presented.texts, presentation.Presentation().Holder, presentation.Presentation().HolderPublicKey, presentation.Presentation().ID)

	return []subject{
		{"a credential result", hold(credential), sensitiveOf(credential.JSON(), *credential.Credential())},
		{"a presentation result", hold(presentation), presented},
		{"a status list result", hold(status), sensitiveOf(status.JSON())},
	}
}

// TestFindsWhatAPrintedCredentialDiscloses checks the check the other tests of this file rely
// on: that it finds a claim, an identifier or the document in what every verb, encoding/json
// and log/slog write for a value that does not hide them.
func TestFindsWhatAPrintedCredentialDiscloses(t *testing.T) {
	result := verifySample(t)
	open := sensitiveOf(result.JSON(), *result.Credential())
	leaky := struct {
		count      int
		document   []byte
		credential Credential
	}{1, result.JSON(), *result.Credential()}

	for _, verb := range verbs {
		if open.findIn(fmt.Sprintf(verb, leaky)) == "" {
			t.Errorf("nothing is found in what %s prints for a value that hides nothing", verb)
		}

		if open.findIn(fmt.Sprintf(verb, &leaky.document)) == "" && verb != "%p" {
			t.Errorf("nothing is found in what %s prints for a pointer to the document", verb)
		}
	}

	encoded, err := json.Marshal(struct{ Document []byte }{result.JSON()})

	if err != nil || open.findIn(string(encoded)) == "" {
		t.Errorf("nothing is found in the document as encoding/json writes it: %s, %v", encoded, err)
	}

	for name, handler := range handlers() {
		var logged bytes.Buffer

		slog.New(handler(&logged)).Info("verified", "context", struct{ Credential Credential }{*result.Credential()})

		if open.findIn(logged.String()) == "" {
			t.Errorf("nothing is found in what %s logs for a credential", name)
		}
	}
}

// TestPrintsNothingAResultDisclosesWithAnyVerbHoweverItIsHeld checks every verb of fmt
// against every way a result is held, for each kind of result: no claim, no identifier, no
// key and nothing of the document is printed, as text, as hexadecimal digits or as numbers.
func TestPrintsNothingAResultDisclosesWithAnyVerbHoweverItIsHeld(t *testing.T) {
	combinations := 0

	for _, subject := range subjects(t) {
		for _, held := range subject.holds {
			for _, verb := range verbs {
				printed := fmt.Sprintf(verb, held.value)

				subject.sensitive.requireNoneIn(t, printed, fmt.Sprintf("%s for %s as %s", verb, subject.name, held.name))

				combinations++
			}
		}
	}

	if expected := 3 * 22 * len(verbs); combinations != expected {
		t.Errorf("%d combinations were printed and %d are expected", combinations, expected)
	}
}

// handlers gives the two handlers of log/slog, each writing to a buffer.
func handlers() map[string]func(*bytes.Buffer) slog.Handler {
	return map[string]func(*bytes.Buffer) slog.Handler{
		"the JSON handler": func(buffer *bytes.Buffer) slog.Handler {
			return slog.NewJSONHandler(buffer, nil)
		},
		"the text handler": func(buffer *bytes.Buffer) slog.Handler {
			return slog.NewTextHandler(buffer, nil)
		},
	}
}

// TestEncodesAndLogsNothingAResultDisclosesHoweverItIsHeld checks encoding/json and the two
// handlers of log/slog against every way a result is held, for each kind of result: what they
// write holds no claim, no identifier, no key and nothing of the document.
func TestEncodesAndLogsNothingAResultDisclosesHoweverItIsHeld(t *testing.T) {
	for _, subject := range subjects(t) {
		for _, held := range subject.holds {
			how := fmt.Sprintf("%s as %s", subject.name, held.name)
			encoded, err := json.Marshal(held.value)

			if err != nil || !json.Valid(encoded) {
				t.Errorf("encoding/json gave %s, %v for %s", encoded, err, how)
			}

			subject.sensitive.requireNoneIn(t, string(encoded), "encoding/json for "+how)

			for name, handler := range handlers() {
				var logged bytes.Buffer

				logger := slog.New(handler(&logged))

				logger.Info("verified", "context", held.value)
				logger.With("bound", held.value).WithGroup("group").Info("verified", slog.Any("context", held.value))

				if logged.Len() == 0 || strings.Contains(logged.String(), "!ERROR") || strings.Contains(logged.String(), "!PANIC") {
					t.Errorf("%s gave %q for %s", name, logged.String(), how)
				}

				subject.sensitive.requireNoneIn(t, logged.String(), name+" for "+how)
			}
		}
	}
}

// TestEncodesAResultAsItsTypeAndItsResultCode checks the forms a result is encoded and logged
// in: an object with the type, the validity, the error name and the error code for
// encoding/json, what String gives as text, and the same for a result inside another value,
// where log/slog does not ask LogValue.
func TestEncodesAResultAsItsTypeAndItsResultCode(t *testing.T) {
	result := verifySample(t)
	refused := verifyCredentialAt(t, "inputs/credential.txt", 1798761599)
	presentation := verifyPresentationWith(t, sampleOptions())
	status := checkSampleStatusList(t, "inputs/status-list-revocation.json", &StatusListOptions{Now: At(sampleNow)})

	encoded := []struct {
		value    any
		expected string
	}{
		{result, `{"type":"CredentialResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}`},
		{*refused, `{"type":"CredentialResult","valid":false,"error":"TWDIW_ERROR_EXPIRED","error_code":10}`},
		{presentation, `{"type":"PresentationResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}`},
		{status, `{"type":"StatusListResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}`},
		{CredentialResult{}, `{"type":"CredentialResult","valid":false,"error":"","error_code":0}`},
		{struct{ Result *CredentialResult }{result}, `{"Result":{"type":"CredentialResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}}`},
		{struct{ result CredentialResult }{*result}, `{}`},
		{map[string]StatusListResult{"status": *status}, `{"status":{"type":"StatusListResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}}`},
	}

	for _, with := range encoded {
		if got, err := json.Marshal(with.value); err != nil || string(got) != with.expected {
			t.Errorf("a result is encoded as %s, %v and %s is expected", got, err, with.expected)
		}
	}

	texts := map[string]string{
		"CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}":         marshalText(t, result),
		"CredentialResult{Valid: false, ErrorName: TWDIW_ERROR_EXPIRED, ErrorCode: 10}": marshalText(t, *refused),
		"PresentationResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}":       marshalText(t, presentation),
		"StatusListResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}":         marshalText(t, status),
	}

	for expected, got := range texts {
		if got != expected {
			t.Errorf("a result is encoded as the text %s and %s is expected", got, expected)
		}
	}

	var asJSON, asText bytes.Buffer

	context := struct{ Result *CredentialResult }{result}

	slog.New(slog.NewJSONHandler(&asJSON, nil)).Info("verified", "context", context, "result", result)
	slog.New(slog.NewTextHandler(&asText, nil)).Info("verified", "context", context, "result", result)

	if !strings.Contains(asJSON.String(), `"context":{"Result":{"type":"CredentialResult","valid":true,"error":"TWDIW_SUCCESS","error_code":0}}`) ||
		!strings.Contains(asJSON.String(), `"result":{"valid":true,"error":"TWDIW_SUCCESS","error_code":0}`) {
		t.Errorf("the JSON handler logged %s", asJSON.String())
	}

	if !strings.Contains(asText.String(), `context="{Result:CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}}"`) ||
		!strings.Contains(asText.String(), "result.valid=true result.error=TWDIW_SUCCESS result.error_code=0") {
		t.Errorf("the text handler logged %s", asText.String())
	}
}

// marshalText gives the text an encoder that writes a value as text gets for it.
func marshalText(t *testing.T, value interface{ MarshalText() ([]byte, error) }) string {
	t.Helper()

	text, err := value.MarshalText()

	if err != nil {
		t.Fatal(err)
	}

	return string(text)
}

// TestGivesACopyOfTheDocumentAndTheSameVerifiedData checks that JSON gives a new copy each
// time, so a caller that changes one does not change the result, that JSONText gives the same
// bytes, and that the verified data is the one the result holds.
func TestGivesACopyOfTheDocumentAndTheSameVerifiedData(t *testing.T) {
	result := verifySample(t)
	presentation := verifyPresentationWith(t, sampleOptions())
	status := checkSampleStatusList(t, "inputs/status-list-revocation.json", &StatusListOptions{Now: At(sampleNow)})

	reads := []struct {
		bytes func() []byte
		text  func() string
	}{{result.JSON, result.JSONText}, {presentation.JSON, presentation.JSONText}, {status.JSON, status.JSONText}}

	for _, read := range reads {
		first := read.bytes()
		expected := string(first)

		if read.text() != expected {
			t.Errorf("the text of the document is not its bytes: %s", read.text())
		}

		for index := range first {
			first[index] = 'x'
		}

		if second := read.bytes(); string(second) != expected || &second[0] == &first[0] || cap(second) != len(second) {
			t.Errorf("a change to the document a result gave reached the result: %s", second)
		}
	}

	if result.Credential() == nil || result.Credential() != result.Credential() {
		t.Error("a result does not give the credential it holds")
	}

	if presentation.Presentation() == nil || presentation.Presentation() != presentation.Presentation() {
		t.Error("a result does not give the presentation it holds")
	}

	copied := *result

	if copied.Credential() != result.Credential() || !bytes.Equal(copied.JSON(), result.JSON()) || copied.String() != result.String() {
		t.Error("a copy of a result is not the result")
	}
}

// TestHasZeroValuesThatAcceptNothing checks that a result nothing was verified for is not
// valid, holds nothing and, for a status list, has the bit set, so that it fails closed.
func TestHasZeroValuesThatAcceptNothing(t *testing.T) {
	var credential CredentialResult

	var presentation PresentationResult

	var status StatusListResult

	if credential.Valid() || credential.ErrorName() != "" || credential.ErrorCode() != 0 || credential.Message() != "" ||
		credential.JSON() != nil || credential.JSONText() != "" || credential.Credential() != nil {
		t.Errorf("the zero value of a credential result is %#v", credential)
	}

	if presentation.Valid() || presentation.JSON() != nil || presentation.JSONText() != "" || presentation.Presentation() != nil {
		t.Errorf("the zero value of a presentation result is %#v", presentation)
	}

	if status.Valid() || status.JSON() != nil || status.JSONText() != "" || !status.Set() {
		t.Errorf("the zero value of a status list result is %#v", status)
	}

	if got := fmt.Sprintf("%v %v %v", credential, &presentation, status); got != "CredentialResult{Valid: false, ErrorName: , ErrorCode: 0} "+
		"PresentationResult{Valid: false, ErrorName: , ErrorCode: 0} StatusListResult{Valid: false, ErrorName: , ErrorCode: 0}" {
		t.Errorf("the zero values print as %s", got)
	}
}

// TestHasResultsThatAreNotErrors checks that no result, and no pointer to one, satisfies the
// error interface, so that a result cannot be returned or compared as the error of a call.
func TestHasResultsThatAreNotErrors(t *testing.T) {
	results := []any{
		CredentialResult{}, &CredentialResult{},
		PresentationResult{}, &PresentationResult{},
		StatusListResult{}, &StatusListResult{},
		verifySample(t),
	}

	for _, result := range results {
		if _, isError := result.(error); isError {
			t.Errorf("%T satisfies the error interface", result)
		}

		if _, hasMethod := reflect.TypeOf(result).MethodByName("Error"); hasMethod {
			t.Errorf("%T has an Error method", result)
		}

		if _, hasMethod := reflect.TypeOf(result).MethodByName("ErrorName"); !hasMethod {
			t.Errorf("%T has no ErrorName method", result)
		}
	}
}
