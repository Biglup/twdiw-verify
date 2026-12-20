// \file api_test.go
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
	"fmt"
	"log/slog"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// verifyCredentialAt verifies an input of the shared test data as a credential at a time.
func verifyCredentialAt(t *testing.T, input string, now int64) *CredentialResult {
	t.Helper()

	result, err := VerifyCredential(readFile(t, input), &CredentialOptions{Now: At(now)})

	if err != nil {
		t.Fatalf("%s gave an error: %v", input, err)
	}

	return result
}

// verifyPresentationWith verifies the presentation of the shared test data with options.
func verifyPresentationWith(t *testing.T, options *PresentationOptions) *PresentationResult {
	t.Helper()

	result, err := VerifyPresentation(readFile(t, "inputs/presentation.txt"), options)

	if err != nil {
		t.Fatalf("the sample presentation gave an error: %v", err)
	}

	return result
}

// checkSampleStatusList checks the status entry of the shared test data against a list, with
// the key set of the shared test data.
func checkSampleStatusList(t *testing.T, list string, options *StatusListOptions) *StatusListResult {
	t.Helper()

	result, err := CheckStatusList(readFile(t, list), readFile(t, "inputs/status-keys.json"),
		[]byte(sampleStatusList), []byte("7"), []byte("revocation"), options)

	if err != nil {
		t.Fatalf("%s gave an error: %v", list, err)
	}

	return result
}

// findClaim finds the claim of a name in a credential.
func findClaim(t *testing.T, credential *Credential, name string) Claim {
	t.Helper()

	for _, claim := range credential.Claims {
		if claim.Name == name {
			return claim
		}
	}

	t.Fatalf("the credential has no claim %s", name)

	return Claim{}
}

// escape gives a JSON text with a backslash in place of each percent sign, for the escape
// sequences of a text.
func escape(text string) string {
	return strings.ReplaceAll(text, "%", `\`)
}

// requireTooLong requires the error of a text of a name that is longer than a limit.
func requireTooLong(t *testing.T, err error, name string, limit int) {
	t.Helper()

	var tooLong *InputTooLongError

	if !errors.As(err, &tooLong) || !errors.Is(err, ErrInputTooLong) {
		t.Fatalf("the error is %v and not the one of a text that is too long", err)
	}

	if tooLong.Name != name || tooLong.Limit != limit {
		t.Errorf("the error names %s and the limit %d, and %s and %d are expected", tooLong.Name, tooLong.Limit, name, limit)
	}
}

// TestGivesTheVersionOfTheLibrary checks that the version is the one of the VERSION file of
// the repository.
func TestGivesTheVersionOfTheLibrary(t *testing.T) {
	content, err := os.ReadFile("../../VERSION")

	if err != nil {
		t.Fatal(err)
	}

	if expected := strings.TrimSpace(string(content)); Version() != expected || expected == "" {
		t.Errorf("the version is %q and the VERSION file says %q", Version(), expected)
	}
}

// TestGivesWhatAValidCredentialSays checks every member of the typed result of a credential.
func TestGivesWhatAValidCredentialSays(t *testing.T) {
	result := verifySample(t)

	if !result.Valid() || result.ErrorName() != "TWDIW_SUCCESS" || result.ErrorCode() != 0 || result.Message() != "Successful operation." {
		t.Fatalf("the result is %v, %q", result, result.Message())
	}

	if !bytes.Equal(result.JSON(), readFile(t, "expected/credential_valid.json")) {
		t.Errorf("the document is %s", result.JSON())
	}

	credential := result.Credential()

	if credential == nil {
		t.Fatal("a valid result holds no credential")
	}

	schema := "https://issuer.example/api/schema/ExampleMemberCredential"
	expected := &Credential{
		Issuer:    credential.Issuer,
		Subject:   credential.Subject,
		ID:        "https://issuer.example/api/credential/00000000-0000-4000-8000-000000000001",
		NotBefore: 1767225600,
		ExpiresAt: 1798761599,
		Types:     []string{"VerifiableCredential", "ExampleMemberCredential"},
		Schema:    &schema,
		Status: []StatusEntry{
			{List: sampleStatusList, Index: "7", Purpose: "revocation"},
			{List: "https://issuer.example/api/status-list/ExampleMemberCredential/s0", Index: "7", Purpose: "suspension"},
		},
		HolderPublicKey: "4267411d117c2d528b9e5d7de9c3386b88294dcbd1702111671ec4bd00c3ad70" +
			"e5ab22d62d7f21e65713a19fe00e35d9798d309c5cee26e608af1aac941324f4",
		Claims: []Claim{
			{Name: "name", RawValue: `"王小明"`, Value: "王小明"},
			{Name: "memberId", RawValue: `"A000000001"`, Value: "A000000001"},
			{Name: "level", RawValue: `"gold"`, Value: "gold"},
		},
	}

	if !reflect.DeepEqual(credential, expected) {
		t.Errorf("the credential is %+v", *credential)
	}

	if !strings.HasPrefix(credential.Issuer, "did:key:z") || !strings.HasPrefix(credential.Subject, "did:key:z") ||
		credential.Issuer == credential.Subject {
		t.Errorf("the issuer is %s and the subject %s", credential.Issuer, credential.Subject)
	}
}

// TestGivesNoSchemaAsNil checks that a credential that names no schema has a nil schema, and
// one with no disclosure a list of no claims.
func TestGivesNoSchemaAsNil(t *testing.T) {
	withoutSchema := verifyCredentialAt(t, "inputs/credential-no-schema.txt", sampleNow)
	withoutClaims := verifyCredentialAt(t, "inputs/credential-no-disclosures.txt", sampleNow)

	if !withoutSchema.Valid() || withoutSchema.Credential().Schema != nil {
		t.Errorf("the credential without a schema gave %v", withoutSchema)
	}

	if !withoutClaims.Valid() || withoutClaims.Credential().Claims == nil || len(withoutClaims.Credential().Claims) != 0 {
		t.Errorf("the credential without disclosures gave %v", withoutClaims)
	}
}

// TestGivesNothingFromACredentialThatIsRefused checks that a refused credential is a result
// and not an error, and that the result holds the reason and nothing of the credential.
func TestGivesNothingFromACredentialThatIsRefused(t *testing.T) {
	result := verifyCredentialAt(t, "inputs/credential.txt", 1798761599)

	if result.Valid() || result.ErrorName() != "TWDIW_ERROR_EXPIRED" || result.ErrorCode() != 10 || result.Message() != "Expired." {
		t.Errorf("the result is %v, %q", result, result.Message())
	}

	if result.Credential() != nil {
		t.Error("a result that is not valid holds a credential")
	}

	if string(result.JSON()) != `{"valid":false,"error":"TWDIW_ERROR_EXPIRED","error_code":10,"message":"Expired."}` {
		t.Errorf("the document is %s", result.JSON())
	}
}

// TestRefusesTextThatIsNotACredentialWithAResult checks that texts that are no credential at
// all, an empty one and a nil one among them, are refused by the library with a result.
func TestRefusesTextThatIsNotACredentialWithAResult(t *testing.T) {
	texts := [][]byte{[]byte("not a credential"), {}, nil, []byte("a.b.c"), []byte("~"), {0}}

	for _, text := range texts {
		for _, options := range []*CredentialOptions{nil, {}, {Now: At(sampleNow)}} {
			result, err := VerifyCredential(text, options)

			if err != nil || result.Valid() || result.Credential() != nil || result.ErrorCode() == 0 {
				t.Errorf("%q gave %v, %v", text, result, err)
			}

			fromString, err := VerifyCredentialString(string(text), options)

			if err != nil || !bytes.Equal(fromString.JSON(), result.JSON()) {
				t.Errorf("%q as a string gave %v, %v", text, fromString, err)
			}
		}
	}
}

// TestKeepsTheValueOfAClaimAsTextAndParsed checks that the value of a claim is given out as
// the exact text of the document and as a value read from it, for the values a JSON reader
// does not keep: numbers beyond a double, and member names that are repeated.
func TestKeepsTheValueOfAClaimAsTextAndParsed(t *testing.T) {
	credential := verifyCredentialAt(t, "inputs/credential-claim-white-space.txt", sampleNow).Credential()

	if credential == nil {
		t.Fatal("the case is valid")
	}

	numbers := findClaim(t, credential, "numbers")
	texts := []string{"1e999", "-0", "1.0E+2", "0.10000000000000000000000000001", "123456789012345678901234567890", "-1E-400"}

	if numbers.RawValue != "["+strings.Join(texts, ",")+"]" {
		t.Errorf("the numbers are %s", numbers.RawValue)
	}

	values, isArray := numbers.Value.([]any)

	if !isArray || len(values) != len(texts) {
		t.Fatalf("the numbers were read as %#v", numbers.Value)
	}

	for index, text := range texts {
		if values[index] != json.Number(text) {
			t.Errorf("the number %s was read as %#v", text, values[index])
		}
	}

	if _, err := values[0].(json.Number).Float64(); err == nil {
		t.Error("1e999 was read into a double without an error")
	}

	if hundred, err := values[2].(json.Number).Float64(); err != nil || hundred != 100 {
		t.Errorf("1.0E+2 is %v, %v", hundred, err)
	}

	repeated := findClaim(t, credential, "repeatedNames")

	if repeated.RawValue != `{"a":1,"a":2,"b":{"a":3,"a":null}}` {
		t.Errorf("the repeated names are %s", repeated.RawValue)
	}

	if !reflect.DeepEqual(repeated.Value, map[string]any{"a": json.Number("2"), "b": map[string]any{"a": nil}}) {
		t.Errorf("the repeated names were read as %#v", repeated.Value)
	}

	spaces := findClaim(t, credential, "spacesInStrings")
	members, isObject := spaces.Value.(map[string]any)
	written := `{"name":"spacesInStrings","value":` + spaces.RawValue + `}`

	if !bytes.Contains(readFile(t, "expected/credential_claim_white_space.json"), []byte(written)) ||
		!strings.HasPrefix(spaces.RawValue, `{"a b":"  two  spaces  ","c":" \" , [ ] { } : \t ","back\\":" `) {
		t.Errorf("the strings with spaces are %s", spaces.RawValue)
	}

	if !isObject || len(members) != 3 || members["a b"] != "  two  spaces  " || members["c"] != " \" , [ ] { } : \t " {
		t.Errorf("the strings with spaces were read as %#v", spaces.Value)
	}

	expected := []Claim{
		{Name: "string", RawValue: `" plain text "`, Value: " plain text "},
		{Name: "literal", RawValue: "true", Value: true},
		{Name: "number", RawValue: "12", Value: json.Number("12")},
		{Name: "emptyArray", RawValue: "[]", Value: []any{}},
		{Name: "emptyObject", RawValue: "{}", Value: map[string]any{}},
	}

	if !reflect.DeepEqual(credential.Claims[5:], expected) {
		t.Errorf("the last claims are %#v", credential.Claims[5:])
	}
}

// TestReadsEveryKindOfClaimValue checks the values of the claims of the shared test data,
// with a null, an integer beyond 64 bits and escape sequences among them.
func TestReadsEveryKindOfClaimValue(t *testing.T) {
	credential := verifyCredentialAt(t, "inputs/credential-claim-values.txt", sampleNow).Credential()

	if credential == nil {
		t.Fatal("the case is valid")
	}

	expected := map[string]Claim{
		"地址":                  {RawValue: `"臺北市信義區市府路1號"`, Value: "臺北市信義區市府路1號"},
		"age":                 {RawValue: "30", Value: json.Number("30")},
		"balance":             {RawValue: "-12.5", Value: json.Number("-12.5")},
		"serial":              {RawValue: "12345678901234567890", Value: json.Number("12345678901234567890")},
		"middleName":          {RawValue: "null", Value: nil},
		"blocked":             {RawValue: "false", Value: false},
		"empty":               {RawValue: `""`, Value: ""},
		"roles":               {RawValue: `["member","admin",7,null,true]`, Value: []any{"member", "admin", json.Number("7"), nil, true}},
		"escapedA/":           {RawValue: escape(`"%u738b%ud83d%ude42"`), Value: "王🙂"},
		"control\x00\x01\x1f": {RawValue: escape(`"%u0000%u001f`) + "\x7f\"", Value: "\x00\x1f\x7f"},
		"line\nbreak\ttab":    {RawValue: `"first\nsecond"`, Value: "first\nsecond"},
		"spaced": {
			RawValue: `{"a":[1,2],"b":1.0E+2}`,
			Value:    map[string]any{"a": []any{json.Number("1"), json.Number("2")}, "b": json.Number("1.0E+2")},
		},
	}

	for name, claim := range expected {
		found := findClaim(t, credential, name)

		if found.RawValue != claim.RawValue || !reflect.DeepEqual(found.Value, claim.Value) {
			t.Errorf("the claim %q is %s, read as %#v", name, found.RawValue, found.Value)
		}
	}

	if age, err := findClaim(t, credential, "age").Value.(json.Number).Int64(); err != nil || age != 30 {
		t.Errorf("the age is %d, %v", age, err)
	}
}

// TestGivesATimeBeyond2To53InFull checks that a time of a credential that a double cannot
// hold is read with every digit.
func TestGivesATimeBeyond2To53InFull(t *testing.T) {
	result := verifyCredentialAt(t, "inputs/credential-largest-expiry.txt", sampleNow)

	if !result.Valid() || result.Credential().ExpiresAt != math.MaxInt64 || result.Credential().NotBefore != 1767225600 {
		t.Errorf("the result is %v", result)
	}
}

// TestHandsATimeBeyond32BitsToTheLibraryUnchanged checks times that a binding which keeps
// the time in 32 bits gets wrong.
func TestHandsATimeBeyond32BitsToTheLibraryUnchanged(t *testing.T) {
	times := []struct {
		input    string
		now      int64
		expected string
	}{
		{"inputs/credential-far-future.txt", 4294967295, "TWDIW_ERROR_NOT_YET_VALID"},
		{"inputs/credential-far-future.txt", 4294967296, "TWDIW_SUCCESS"},
		{"inputs/credential-far-future.txt", 1099511627775, "TWDIW_SUCCESS"},
		{"inputs/credential-far-future.txt", 1099511627776, "TWDIW_ERROR_EXPIRED"},
		{"inputs/credential.txt", sampleNow, "TWDIW_SUCCESS"},
		{"inputs/credential.txt", sampleNow + 1<<32, "TWDIW_ERROR_EXPIRED"},
		{"inputs/credential.txt", sampleNow + 1<<40, "TWDIW_ERROR_EXPIRED"},
		{"inputs/credential.txt", math.MaxInt64, "TWDIW_ERROR_EXPIRED"},
	}

	for _, at := range times {
		if result := verifyCredentialAt(t, at.input, at.now); result.ErrorName() != at.expected {
			t.Errorf("%s at %d gave %v", at.input, at.now, result)
		}
	}

	farFuture := verifyCredentialAt(t, "inputs/credential-far-future.txt", 4294967296).Credential()

	if farFuture == nil {
		t.Fatal("the far future credential is not valid at the start of its validity")
	}

	if farFuture.NotBefore != 4294967296 || farFuture.ExpiresAt != 1099511627776 {
		t.Errorf("the far future credential is valid from %d to %d", farFuture.NotBefore, farFuture.ExpiresAt)
	}
}

// TestHandsANegativeTimeToTheLibraryWhichRefusesIt checks that a negative time is not an
// error of the package: it reaches the library, which refuses it with a result.
func TestHandsANegativeTimeToTheLibraryWhichRefusesIt(t *testing.T) {
	for _, now := range []int64{-1, -sampleNow, math.MinInt32, math.MinInt64} {
		if result := verifyCredentialAt(t, "inputs/credential.txt", now); result.ErrorName() != "TWDIW_ERROR_INVALID_ARGUMENT" || result.Valid() {
			t.Errorf("the time %d gave %v", now, result)
		}
	}
}

// TestTellsTheTimeZeroFromNoTime checks that the time 0 is handed to the library as it is,
// and that the clock of the platform is read only when the options set no time.
func TestTellsTheTimeZeroFromNoTime(t *testing.T) {
	if result := verifyCredentialAt(t, "inputs/credential.txt", 0); result.ErrorName() != "TWDIW_ERROR_NOT_YET_VALID" {
		t.Errorf("the time 0 gave %v", result)
	}

	text := readFile(t, "inputs/credential.txt")
	before := time.Now().Unix()
	fromClock, err := VerifyCredential(text, nil)
	after := time.Now().Unix()

	if err != nil {
		t.Fatal(err)
	}

	atStart := verifyCredentialAt(t, "inputs/credential.txt", before)
	atEnd := verifyCredentialAt(t, "inputs/credential.txt", after)

	if bytes.Equal(atStart.JSON(), atEnd.JSON()) && !bytes.Equal(fromClock.JSON(), atStart.JSON()) {
		t.Errorf("the clock gave %v and the time it shows gives %v", fromClock, atStart)
	}

	if fromClock.ErrorName() == "TWDIW_ERROR_INVALID_ARGUMENT" {
		t.Errorf("the clock gave %v", fromClock)
	}

	farFuture, err := VerifyCredential(readFile(t, "inputs/credential-far-future.txt"), &CredentialOptions{})

	if err != nil || farFuture.ErrorName() != "TWDIW_ERROR_NOT_YET_VALID" {
		t.Errorf("a credential of the far future gave %v, %v with the clock", farFuture, err)
	}

	for _, seconds := range []int64{0, -1, math.MinInt64, math.MaxInt64, 1 << 32} {
		if now := At(seconds); now == nil || *now != seconds || timeOf(now) != seconds {
			t.Errorf("the time %d is not kept", seconds)
		}
	}

	if now := timeOf(nil); now < before || now > time.Now().Unix() {
		t.Errorf("the clock was read as %d", now)
	}
}

// TestTakesTheTimeFromATimeOfPackageTime checks that AtTime gives the whole seconds of a time,
// rounded down, for times before 1970 and beyond 2038 as well, and that the library gets them.
func TestTakesTheTimeFromATimeOfPackageTime(t *testing.T) {
	times := []struct {
		moment   time.Time
		expected int64
	}{
		{time.Unix(sampleNow, 0), sampleNow},
		{time.Unix(sampleNow, 999999999), sampleNow},
		{time.Unix(0, 0), 0},
		{time.Date(1969, time.December, 31, 23, 59, 59, 0, time.UTC), -1},
		{time.Date(1969, time.December, 31, 23, 59, 59, 500000000, time.UTC), -1},
		{time.Date(1900, time.January, 1, 0, 0, 0, 0, time.UTC), -2208988800},
		{time.Date(2038, time.January, 19, 3, 14, 8, 0, time.UTC), 1 << 31},
		{time.Date(2106, time.February, 7, 6, 28, 16, 0, time.UTC), 1 << 32},
		{time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC), 253402300799},
		{time.Date(2026, time.June, 9, 18, 13, 20, 0, time.FixedZone("CST", 8*3600)), sampleNow},
		{time.Time{}, -62135596800},
	}

	for _, at := range times {
		if now := AtTime(at.moment); now == nil || *now != at.expected {
			t.Errorf("the time %v gave %v and %d is expected", at.moment, now, at.expected)
		}
	}

	text := readFile(t, "inputs/credential.txt")
	answers := []struct {
		moment   time.Time
		expected string
	}{
		{time.Unix(sampleNow, 999999999), "TWDIW_SUCCESS"},
		{time.Date(1969, time.December, 31, 23, 59, 59, 0, time.UTC), "TWDIW_ERROR_INVALID_ARGUMENT"},
		{time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC), "TWDIW_ERROR_NOT_YET_VALID"},
		{time.Date(2106, time.February, 7, 6, 28, 16, 0, time.UTC), "TWDIW_ERROR_EXPIRED"},
	}

	for _, at := range answers {
		result, err := VerifyCredential(text, &CredentialOptions{Now: AtTime(at.moment)})

		if err != nil || result.ErrorName() != at.expected {
			t.Errorf("the time %v gave %v, %v and %s is expected", at.moment, result, err, at.expected)
		}
	}
}

// TestTakesEveryClockSkewUpToOneDayAndNoOther checks the smallest clock skew that makes a
// difference, the largest one the library takes and the first one it does not.
func TestTakesEveryClockSkewUpToOneDayAndNoOther(t *testing.T) {
	skews := []struct {
		now      int64
		skew     uint32
		expected string
	}{
		{1798761599, 0, "TWDIW_ERROR_EXPIRED"},
		{1798761599, 1, "TWDIW_SUCCESS"},
		{1798761609, 10, "TWDIW_ERROR_EXPIRED"},
		{1798761608, 10, "TWDIW_SUCCESS"},
		{1798761599 + MaxClockSkew - 1, MaxClockSkew, "TWDIW_SUCCESS"},
		{1798761599 + MaxClockSkew, MaxClockSkew, "TWDIW_ERROR_EXPIRED"},
		{1767225599, 1, "TWDIW_SUCCESS"},
		{1767225598, 1, "TWDIW_ERROR_NOT_YET_VALID"},
		{1767225600 - MaxClockSkew, MaxClockSkew, "TWDIW_SUCCESS"},
		{1767225600 - MaxClockSkew, MaxClockSkew - 1, "TWDIW_ERROR_NOT_YET_VALID"},
	}

	for _, with := range skews {
		result, err := VerifyCredential(readFile(t, "inputs/credential.txt"), &CredentialOptions{Now: At(with.now), ClockSkew: with.skew})

		if err != nil || result.ErrorName() != with.expected {
			t.Errorf("the time %d with the clock skew %d gave %v, %v", with.now, with.skew, result, err)
		}
	}

	text := readFile(t, "inputs/credential.txt")

	for _, skew := range []uint32{MaxClockSkew + 1, math.MaxUint32} {
		var outOfRange *ClockSkewError

		result, err := VerifyCredential(text, &CredentialOptions{Now: At(sampleNow), ClockSkew: skew})

		if result != nil || !errors.Is(err, ErrClockSkewOutOfRange) || !errors.As(err, &outOfRange) || outOfRange.ClockSkew != skew {
			t.Errorf("the clock skew %d gave %v, %v", skew, result, err)
		}

		_, err = VerifyPresentation(text, &PresentationOptions{SkipAudienceCheck: true, SkipNonceCheck: true, ClockSkew: skew})

		if !errors.Is(err, ErrClockSkewOutOfRange) {
			t.Errorf("the clock skew %d gave %v for a presentation", skew, err)
		}

		_, err = CheckStatusList(text, text, text, text, text, &StatusListOptions{ClockSkew: skew})

		if !errors.Is(err, ErrClockSkewOutOfRange) {
			t.Errorf("the clock skew %d gave %v for a status list", skew, err)
		}
	}
}

// TestGivesWhatAValidPresentationSays checks every member of the typed result of a
// presentation, and each credential it carries.
func TestGivesWhatAValidPresentationSays(t *testing.T) {
	result := verifyPresentationWith(t, sampleOptions())

	if !result.Valid() || result.ErrorName() != "TWDIW_SUCCESS" || result.ErrorCode() != 0 || result.Presentation() == nil {
		t.Fatalf("the result is %v", result)
	}

	if !bytes.Equal(result.JSON(), readFile(t, "expected/presentation_valid.json")) {
		t.Errorf("the document is %s", result.JSON())
	}

	presentation := result.Presentation()
	credential := verifySample(t).Credential()

	if presentation.Holder != credential.Subject || presentation.HolderPublicKey != credential.HolderPublicKey ||
		presentation.Audience != sampleAudience || presentation.Nonce != sampleNonce ||
		presentation.ID != "https://digitalwallet.moda:8443/vp/api/presentation/00000000-0000-4000-8000-000000000002" ||
		presentation.NotBefore != 1780999940 || presentation.ExpiresAt != 1783591940 {
		t.Errorf("the presentation is %+v", *presentation)
	}

	if len(presentation.Credentials) != 1 {
		t.Fatalf("the presentation has %d credentials", len(presentation.Credentials))
	}

	presented := presentation.Credentials[0]

	if presented.Issuer != credential.Issuer || presented.Subject != credential.Subject ||
		!reflect.DeepEqual(presented.Claims, []Claim{{Name: "name", RawValue: `"王小明"`, Value: "王小明"}}) ||
		!reflect.DeepEqual(presented.Status, credential.Status) || !reflect.DeepEqual(presented.Types, credential.Types) {
		t.Errorf("the credential of the presentation is %+v", presented)
	}

	refused := verifyPresentationWith(t, &PresentationOptions{Audience: []byte(sampleAudience), Nonce: []byte(sampleNonce), Now: At(1783591940)})

	if refused.Valid() || refused.Presentation() != nil || refused.ErrorName() != "TWDIW_ERROR_EXPIRED" {
		t.Errorf("the expired presentation gave %v", refused)
	}
}

// TestGivesEveryCredentialOfAPresentation checks a presentation of the most credentials the
// library takes, and the values of the claims of one as text.
func TestGivesEveryCredentialOfAPresentation(t *testing.T) {
	most, err := VerifyPresentation(readFile(t, "inputs/presentation-sixteen-credentials.txt"), sampleOptions())

	if err != nil || !most.Valid() || len(most.Presentation().Credentials) != 16 {
		t.Fatalf("the presentation of sixteen credentials gave %v, %v", most, err)
	}

	for _, credential := range most.Presentation().Credentials {
		if credential.Issuer == "" || len(credential.Types) == 0 {
			t.Errorf("a credential of the presentation is %+v", credential)
		}
	}

	tooMany, err := VerifyPresentation(readFile(t, "inputs/presentation-seventeen-credentials.txt"), sampleOptions())

	if err != nil || tooMany.ErrorName() != "TWDIW_ERROR_UNSUPPORTED" || tooMany.Presentation() != nil {
		t.Errorf("the presentation of seventeen credentials gave %v, %v", tooMany, err)
	}

	withValues, err := VerifyPresentation(readFile(t, "inputs/presentation-claim-white-space.txt"), sampleOptions())

	if err != nil || !withValues.Valid() {
		t.Fatalf("the presentation with claim values gave %v, %v", withValues, err)
	}

	alone := verifyCredentialAt(t, "inputs/credential-claim-white-space.txt", sampleNow).Credential()

	carried := withValues.Presentation().Credentials

	if !reflect.DeepEqual(carried[len(carried)-1].Claims, alone.Claims) {
		t.Errorf("the claims of the presentation are %#v", carried[len(carried)-1].Claims)
	}
}

// TestComparesAnAudienceAndANonceOutsideASCIIByteForByte checks an audience and a nonce
// whose number of bytes is not their number of characters, and that the same text in another
// normalization form is another text.
func TestComparesAnAudienceAndANonceOutsideASCIIByteForByte(t *testing.T) {
	c := getCase(t, "presentation_audience_and_nonce_outside_ascii")
	text := readFile(t, c.Input)
	audience, nonce := *c.Audience, *c.Nonce

	if utf8.RuneCountInString(audience) == len(audience) || utf8.RuneCountInString(nonce) == len(nonce) {
		t.Fatal("the case has an audience or a nonce of ASCII alone")
	}

	verify := func(audience, nonce []byte) *PresentationResult {
		result, err := VerifyPresentation(text, &PresentationOptions{Audience: audience, Nonce: nonce, Now: At(c.Now)})

		if err != nil {
			t.Fatal(err)
		}

		return result
	}

	accepted := verify([]byte(audience), []byte(nonce))

	if !accepted.Valid() || accepted.Presentation().Audience != audience || accepted.Presentation().Nonce != nonce {
		t.Errorf("the audience and the nonce of the case gave %v", accepted)
	}

	otherAudience := *getCase(t, "presentation_audience_in_another_normalization_form").Audience
	otherNonce := *getCase(t, "presentation_nonce_in_another_normalization_form").Nonce

	if otherAudience == audience || otherNonce == nonce {
		t.Fatal("the cases of the other normalization form have the same bytes")
	}

	if result := verify([]byte(otherAudience), []byte(nonce)); result.ErrorName() != "TWDIW_ERROR_AUDIENCE_MISMATCH" {
		t.Errorf("the audience in another normalization form gave %v", result)
	}

	if result := verify([]byte(audience), []byte(otherNonce)); result.ErrorName() != "TWDIW_ERROR_NONCE_MISMATCH" {
		t.Errorf("the nonce in another normalization form gave %v", result)
	}

	if result := verify([]byte(audience[:len(audience)-1]), []byte(nonce)); result.ErrorName() != "TWDIW_ERROR_AUDIENCE_MISMATCH" {
		t.Errorf("the audience without its last byte gave %v", result)
	}

	if result := verify([]byte(audience), []byte(nonce[:utf8.RuneCountInString(nonce)])); result.ErrorName() != "TWDIW_ERROR_NONCE_MISMATCH" {
		t.Errorf("the nonce cut at its number of characters gave %v", result)
	}
}

// TestSkipsACheckOnlyWhenAskedTo checks that the two switches are off unless they are set,
// and that setting one skips its check and not the other.
func TestSkipsACheckOnlyWhenAskedTo(t *testing.T) {
	other := []byte("https://other.example")
	checks := []struct {
		options  PresentationOptions
		expected string
	}{
		{PresentationOptions{Audience: other, Nonce: []byte(sampleNonce)}, "TWDIW_ERROR_AUDIENCE_MISMATCH"},
		{PresentationOptions{Audience: []byte(sampleAudience), Nonce: []byte("other")}, "TWDIW_ERROR_NONCE_MISMATCH"},
		{PresentationOptions{Audience: other, Nonce: []byte(sampleNonce), SkipAudienceCheck: true}, "TWDIW_SUCCESS"},
		{PresentationOptions{Audience: other, Nonce: []byte("other"), SkipAudienceCheck: true}, "TWDIW_ERROR_NONCE_MISMATCH"},
		{PresentationOptions{Audience: []byte(sampleAudience), Nonce: []byte("other"), SkipNonceCheck: true}, "TWDIW_SUCCESS"},
		{PresentationOptions{Audience: other, Nonce: []byte("other"), SkipNonceCheck: true}, "TWDIW_ERROR_AUDIENCE_MISMATCH"},
		{PresentationOptions{Audience: other, Nonce: []byte("other"), SkipAudienceCheck: true, SkipNonceCheck: true}, "TWDIW_SUCCESS"},
		{PresentationOptions{SkipAudienceCheck: true, SkipNonceCheck: true}, "TWDIW_SUCCESS"},
		{PresentationOptions{Nonce: []byte(sampleNonce), SkipAudienceCheck: true}, "TWDIW_SUCCESS"},
		{PresentationOptions{Audience: []byte(sampleAudience), SkipNonceCheck: true}, "TWDIW_SUCCESS"},
	}

	for index := range checks {
		options := checks[index].options
		options.Now = At(sampleNow)

		if result := verifyPresentationWith(t, &options); result.ErrorName() != checks[index].expected {
			t.Errorf("the options %d gave %v", index, result)
		}
	}
}

// TestTakesNoAudienceAndNoNonceOnlyWhenTheCheckIsSkipped checks that options which name no
// audience or no nonce without skipping its check are misuse, and that an empty text in its
// place reaches the library.
func TestTakesNoAudienceAndNoNonceOnlyWhenTheCheckIsSkipped(t *testing.T) {
	text := readFile(t, "inputs/presentation.txt")
	misuse := []struct {
		options  *PresentationOptions
		expected error
	}{
		{nil, ErrMissingAudience},
		{&PresentationOptions{}, ErrMissingAudience},
		{&PresentationOptions{Nonce: []byte(sampleNonce)}, ErrMissingAudience},
		{&PresentationOptions{Audience: []byte(sampleAudience)}, ErrMissingNonce},
		{&PresentationOptions{SkipAudienceCheck: true}, ErrMissingNonce},
		{&PresentationOptions{SkipNonceCheck: true}, ErrMissingAudience},
	}

	for index, with := range misuse {
		for _, verify := range []func() (*PresentationResult, error){
			func() (*PresentationResult, error) { return VerifyPresentation(text, with.options) },
			func() (*PresentationResult, error) { return VerifyPresentationString(string(text), with.options) },
		} {
			result, err := verify()

			if result != nil || !errors.Is(err, with.expected) || err != with.expected {
				t.Errorf("the options %d gave %v, %v", index, result, err)
			}
		}
	}

	empty := []struct {
		options  PresentationOptions
		expected string
	}{
		{PresentationOptions{Audience: []byte{}, Nonce: []byte(sampleNonce)}, "TWDIW_ERROR_INVALID_ARGUMENT"},
		{PresentationOptions{Audience: []byte(sampleAudience), Nonce: []byte("")}, "TWDIW_ERROR_INVALID_ARGUMENT"},
		{PresentationOptions{Audience: []byte{}, Nonce: []byte{}, SkipAudienceCheck: true, SkipNonceCheck: true}, "TWDIW_SUCCESS"},
	}

	for index := range empty {
		options := empty[index].options
		options.Now = At(sampleNow)

		if result := verifyPresentationWith(t, &options); result.ErrorName() != empty[index].expected {
			t.Errorf("the options %d with an empty text gave %v", index, result)
		}
	}
}

// TestTellsWhetherTheBitOfAStatusEntryIsSet checks the two answers of a status list check
// that succeeds, with the texts as slices and as strings.
func TestTellsWhetherTheBitOfAStatusEntryIsSet(t *testing.T) {
	options := &StatusListOptions{KeyID: []byte("key-2"), Now: At(sampleNow)}
	clear := checkSampleStatusList(t, "inputs/status-list-revocation.json", options)
	set := checkSampleStatusList(t, "inputs/status-list-revocation-set.json", options)

	if !clear.Valid() || clear.Set() || clear.ErrorName() != "TWDIW_SUCCESS" ||
		string(clear.JSON()) != `{"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation.","set":false}` {
		t.Errorf("the list with the bit clear gave %v, %s", clear, clear.JSON())
	}

	if !set.Valid() || !set.Set() || set.ErrorCode() != 0 {
		t.Errorf("the list with the bit set gave %v", set)
	}

	entry := verifySample(t).Credential().Status[0]
	fromEntry, err := CheckStatusListString(string(readFile(t, "inputs/status-list-revocation.json")),
		string(readFile(t, "inputs/status-keys.json")), entry.List, entry.Index, entry.Purpose, options)

	if err != nil || !bytes.Equal(fromEntry.JSON(), clear.JSON()) || fromEntry.Set() {
		t.Errorf("the status entry of the credential gave %v, %v", fromEntry, err)
	}
}

// TestTakesTheKeyIDAsGivenOrFromTheList checks that no key id means the one the list names,
// and that an empty key id is a key id, which reaches the library.
func TestTakesTheKeyIDAsGivenOrFromTheList(t *testing.T) {
	list := "inputs/status-list-revocation.json"
	named := checkSampleStatusList(t, list, &StatusListOptions{Now: At(sampleNow)})
	wrong := checkSampleStatusList(t, list, &StatusListOptions{KeyID: []byte("key-1"), Now: At(sampleNow)})
	unknown := checkSampleStatusList(t, list, &StatusListOptions{KeyID: []byte("key-9"), Now: At(sampleNow)})
	empty := checkSampleStatusList(t, list, &StatusListOptions{KeyID: []byte{}, Now: At(sampleNow)})

	if !named.Valid() || named.Set() {
		t.Errorf("the key the list names gave %v", named)
	}

	if wrong.ErrorName() != "TWDIW_ERROR_INVALID_SIGNATURE" || unknown.ErrorName() != "TWDIW_ERROR_ELEMENT_NOT_FOUND" {
		t.Errorf("another key gave %v and an unknown one %v", wrong, unknown)
	}

	if empty.Valid() || !empty.Set() || bytes.Equal(empty.JSON(), named.JSON()) {
		t.Errorf("an empty key id gave %v", empty)
	}
}

// TestFailsClosed checks that every way a status list check can fail gives a bit that is
// set, or no result at all.
func TestFailsClosed(t *testing.T) {
	list := "inputs/status-list-revocation.json"
	refused := []*StatusListResult{
		checkSampleStatusList(t, list, &StatusListOptions{Now: At(1781082800)}),
		checkSampleStatusList(t, list, &StatusListOptions{Now: At(-1)}),
		checkSampleStatusList(t, list, &StatusListOptions{KeyID: []byte("key-1"), Now: At(sampleNow)}),
		checkSampleStatusList(t, "inputs/not-a-jws.txt", &StatusListOptions{Now: At(sampleNow)}),
		checkSampleStatusList(t, "inputs/status-list-deflate-cut-short.txt", &StatusListOptions{Now: At(sampleNow)}),
	}

	for index, result := range refused {
		if result.Valid() || !result.Set() || result.ErrorCode() == 0 || !strings.HasSuffix(string(result.JSON()), `,"set":true}`) {
			t.Errorf("the failure %d gave %v, %s", index, result, result.JSON())
		}
	}

	empty, err := CheckStatusList(nil, nil, nil, nil, nil, nil)

	if err != nil || empty.Valid() || !empty.Set() {
		t.Errorf("empty texts gave %v, %v", empty, err)
	}

	misused, err := CheckStatusList(readFile(t, list), readFile(t, "inputs/status-keys.json"),
		[]byte(sampleStatusList), []byte("7"), []byte("revocation"), &StatusListOptions{MaxInputLength: 16})

	if misused != nil || err == nil {
		t.Errorf("a call that is misused gave %v, %v", misused, err)
	}
}

// TestHasAnInputLimitOf1MiBUnlessAnotherIsSet checks the default limit at its edge, and that
// the error names the text and the limit and says how the limit is changed.
func TestHasAnInputLimitOf1MiBUnlessAnotherIsSet(t *testing.T) {
	if DefaultMaxInputLength != 1<<20 || LargestMaxInputLength != 4<<20 {
		t.Fatalf("the limits are %d and %d", DefaultMaxInputLength, LargestMaxInputLength)
	}

	atLimit := bytes.Repeat([]byte("a"), DefaultMaxInputLength)
	beyond := bytes.Repeat([]byte("a"), DefaultMaxInputLength+1)

	for _, options := range []*CredentialOptions{nil, {}, {MaxInputLength: DefaultMaxInputLength}} {
		result, err := VerifyCredential(atLimit, options)

		if err != nil || result.ErrorName() != "TWDIW_ERROR_DECODING" {
			t.Errorf("a text at the limit gave %v, %v", result, err)
		}

		result, err = VerifyCredential(beyond, options)

		if result != nil {
			t.Errorf("a text beyond the limit gave %v", result)
		}

		requireTooLong(t, err, "text", DefaultMaxInputLength)

		_, err = VerifyCredentialString(string(beyond), options)

		requireTooLong(t, err, "text", DefaultMaxInputLength)
	}

	_, err := VerifyCredential(beyond, nil)
	message := err.Error()

	if message != "twdiwverify: text is longer than the limit of 1048576 bytes; set MaxInputLength to change the limit, up to 4194304" {
		t.Errorf("the error says %q", message)
	}
}

// TestHasAnInputLimitThatCanBeLoweredAndRaised checks the override of the limit in both
// directions, its largest value and the values it does not take.
func TestHasAnInputLimitThatCanBeLoweredAndRaised(t *testing.T) {
	text := readFile(t, "inputs/credential.txt")

	lowered, err := VerifyCredential(text, &CredentialOptions{Now: At(sampleNow), MaxInputLength: len(text)})

	if err != nil || !lowered.Valid() {
		t.Errorf("a limit of the length of the text gave %v, %v", lowered, err)
	}

	_, err = VerifyCredential(text, &CredentialOptions{Now: At(sampleNow), MaxInputLength: len(text) - 1})

	requireTooLong(t, err, "text", len(text)-1)

	_, err = VerifyCredential([]byte("ab"), &CredentialOptions{MaxInputLength: 1})

	requireTooLong(t, err, "text", 1)

	beyondDefault := bytes.Repeat([]byte("a"), DefaultMaxInputLength+1)
	raised, err := VerifyCredential(beyondDefault, &CredentialOptions{MaxInputLength: DefaultMaxInputLength + 1})

	if err != nil || raised.ErrorName() != "TWDIW_ERROR_DECODING" {
		t.Errorf("a raised limit gave %v, %v", raised, err)
	}

	for _, limit := range []int{-1, math.MinInt, LargestMaxInputLength + 1, math.MaxInt} {
		var outOfRange *MaxInputLengthError

		result, err := VerifyCredential(text, &CredentialOptions{MaxInputLength: limit})

		if result != nil || !errors.Is(err, ErrMaxInputLengthOutOfRange) || !errors.As(err, &outOfRange) || outOfRange.MaxInputLength != limit {
			t.Errorf("the limit %d gave %v, %v", limit, result, err)
		}

		_, err = VerifyPresentation(text, &PresentationOptions{MaxInputLength: limit})

		if !errors.Is(err, ErrMaxInputLengthOutOfRange) {
			t.Errorf("the limit %d gave %v for a presentation", limit, err)
		}

		_, err = CheckStatusList(text, text, text, text, text, &StatusListOptions{MaxInputLength: limit})

		if !errors.Is(err, ErrMaxInputLengthOutOfRange) {
			t.Errorf("the limit %d gave %v for a status list", limit, err)
		}
	}

	_, err = VerifyCredential(text, &CredentialOptions{MaxInputLength: LargestMaxInputLength + 1})

	if err.Error() != "twdiwverify: MaxInputLength must be from 0, which means the default, to 4194304, and is 4194305" {
		t.Errorf("the error says %q", err.Error())
	}
}

// TestCountsBytesNotCharacters checks that the limit is a number of bytes of UTF-8, for a
// slice and for a string.
func TestCountsBytesNotCharacters(t *testing.T) {
	text := strings.Repeat("王", 4)

	if len(text) != 12 || utf8.RuneCountInString(text) != 4 {
		t.Fatal("the text does not have 4 characters of 3 bytes")
	}

	for _, limit := range []int{4, 11} {
		_, err := VerifyCredentialString(text, &CredentialOptions{MaxInputLength: limit})

		requireTooLong(t, err, "text", limit)

		_, err = VerifyCredential([]byte(text), &CredentialOptions{MaxInputLength: limit})

		requireTooLong(t, err, "text", limit)
	}

	result, err := VerifyCredentialString(text, &CredentialOptions{MaxInputLength: 12})

	if err != nil || result.Valid() {
		t.Errorf("a text at the limit gave %v, %v", result, err)
	}
}

// TestAppliesTheInputLimitToEveryTextOfEveryFunction checks each text a function takes on
// its own, as a slice and as a string, and the order the texts are checked in.
func TestAppliesTheInputLimitToEveryTextOfEveryFunction(t *testing.T) {
	short := []byte("abcd")
	long := []byte("abcde")
	limit := len(short)

	pick := func(position, long int, shortText, longText []byte) []byte {
		if position == long {
			return longText
		}

		return shortText
	}

	for position, name := range []string{"text", "Audience", "Nonce"} {
		options := &PresentationOptions{
			Audience:       pick(1, position, short, long),
			Nonce:          pick(2, position, short, long),
			MaxInputLength: limit,
		}

		_, err := VerifyPresentation(pick(0, position, short, long), options)

		requireTooLong(t, err, name, limit)

		_, err = VerifyPresentationString(string(pick(0, position, short, long)), options)

		requireTooLong(t, err, name, limit)
	}

	skipped := &PresentationOptions{Audience: long, Nonce: long, SkipAudienceCheck: true, SkipNonceCheck: true, MaxInputLength: limit}
	_, err := VerifyPresentation(short, skipped)

	requireTooLong(t, err, "Audience", limit)

	_, err = VerifyPresentation(long, &PresentationOptions{MaxInputLength: limit})

	requireTooLong(t, err, "text", limit)

	for position, name := range []string{"text", "key", "KeyID", "statusList", "statusIndex", "statusPurpose"} {
		texts := [6][]byte{}

		for index := range texts {
			texts[index] = pick(index, position, short, long)
		}

		options := &StatusListOptions{KeyID: texts[2], MaxInputLength: limit}
		_, err := CheckStatusList(texts[0], texts[1], texts[3], texts[4], texts[5], options)

		requireTooLong(t, err, name, limit)

		_, err = CheckStatusListString(string(texts[0]), string(texts[1]), string(texts[3]), string(texts[4]), string(texts[5]), options)

		requireTooLong(t, err, name, limit)
	}

	withinLimit, err := CheckStatusList(short, short, short, short, short, &StatusListOptions{KeyID: short, MaxInputLength: limit})

	if err != nil || withinLimit.Valid() || !withinLimit.Set() {
		t.Errorf("texts at the limit gave %v, %v", withinLimit, err)
	}
}

// TestTakesTheLargestTextsTheInputLimitAllows checks that a call with texts of 4 MiB, for
// which the library asks for the largest buffers there are, gives a result.
func TestTakesTheLargestTextsTheInputLimitAllows(t *testing.T) {
	if testing.Short() {
		t.Skip("the buffers of the largest texts take hundreds of megabytes")
	}

	largest := bytes.Repeat([]byte("a"), LargestMaxInputLength)

	credential, err := VerifyCredential(largest, &CredentialOptions{Now: At(sampleNow), MaxInputLength: LargestMaxInputLength})

	if err != nil || credential.ErrorName() != "TWDIW_ERROR_DECODING" {
		t.Errorf("the largest credential gave %v, %v", credential, err)
	}

	presentation, err := VerifyPresentation(largest, &PresentationOptions{
		Audience:       largest,
		Nonce:          largest,
		Now:            At(sampleNow),
		MaxInputLength: LargestMaxInputLength,
	})

	if err != nil || presentation.Valid() {
		t.Errorf("the largest presentation gave %v, %v", presentation, err)
	}

	status, err := CheckStatusList(largest, largest, largest, largest, largest,
		&StatusListOptions{KeyID: largest, Now: At(sampleNow), MaxInputLength: LargestMaxInputLength})

	if err != nil || status.Valid() || !status.Set() {
		t.Errorf("the largest status list gave %v, %v", status, err)
	}

	_, err = VerifyCredential(append(largest, 'a'), &CredentialOptions{MaxInputLength: LargestMaxInputLength})

	requireTooLong(t, err, "text", LargestMaxInputLength)
}

// TestHandsBytesThatAreNotUTF8ToTheLibraryUnchanged checks that bytes and strings that are
// not UTF-8 are not an error of the package and are not repaired: the library gets them and
// refuses them with a result.
func TestHandsBytesThatAreNotUTF8ToTheLibraryUnchanged(t *testing.T) {
	notUTF8 := [][]byte{{0xff}, {0xc3}, {0xed, 0xa0, 0x80}, {0xf8, 0x88, 0x80, 0x80, 0x80}, []byte("a\x00b"), {0xef, 0xbf, 0xbd}}

	for _, text := range notUTF8 {
		fromBytes, err := VerifyCredential(text, &CredentialOptions{Now: At(sampleNow)})

		if err != nil || fromBytes.Valid() {
			t.Errorf("%x gave %v, %v", text, fromBytes, err)
		}

		fromString, err := VerifyCredentialString(string(text), &CredentialOptions{Now: At(sampleNow)})

		if err != nil || !bytes.Equal(fromString.JSON(), fromBytes.JSON()) {
			t.Errorf("%x as a string gave %v, %v", text, fromString, err)
		}

		audience := verifyPresentationWith(t, &PresentationOptions{Audience: text, Nonce: []byte(sampleNonce), Now: At(sampleNow)})

		if audience.ErrorName() != "TWDIW_ERROR_AUDIENCE_MISMATCH" {
			t.Errorf("the audience %x gave %v", text, audience)
		}

		nonce := verifyPresentationWith(t, &PresentationOptions{Audience: []byte(sampleAudience), Nonce: text, Now: At(sampleNow)})

		if nonce.ErrorName() != "TWDIW_ERROR_NONCE_MISMATCH" {
			t.Errorf("the nonce %x gave %v", text, nonce)
		}

		status, err := CheckStatusList(text, text, text, text, text, &StatusListOptions{KeyID: text, Now: At(sampleNow)})

		if err != nil || status.Valid() || !status.Set() {
			t.Errorf("%x as a status list gave %v, %v", text, status, err)
		}
	}

	sample := readFile(t, "inputs/credential.txt")
	changed := bytes.Clone(sample)
	changed[len(changed)/2] = 0xff

	result, err := VerifyCredential(changed, &CredentialOptions{Now: At(sampleNow)})

	if err != nil || result.Valid() || result.Credential() != nil {
		t.Errorf("a credential with a byte that is not UTF-8 gave %v, %v", result, err)
	}

	withSuffix := append(bytes.Clone(sample), 0xff)
	result, err = VerifyCredential(withSuffix, &CredentialOptions{Now: At(sampleNow)})

	if err != nil || result.Valid() {
		t.Errorf("a credential followed by a byte that is not UTF-8 gave %v, %v", result, err)
	}

	replaced := strings.ToValidUTF8(string(withSuffix), "")

	if repaired, err := VerifyCredentialString(replaced, &CredentialOptions{Now: At(sampleNow)}); err != nil || !repaired.Valid() {
		t.Errorf("the credential without the byte gave %v, %v", repaired, err)
	}
}

// TestDoesNotChangeWhatItIsGiven checks that a call leaves its texts and its options as they
// were.
func TestDoesNotChangeWhatItIsGiven(t *testing.T) {
	text := readFile(t, "inputs/presentation.txt")
	options := sampleOptions()
	textBefore := bytes.Clone(text)
	audienceBefore := bytes.Clone(options.Audience)
	nonceBefore := bytes.Clone(options.Nonce)

	if _, err := VerifyPresentation(text, options); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(text, textBefore) || !bytes.Equal(options.Audience, audienceBefore) || !bytes.Equal(options.Nonce, nonceBefore) ||
		*options.Now != sampleNow || options.MaxInputLength != 0 || options.ClockSkew != 0 || options.SkipAudienceCheck || options.SkipNonceCheck {
		t.Error("the call changed its text or its options")
	}
}

// secrets gives texts a valid result discloses, none of which may reach a log.
func secrets(credential *Credential) []string {
	texts := []string{credential.Issuer, credential.Subject, credential.ID, credential.HolderPublicKey, "did:key", "issuer.example"}

	for _, claim := range credential.Claims {
		texts = append(texts, strings.Trim(claim.RawValue, `"`))
	}

	texts = append(texts, "memberId", "claims", "holder_public_key")

	return texts
}

// requireRedacted requires that a printed result holds nothing a credential discloses.
func requireRedacted(t *testing.T, printed string, credential *Credential) {
	t.Helper()

	for _, secret := range secrets(credential) {
		if strings.Contains(printed, secret) {
			t.Errorf("%q is in what a result prints: %s", secret, printed)
		}
	}
}

// TestPrintsAResultWithoutWhatItDiscloses checks the forms a result is printed and logged in:
// the type, the validity, the error name and the error code, and no claim, identifier or key,
// for a result on its own, behind a pointer and inside another value. Every verb against every
// way a result is held is checked apart from this, with what encoding/json writes.
func TestPrintsAResultWithoutWhatItDiscloses(t *testing.T) {
	result := verifySample(t)
	presentation := verifyPresentationWith(t, sampleOptions())
	status := checkSampleStatusList(t, "inputs/status-list-revocation-set.json", &StatusListOptions{Now: At(sampleNow)})
	refused := verifyCredentialAt(t, "inputs/credential.txt", 1798761599)
	credential := result.Credential()

	printed := map[string]string{
		fmt.Sprint(result):               "CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprint(*result):              "CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprintf("%v", result):        "CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprintf("%+v", result):       "CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprintf("%+v", *result):      "CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprintf("%s", result):        "CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprintf("%#v", result):       `twdiwverify.CredentialResult{Valid:true, ErrorName:"TWDIW_SUCCESS", ErrorCode:0}`,
		fmt.Sprintf("%#v", *result):      `twdiwverify.CredentialResult{Valid:true, ErrorName:"TWDIW_SUCCESS", ErrorCode:0}`,
		fmt.Sprintf("%v", refused):       "CredentialResult{Valid: false, ErrorName: TWDIW_ERROR_EXPIRED, ErrorCode: 10}",
		fmt.Sprintf("%#v", refused):      `twdiwverify.CredentialResult{Valid:false, ErrorName:"TWDIW_ERROR_EXPIRED", ErrorCode:10}`,
		fmt.Sprintf("%+v", presentation): "PresentationResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprintf("%v", *presentation): "PresentationResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprintf("%#v", presentation): `twdiwverify.PresentationResult{Valid:true, ErrorName:"TWDIW_SUCCESS", ErrorCode:0}`,
		fmt.Sprintf("%+v", status):       "StatusListResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprintf("%#v", *status):      `twdiwverify.StatusListResult{Valid:true, ErrorName:"TWDIW_SUCCESS", ErrorCode:0}`,
		result.String():                  "CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}",
		fmt.Sprintf("%v", []any{result}): "[CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}]",
		fmt.Sprintf("%q", result):        `"CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}"`,
		fmt.Sprintf("%d", result):        "%!d(CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0})",
		fmt.Sprintf("%x", *presentation): "%!x(PresentationResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0})",
		fmt.Sprintf("%08b", status):      "%!b(StatusListResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0})",
	}

	for got, expected := range printed {
		if got != expected {
			t.Errorf("a result prints as %s and %s is expected", got, expected)
		}

		requireRedacted(t, got, credential)
	}

	type record struct {
		Request      string
		Result       *CredentialResult
		Value        CredentialResult
		Presentation *PresentationResult
		Results      []*CredentialResult
	}

	inside := record{"request-1", result, *result, presentation, []*CredentialResult{result, refused}}

	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		got := fmt.Sprintf(verb, inside)

		if !strings.Contains(got, "TWDIW_SUCCESS") || !strings.Contains(got, "request-1") {
			t.Errorf("a value that holds a result prints as %s", got)
		}

		requireRedacted(t, got, credential)
	}

	var logged bytes.Buffer

	for _, handler := range []slog.Handler{slog.NewJSONHandler(&logged, nil), slog.NewTextHandler(&logged, nil)} {
		logger := slog.New(handler)

		logger.Info("verified", "result", result, "value", *result, "presentation", presentation, "status", status)
		logger.Info("verified", slog.Any("refused", refused))
	}

	if !strings.Contains(logged.String(), `"result":{"valid":true,"error":"TWDIW_SUCCESS","error_code":0}`) ||
		!strings.Contains(logged.String(), "refused.valid=false refused.error=TWDIW_ERROR_EXPIRED refused.error_code=10") {
		t.Errorf("a result is logged as %s", logged.String())
	}

	requireRedacted(t, logged.String(), credential)

	var absent *CredentialResult

	if got := fmt.Sprintf("%v %+v", absent, absent); got != "<nil> <nil>" {
		t.Errorf("a nil result prints as %s", got)
	}

	if got := fmt.Sprintf("%v", result.Credential()); !strings.Contains(got, "王小明") {
		t.Errorf("the credential itself prints as %s, which is not what the documentation says", got)
	}

	if got := fmt.Sprintf("%s", result.JSON()); !strings.Contains(got, "王小明") {
		t.Errorf("the document itself prints as %s, which is not what the documentation says", got)
	}
}

// TestHasErrorsThatSayWhatTheyAreAndNothingOfTheInput checks that each error is found by
// errors.Is and errors.As, is told from the others, and says what the documentation says.
func TestHasErrorsThatSayWhatTheyAreAndNothingOfTheInput(t *testing.T) {
	sentinels := []error{ErrInputTooLong, ErrMaxInputLengthOutOfRange, ErrClockSkewOutOfRange, ErrMissingAudience, ErrMissingNonce, ErrOutOfMemory, ErrInternal}
	typed := []struct {
		err      error
		sentinel error
		message  string
	}{
		{&InputTooLongError{Name: "key", Limit: 5}, ErrInputTooLong,
			"twdiwverify: key is longer than the limit of 5 bytes; set MaxInputLength to change the limit, up to 4194304"},
		{&MaxInputLengthError{MaxInputLength: -3}, ErrMaxInputLengthOutOfRange,
			"twdiwverify: MaxInputLength must be from 0, which means the default, to 4194304, and is -3"},
		{&ClockSkewError{ClockSkew: 86401}, ErrClockSkewOutOfRange,
			"twdiwverify: ClockSkew must be from 0 to 86400, and is 86401"},
		{&OutOfMemoryError{Size: math.MaxUint64}, ErrOutOfMemory,
			"twdiwverify: no memory for a buffer of 18446744073709551615 bytes, which is what the library asks for"},
		{&InternalError{Code: 7}, ErrInternal,
			"twdiwverify: the library or the binding has a defect, which is not caused by the input; result code 7"},
		{ErrMissingAudience, ErrMissingAudience, "twdiwverify: Audience must be set unless SkipAudienceCheck is set"},
		{ErrMissingNonce, ErrMissingNonce, "twdiwverify: Nonce must be set unless SkipNonceCheck is set"},
	}

	for _, with := range typed {
		wrapped := fmt.Errorf("verifying: %w", with.err)

		for _, sentinel := range sentinels {
			if errors.Is(wrapped, sentinel) != (sentinel == with.sentinel) {
				t.Errorf("%v and %v: errors.Is gives %t", with.err, sentinel, errors.Is(wrapped, sentinel))
			}
		}

		if with.err.Error() != with.message {
			t.Errorf("the error says %q", with.err.Error())
		}
	}

	var internal *InternalError
	var outOfMemory *OutOfMemoryError

	if !errors.As(fmt.Errorf("%w", &InternalError{Code: 9}), &internal) || internal.Code != 9 {
		t.Error("errors.As does not find the internal error")
	}

	if !errors.As(fmt.Errorf("%w", &OutOfMemoryError{Size: 12}), &outOfMemory) || outOfMemory.Size != 12 {
		t.Error("errors.As does not find the error of no memory")
	}
}
