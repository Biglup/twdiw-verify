// \file helpers_test.go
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
	"os"
	"path/filepath"
	"testing"
)

// testdataFolder is the folder of the shared test data, from the folder of the package.
const testdataFolder = "../../testdata"

// sampleNow is a time the samples of the shared test data are valid at.
const sampleNow int64 = 1781000000

// sampleAudience is the audience the presentation of the shared test data was made for.
const sampleAudience = "https://verifier.example/api/oidvp/response"

// sampleNonce is the nonce the presentation of the shared test data carries.
const sampleNonce = "n-0S6_WzA2Mj"

// sampleStatusList is the address of the revocation list of the shared test data.
const sampleStatusList = "https://issuer.example/api/status-list/ExampleMemberCredential/r0"

// testCase is one case of the manifest of the shared test data.
type testCase struct {
	Name              string  `json:"name"`
	Operation         string  `json:"operation"`
	Input             string  `json:"input"`
	Now               int64   `json:"now"`
	ClockSkew         uint32  `json:"clock_skew"`
	Audience          *string `json:"audience"`
	Nonce             *string `json:"nonce"`
	SkipAudienceCheck bool    `json:"skip_audience_check"`
	SkipNonceCheck    bool    `json:"skip_nonce_check"`
	Key               *string `json:"key"`
	KeyID             *string `json:"key_id"`
	StatusList        *string `json:"status_list"`
	StatusIndex       *string `json:"status_index"`
	StatusPurpose     *string `json:"status_purpose"`
	Result            string  `json:"result"`
	Expected          string  `json:"expected"`
}

// caseResult is what running a case gave, whatever its operation.
type caseResult struct {
	valid     bool
	errorName string
	errorCode int32
	json      []byte
	holds     bool
	set       bool
}

// readFile reads the value a file of the shared test data holds: the bytes of the file but
// for the single line feed it ends with.
func readFile(t testing.TB, name string) []byte {
	t.Helper()

	content, err := os.ReadFile(filepath.Join(testdataFolder, filepath.FromSlash(name)))

	if err != nil {
		t.Fatalf("%s cannot be read: %v", name, err)
	}

	if !bytes.HasSuffix(content, []byte("\n")) {
		t.Fatalf("%s does not end with a line feed", name)
	}

	return content[:len(content)-1]
}

// readCases reads the cases of the manifest of the shared test data.
func readCases(t testing.TB) []testCase {
	t.Helper()

	content, err := os.ReadFile(filepath.Join(testdataFolder, "manifest.json"))

	if err != nil {
		t.Fatalf("the manifest cannot be read: %v", err)
	}

	var manifest struct {
		Cases []testCase `json:"cases"`
	}

	decoder := json.NewDecoder(bytes.NewReader(content))

	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&manifest); err != nil {
		t.Fatalf("the manifest cannot be read: %v", err)
	}

	if len(manifest.Cases) == 0 {
		t.Fatal("the manifest has no case")
	}

	return manifest.Cases
}

// getCase gets the case of a name.
func getCase(t testing.TB, name string) testCase {
	t.Helper()

	for _, c := range readCases(t) {
		if c.Name == name {
			return c
		}
	}

	t.Fatalf("the manifest has no case %s", name)

	return testCase{}
}

// optionalBytes gives the bytes of a text of a case, and nil for one that is null.
func optionalBytes(text *string) []byte {
	if text == nil {
		return nil
	}

	return []byte(*text)
}

// requiredString gives a text a case of its operation always has.
func requiredString(t testing.TB, c *testCase, text *string) string {
	t.Helper()

	if text == nil {
		t.Fatalf("%s: a member the operation needs is null", c.Name)
	}

	return *text
}

// runCase runs a case through the function its operation names, with the texts as slices or
// as strings.
func runCase(t testing.TB, c *testCase, asStrings bool) (caseResult, error) {
	t.Helper()

	input := readFile(t, c.Input)

	switch c.Operation {
	case "credential":
		options := &CredentialOptions{Now: At(c.Now), ClockSkew: c.ClockSkew}

		var result *CredentialResult
		var err error

		if asStrings {
			result, err = VerifyCredentialString(string(input), options)
		} else {
			result, err = VerifyCredential(input, options)
		}

		if err != nil {
			return caseResult{}, err
		}

		return caseResult{result.Valid(), result.ErrorName(), result.ErrorCode(), result.JSON(), result.Credential() != nil, false}, nil
	case "presentation":
		options := &PresentationOptions{
			Audience:          optionalBytes(c.Audience),
			Nonce:             optionalBytes(c.Nonce),
			SkipAudienceCheck: c.SkipAudienceCheck,
			SkipNonceCheck:    c.SkipNonceCheck,
			Now:               At(c.Now),
			ClockSkew:         c.ClockSkew,
		}

		var result *PresentationResult
		var err error

		if asStrings {
			result, err = VerifyPresentationString(string(input), options)
		} else {
			result, err = VerifyPresentation(input, options)
		}

		if err != nil {
			return caseResult{}, err
		}

		return caseResult{result.Valid(), result.ErrorName(), result.ErrorCode(), result.JSON(), result.Presentation() != nil, false}, nil
	case "status_list":
		options := &StatusListOptions{KeyID: optionalBytes(c.KeyID), Now: At(c.Now), ClockSkew: c.ClockSkew}
		key := readFile(t, requiredString(t, c, c.Key))
		statusList := requiredString(t, c, c.StatusList)
		statusIndex := requiredString(t, c, c.StatusIndex)
		statusPurpose := requiredString(t, c, c.StatusPurpose)

		var result *StatusListResult
		var err error

		if asStrings {
			result, err = CheckStatusListString(string(input), string(key), statusList, statusIndex, statusPurpose, options)
		} else {
			result, err = CheckStatusList(input, key, []byte(statusList), []byte(statusIndex), []byte(statusPurpose), options)
		}

		if err != nil {
			return caseResult{}, err
		}

		return caseResult{result.Valid(), result.ErrorName(), result.ErrorCode(), result.JSON(), false, result.Set()}, nil
	default:
		t.Fatalf("%s: the manifest names the operation %s, which is not known", c.Name, c.Operation)

		return caseResult{}, nil
	}
}

// verifySample verifies the credential of the shared test data at a time it is valid at.
func verifySample(t testing.TB) *CredentialResult {
	t.Helper()

	result, err := VerifyCredential(readFile(t, "inputs/credential.txt"), &CredentialOptions{Now: At(sampleNow)})

	if err != nil {
		t.Fatalf("the sample credential gave an error: %v", err)
	}

	return result
}

// sampleOptions gives the options the presentation of the shared test data verifies with.
func sampleOptions() *PresentationOptions {
	return &PresentationOptions{Audience: []byte(sampleAudience), Nonce: []byte(sampleNonce), Now: At(sampleNow)}
}
