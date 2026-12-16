// \file manifest_test.go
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
	"math"
	"testing"
)

// TestReproducesEveryCaseByteForByte runs every case of the shared test data, with its texts
// as slices and as strings, and requires the expected document byte for byte and a typed
// result that agrees with it.
func TestReproducesEveryCaseByteForByte(t *testing.T) {
	cases := readCases(t)
	operations := map[string]int{}
	reproduced := 0

	for index := range cases {
		c := &cases[index]
		expected := readFile(t, c.Expected)
		wrong := false

		for _, asStrings := range []bool{false, true} {
			result, err := runCase(t, c, asStrings)

			if err != nil {
				t.Errorf("%s: the call gave an error: %v", c.Name, err)

				wrong = true

				continue
			}

			if !bytes.Equal(result.json, expected) {
				t.Errorf("%s: the document is\n%s\nand the expected one is\n%s", c.Name, result.json, expected)

				wrong = true
			}

			if result.errorName != c.Result || result.valid != (c.Result == "TWDIW_SUCCESS") || result.valid != (result.errorCode == 0) {
				t.Errorf("%s: the result is %s with the code %d, valid %t", c.Name, result.errorName, result.errorCode, result.valid)

				wrong = true
			}

			if c.Operation == "status_list" {
				if !result.valid && !result.set {
					t.Errorf("%s: a check that failed gave a bit that is not set", c.Name)

					wrong = true
				}
			} else if result.holds != result.valid {
				t.Errorf("%s: valid is %t and what was verified is there: %t", c.Name, result.valid, result.holds)

				wrong = true
			}
		}

		operations[c.Operation]++

		if !wrong {
			reproduced++
		}
	}

	for _, operation := range []string{"credential", "presentation", "status_list"} {
		if operations[operation] == 0 {
			t.Errorf("the manifest has no case of the operation %s", operation)
		}
	}

	if len(operations) != 3 {
		t.Errorf("the manifest has the operations %v", operations)
	}

	t.Logf("manifest: %d of %d cases reproduced byte for byte, as slices and as strings", reproduced, len(cases))
}

// TestManifestCoversWhatBindingsGetWrong checks that the names of the cases are unique, so no
// case hides another, and that the cases a binding is most likely to get wrong are there.
func TestManifestCoversWhatBindingsGetWrong(t *testing.T) {
	cases := readCases(t)
	names := map[string]bool{}
	accepted, refused, beyond32Bits, negative, largestSkew := false, false, false, false, false

	for _, c := range cases {
		if names[c.Name] {
			t.Errorf("the name %s is used twice", c.Name)
		}

		names[c.Name] = true
		accepted = accepted || c.Result == "TWDIW_SUCCESS"
		refused = refused || c.Result != "TWDIW_SUCCESS"
		beyond32Bits = beyond32Bits || c.Now > math.MaxUint32
		negative = negative || c.Now < 0
		largestSkew = largestSkew || c.ClockSkew == math.MaxUint32
	}

	if !accepted || !refused || !beyond32Bits || !negative || !largestSkew {
		t.Errorf("accepted %t, refused %t, time beyond 32 bits %t, negative time %t, largest clock skew %t",
			accepted, refused, beyond32Bits, negative, largestSkew)
	}
}

// TestKeepsTwoNormalizationFormsAsTheDifferentBytesTheyAre checks that the same text in two
// normalization forms stays the different bytes it is.
func TestKeepsTwoNormalizationFormsAsTheDifferentBytesTheyAre(t *testing.T) {
	c := getCase(t, "credential_claim_normalization_forms")
	result, err := VerifyCredential(readFile(t, c.Input), &CredentialOptions{Now: At(c.Now)})

	if err != nil || result.Credential() == nil || len(result.Credential().Claims) != 3 {
		t.Fatalf("the case is valid and has three claims: %v, %v", result, err)
	}

	composed, decomposed, mixed := result.Credential().Claims[0], result.Credential().Claims[1], result.Credential().Claims[2]

	if composed.RawValue == decomposed.RawValue || composed.Value == decomposed.Value {
		t.Error("the two forms were made the same")
	}

	if len(composed.RawValue) >= len(decomposed.RawValue) {
		t.Errorf("the composed form has %d bytes and the decomposed one %d", len(composed.RawValue), len(decomposed.RawValue))
	}

	if mixed.Name != decomposed.Value || mixed.Value != composed.Value {
		t.Error("the third claim does not hold the two forms as the case wrote them")
	}
}

// TestLeavesTheInflaterWhenItsInputEndsEarly runs a status list whose compressed data ends
// early, which takes the inflater through its longjmp, and checks that the next call works.
func TestLeavesTheInflaterWhenItsInputEndsEarly(t *testing.T) {
	cutShort := getCase(t, "status_list_deflate_stream_cut_short")
	clear := getCase(t, "status_list_clear")

	for round := 0; round < 3; round++ {
		refused, err := runCase(t, &cutShort, false)

		if err != nil {
			t.Fatal(err)
		}

		accepted, err := runCase(t, &clear, false)

		if err != nil {
			t.Fatal(err)
		}

		if refused.valid || !refused.set || refused.errorName != "TWDIW_ERROR_DECODING" ||
			!bytes.Equal(refused.json, readFile(t, cutShort.Expected)) {
			t.Errorf("the list that ends early gave %s", refused.json)
		}

		if !accepted.valid || accepted.set || !bytes.Equal(accepted.json, readFile(t, clear.Expected)) {
			t.Errorf("the list after it gave %s", accepted.json)
		}
	}
}
