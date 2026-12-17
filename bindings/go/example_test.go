// \file example_test.go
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

package twdiwverify_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"time"

	twdiwverify "github.com/Biglup/twdiw-verify/bindings/go"
)

// now is a time the samples of the shared test data are valid at. A service sets the current
// time instead, or leaves Now out.
const now = 1781000000

// read reads a sample of the shared test data of the repository, without the line feed its
// file ends with.
func read(name string) []byte {
	content, err := os.ReadFile("../../testdata/inputs/" + name)

	if err != nil {
		panic(err)
	}

	return bytes.TrimSuffix(content, []byte("\n"))
}

// Example verifies a credential and then checks its first status entry against the list the
// caller downloaded for it.
func Example() {
	result, err := twdiwverify.VerifyCredential(read("credential.txt"), &twdiwverify.CredentialOptions{Now: twdiwverify.At(now)})

	if err != nil {
		fmt.Println("The call was misused or the library has a defect:", err)

		return
	}

	if !result.Valid() {
		fmt.Println("Not accepted:", result.ErrorName(), result.Message())

		return
	}

	credential := result.Credential()

	fmt.Println(credential.Types, credential.ExpiresAt)

	entry := credential.Status[0]
	status, err := twdiwverify.CheckStatusListString(
		string(read("status-list-revocation.json")),
		string(read("status-keys.json")),
		entry.List,
		entry.Index,
		entry.Purpose,
		&twdiwverify.StatusListOptions{Now: twdiwverify.At(now)})

	if err != nil || status.Set() {
		fmt.Println("Not accepted: the credential is revoked or its status could not be checked.")

		return
	}

	fmt.Println("The", entry.Purpose, "bit is not set.")

	// Output:
	// [VerifiableCredential ExampleMemberCredential] 1798761599
	// The revocation bit is not set.
}

// ExampleVerifyCredential reads the claims of a credential that verifies, and shows that a
// text that is no credential is a result and not an error.
func ExampleVerifyCredential() {
	result, err := twdiwverify.VerifyCredential(read("credential.txt"), &twdiwverify.CredentialOptions{Now: twdiwverify.At(now)})

	if err != nil {
		fmt.Println(err)

		return
	}

	fmt.Println(result.Valid(), result.ErrorName())

	for _, claim := range result.Credential().Claims {
		fmt.Println(claim.Name, claim.Value, claim.RawValue)
	}

	refused, err := twdiwverify.VerifyCredentialString("not a credential", nil)

	fmt.Println(refused.Valid(), refused.ErrorName(), refused.Credential() == nil, err)

	// Output:
	// true TWDIW_SUCCESS
	// name 王小明 "王小明"
	// memberId A000000001 "A000000001"
	// level gold "gold"
	// false TWDIW_ERROR_DECODING true <nil>
}

// ExampleVerifyPresentation verifies a presentation against the audience and the nonce of a
// request, and shows that it is refused for the nonce of another request.
func ExampleVerifyPresentation() {
	options := &twdiwverify.PresentationOptions{
		Audience: []byte("https://verifier.example/api/oidvp/response"),
		Nonce:    []byte("n-0S6_WzA2Mj"),
		Now:      twdiwverify.At(now),
	}
	result, err := twdiwverify.VerifyPresentation(read("presentation.txt"), options)

	if err != nil {
		fmt.Println(err)

		return
	}

	fmt.Println(result.Valid(), result.ErrorName())

	for _, credential := range result.Presentation().Credentials {
		fmt.Println(credential.Types, len(credential.Claims), credential.Claims[0].Name)
	}

	options.Nonce = []byte("the nonce of another request")
	replayed, err := twdiwverify.VerifyPresentation(read("presentation.txt"), options)

	fmt.Println(replayed.Valid(), replayed.ErrorName(), replayed.Presentation() == nil, err)

	// Output:
	// true TWDIW_SUCCESS
	// [VerifiableCredential ExampleMemberCredential] 1 name
	// false TWDIW_ERROR_NONCE_MISMATCH true <nil>
}

// ExampleCheckStatusList checks one status entry against a list with the bit clear, a list
// with the bit set and a text that is no list, for which the bit is given as set.
func ExampleCheckStatusList() {
	trustedKeySet := read("status-keys.json")
	options := &twdiwverify.StatusListOptions{Now: twdiwverify.At(now)}

	for _, list := range []string{"status-list-revocation.json", "status-list-revocation-set.json", "not-a-jws.txt"} {
		status, err := twdiwverify.CheckStatusList(
			read(list),
			trustedKeySet,
			[]byte("https://issuer.example/api/status-list/ExampleMemberCredential/r0"),
			[]byte("7"),
			[]byte("revocation"),
			options)

		if err != nil {
			fmt.Println(err)

			return
		}

		fmt.Println(status.Valid(), status.Set(), status.ErrorName())
	}

	// Output:
	// true false TWDIW_SUCCESS
	// true true TWDIW_SUCCESS
	// false true TWDIW_ERROR_DECODING
}

// ExampleCredentialResult_String prints a valid result, which gives its type, validity, error
// name and error code, and nothing the credential discloses.
func ExampleCredentialResult_String() {
	result, err := twdiwverify.VerifyCredential(read("credential.txt"), &twdiwverify.CredentialOptions{Now: twdiwverify.At(now)})

	if err != nil {
		fmt.Println(err)

		return
	}

	fmt.Printf("%v\n%+v\n%#v\n", result, result, result)

	// Output:
	// CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}
	// CredentialResult{Valid: true, ErrorName: TWDIW_SUCCESS, ErrorCode: 0}
	// twdiwverify.CredentialResult{Valid:true, ErrorName:"TWDIW_SUCCESS", ErrorCode:0}
}

// ExampleInputTooLongError tells the errors of misuse apart with errors.Is and errors.As.
func ExampleInputTooLongError() {
	_, err := twdiwverify.VerifyCredential(read("credential.txt"), &twdiwverify.CredentialOptions{MaxInputLength: 1024})

	var tooLong *twdiwverify.InputTooLongError

	fmt.Println(errors.Is(err, twdiwverify.ErrInputTooLong), errors.As(err, &tooLong), tooLong.Name, tooLong.Limit)

	_, err = twdiwverify.VerifyPresentation(read("presentation.txt"), &twdiwverify.PresentationOptions{})

	fmt.Println(errors.Is(err, twdiwverify.ErrMissingAudience))

	// Output:
	// true true text 1024
	// true
}

// ExampleAt sets the time 0, which reaches the library and is not taken for no time.
func ExampleAt() {
	options := &twdiwverify.CredentialOptions{Now: twdiwverify.At(0)}
	atEpoch, _ := twdiwverify.VerifyCredential(read("credential.txt"), options)

	fmt.Println(atEpoch.ErrorName())

	// Output:
	// TWDIW_ERROR_NOT_YET_VALID
}

// ExampleAtTime sets the time from a time of package time, here one before 1970, which the
// library refuses, and one after 2038, at which the credential has expired.
func ExampleAtTime() {
	for _, moment := range []time.Time{
		time.Date(1969, time.July, 20, 20, 17, 40, 0, time.UTC),
		time.Date(2026, time.June, 9, 10, 13, 20, 0, time.UTC),
		time.Date(2040, time.January, 1, 0, 0, 0, 0, time.UTC),
	} {
		options := &twdiwverify.CredentialOptions{Now: twdiwverify.AtTime(moment)}
		result, _ := twdiwverify.VerifyCredential(read("credential.txt"), options)

		fmt.Println(*options.Now, result.ErrorName())
	}

	// Output:
	// -14182940 TWDIW_ERROR_INVALID_ARGUMENT
	// 1781000000 TWDIW_SUCCESS
	// 2208988800 TWDIW_ERROR_EXPIRED
}
