// \file native_test.go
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

package native

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"unsafe"
)

// repositoryFolder is the root of the repository, from the folder of the package.
const repositoryFolder = "../../../.."

// readNothing runs readDocument with a call that touches no buffer and gives a result code.
func readNothing(workSize, jsonSize size, code int32) (Document, error) {
	return readDocument(workSize, jsonSize, func(buffers) int32 { return code })
}

// requireNoMemory requires the error of a buffer of a size that could not be allocated.
func requireNoMemory(t *testing.T, err error, bytes size) {
	t.Helper()

	var outOfMemory *OutOfMemoryError

	if !errors.As(err, &outOfMemory) || outOfMemory.Size != uint64(bytes) {
		t.Errorf("the error is %v and not the one of no memory for %d bytes", err, uint64(bytes))
	}
}

// requireDefect requires the error of a defect with a result code.
func requireDefect(t *testing.T, err error, code int32) {
	t.Helper()

	var defect *DefectError

	if !errors.As(err, &defect) || defect.Code != code {
		t.Errorf("the error is %v and not the one of a defect with the code %d", err, code)
	}
}

// TestCompilesEverySourceOfTheLibrary checks that the folder has one C file for each source
// lib/CMakeLists.txt compiles, which includes that source and nothing else, and no other C
// file.
func TestCompilesEverySourceOfTheLibrary(t *testing.T) {
	build, err := os.ReadFile(filepath.Join(repositoryFolder, "lib", "CMakeLists.txt"))

	if err != nil {
		t.Fatal(err)
	}

	sources := map[string]bool{}

	for _, source := range regexp.MustCompile(`\bsrc/[A-Za-z0-9_/]+\.c\b`).FindAllString(string(build), -1) {
		sources["lib/"+source] = false
	}

	for _, source := range regexp.MustCompile(`\$\{TWDIW_(HACL|PUFF)_DIR\}/([A-Za-z0-9_]+\.c)\b`).FindAllStringSubmatch(string(build), -1) {
		sources["lib/external/"+strings.ToLower(source[1])+"/"+source[2]] = false
	}

	if len(sources) < 18 {
		t.Fatalf("lib/CMakeLists.txt names %d sources", len(sources))
	}

	files, err := filepath.Glob("*.c")

	if err != nil {
		t.Fatal(err)
	}

	include := regexp.MustCompile(`(?m)^#include "\.\./\.\./\.\./\.\./([^"]+)"$`)

	for _, file := range files {
		content, err := os.ReadFile(file)

		if err != nil {
			t.Fatal(err)
		}

		included := include.FindAllStringSubmatch(string(content), -1)

		if len(included) != 1 || strings.Count(string(content), "#include") != 1 {
			t.Errorf("%s does not include one source of the library and nothing else", file)

			continue
		}

		compiled, known := sources[included[0][1]]

		if !known || compiled {
			t.Errorf("%s includes %s, which lib/CMakeLists.txt does not name or which another file includes", file, included[0][1])
		}

		sources[included[0][1]] = true
	}

	for source, compiled := range sources {
		if !compiled {
			t.Errorf("no C file of the package includes %s", source)
		}
	}
}

// TestGivesTheVersionOfTheLibrary checks that the version is the one of the VERSION file.
func TestGivesTheVersionOfTheLibrary(t *testing.T) {
	content, err := os.ReadFile(filepath.Join(repositoryFolder, "VERSION"))

	if err != nil {
		t.Fatal(err)
	}

	if Version() != strings.TrimSpace(string(content)) {
		t.Errorf("the version is %q and the VERSION file says %q", Version(), content)
	}
}

// TestHasTheFlagsOfTheLibrary checks the numbers of the two flags and of success.
func TestHasTheFlagsOfTheLibrary(t *testing.T) {
	if Success != 0 || SkipAudienceCheck != 1 || SkipNonceCheck != 2 {
		t.Errorf("success is %d and the flags are %d and %d", Success, SkipAudienceCheck, SkipNonceCheck)
	}
}

// TestGivesANullPointerOfLength0ForNoText checks that a text that is absent reaches the
// library as a null pointer of length 0, and an empty one as a pointer that is not null.
func TestGivesANullPointerOfLength0ForNoText(t *testing.T) {
	absent := []Text{{}, OptionalBytes(nil)}

	for _, text := range absent {
		if text.Present() || text.Len() != 0 || text.pointer() != nil || text.size() != 0 {
			t.Errorf("no text is %+v", text)
		}
	}

	empty := []Text{Bytes(nil), Bytes([]byte{}), OptionalBytes([]byte{}), String(""), Bytes([]byte("ab")[2:])}

	for _, text := range empty {
		if !text.Present() || text.Len() != 0 || text.pointer() == nil || text.size() != 0 {
			t.Errorf("an empty text is %+v", text)
		}
	}

	if empty[0].pointer() != empty[3].pointer() {
		t.Error("two empty texts do not reach the library as the same byte of C")
	}

	bytes := []byte("ab")
	text := "cd"

	if held := Bytes(bytes); !held.Present() || held.Len() != 2 || unsafe.Pointer(held.pointer()) != unsafe.Pointer(&bytes[0]) {
		t.Errorf("a slice is %+v", held)
	}

	if held := String(text); !held.Present() || held.Len() != 2 || unsafe.Pointer(held.pointer()) != unsafe.Pointer(unsafe.StringData(text)) {
		t.Errorf("a string is %+v", held)
	}
}

// TestCopiesTheBytesOfASliceAndNotThoseOfAString checks that a call reads a copy of a text a
// slice holds, which a later write to the slice does not reach, and the bytes of a string
// themselves, and that a text of no bytes and no text stay what they are.
func TestCopiesTheBytesOfASliceAndNotThoseOfAString(t *testing.T) {
	bytes := []byte("ab")
	copied := Bytes(bytes).stable()

	if !copied.Present() || copied.Len() != 2 || unsafe.Pointer(copied.pointer()) == unsafe.Pointer(&bytes[0]) {
		t.Errorf("the copy of a slice is %+v", copied)
	}

	bytes[0], bytes[1] = 'x', 'y'

	if read := unsafe.Slice((*byte)(unsafe.Pointer(copied.pointer())), copied.Len()); string(read) != "ab" {
		t.Errorf("a write to the slice reached the copy, which is %q", read)
	}

	if again := copied.stable(); again.pointer() != copied.pointer() {
		t.Error("a copy was copied again")
	}

	text := "cd"

	if held := String(text).stable(); held.Len() != 2 || unsafe.Pointer(held.pointer()) != unsafe.Pointer(unsafe.StringData(text)) {
		t.Errorf("a string is %+v", held)
	}

	for _, empty := range []Text{Bytes(nil), Bytes([]byte{}), OptionalBytes([]byte{}), String("")} {
		if held := empty.stable(); !held.Present() || held.Len() != 0 || held.pointer() == nil {
			t.Errorf("an empty text is %+v", held)
		}
	}

	for _, absent := range []Text{{}, OptionalBytes(nil)} {
		if held := absent.stable(); held.Present() || held.pointer() != nil || held.size() != 0 {
			t.Errorf("no text is %+v", held)
		}
	}
}

// TestGetsTheLargestSizeForALengthThatOverflows checks that the library gives the largest
// size for a text whose buffers cannot be represented, and a size beyond the text otherwise.
func TestGetsTheLargestSizeForALengthThatOverflows(t *testing.T) {
	if work, json := credentialSizes(largestSize); work != largestSize || json != largestSize {
		t.Errorf("the sizes of the longest credential are %d and %d", uint64(work), uint64(json))
	}

	if work, json := presentationSizes(largestSize); work != largestSize || json != largestSize {
		t.Errorf("the sizes of the longest presentation are %d and %d", uint64(work), uint64(json))
	}

	if work, _ := statusListSizes(largestSize, largestSize); work != largestSize {
		t.Errorf("the size of the longest status list is %d", uint64(work))
	}

	if work, json := credentialSizes(1000); work <= 1000 || work == largestSize || json <= 1000 || json == largestSize {
		t.Errorf("the sizes of a credential of 1000 bytes are %d and %d", uint64(work), uint64(json))
	}

	if work, json := presentationSizes(1000); work <= 1000 || work == largestSize || json <= 1000 || json == largestSize {
		t.Errorf("the sizes of a presentation of 1000 bytes are %d and %d", uint64(work), uint64(json))
	}

	if work, json := statusListSizes(1000, 1000); work <= 2000 || work == largestSize || json < 64 || json == largestSize {
		t.Errorf("the sizes of a status list of 1000 bytes are %d and %d", uint64(work), uint64(json))
	}
}

// TestReportsASizeThatCannotBeAllocatedAsNoMemory checks that the size no buffer has is
// refused before the allocator is asked, that a size the allocator refuses is reported the
// same way, and that neither stops the program.
func TestReportsASizeThatCannotBeAllocatedAsNoMemory(t *testing.T) {
	_, err := allocate(largestSize)

	requireNoMemory(t, err, largestSize)

	_, err = readNothing(largestSize, 64, Success)

	requireNoMemory(t, err, largestSize)

	_, err = readNothing(64, largestSize, Success)

	requireNoMemory(t, err, largestSize)

	refused := largestSize/2 - 4096

	_, err = allocate(refused)

	requireNoMemory(t, err, refused)

	_, err = readNothing(refused, 64, Success)

	requireNoMemory(t, err, refused)

	_, err = readNothing(64, refused, Success)

	requireNoMemory(t, err, refused)

	if err.Error() == "" || strings.Contains(err.Error(), "%") {
		t.Errorf("the error says %q", err.Error())
	}
}

// TestReportsACallThatWritesNoDocumentAsADefect checks that a call that writes no document
// is a defect, reported with the result code of the call, also when that code says the call
// succeeded.
func TestReportsACallThatWritesNoDocumentAsADefect(t *testing.T) {
	for _, code := range []int32{7, Success, -1} {
		document, err := readNothing(64, 64, code)

		requireDefect(t, err, code)

		if document.JSON != nil {
			t.Errorf("a call that wrote nothing gave the document %q", document.JSON)
		}
	}

	if message := (&DefectError{Code: 7}).Error(); !strings.Contains(message, "7") {
		t.Errorf("the error says %q", message)
	}
}

// TestReportsALengthBeyondTheBufferAsADefect checks that a length the buffer cannot hold is
// never trusted: nothing is read from the buffer.
func TestReportsALengthBeyondTheBufferAsADefect(t *testing.T) {
	for _, stored := range []size{64, 65, largestSize} {
		_, err := readDocument(64, 64, func(b buffers) int32 {
			*b.length = stored

			return Success
		})

		requireDefect(t, err, Success)
	}
}

// TestGivesTheDocumentAndTheResultCodeOfACall checks that a document that was written is
// given out as a copy of its bytes, with the result code of the call, and that the call gets
// the two buffers with their sizes.
func TestGivesTheDocumentAndTheResultCodeOfACall(t *testing.T) {
	written := `{"valid":false}`

	document, err := readDocument(128, 64, func(b buffers) int32 {
		if b.work == nil || b.json == nil || b.workSize != 128 || b.jsonSize != 64 || *b.length != 0 {
			t.Errorf("the call got the buffers %+v", b)
		}

		copy(unsafe.Slice((*byte)(b.work), 128), make([]byte, 128))
		copy(unsafe.Slice((*byte)(b.json), 64), written)

		*b.length = size(len(written))

		return 12
	})

	if err != nil || document.Code != 12 || string(document.JSON) != written || cap(document.JSON) != len(written) {
		t.Errorf("the call gave %+v, %v", document, err)
	}

	longest, err := readDocument(1, 64, func(b buffers) int32 {
		*b.length = 63

		copy(unsafe.Slice((*byte)(b.json), 64), strings.Repeat("a", 63))

		return Success
	})

	if err != nil || string(longest.JSON) != strings.Repeat("a", 63) {
		t.Errorf("a document that fills its buffer gave %+v, %v", longest, err)
	}
}

// TestKeepsAFailedInitializationForEveryLaterCall checks that the initialization runs once,
// also when many goroutines ask for it at the same moment, and that a failure is given again
// by every later call without running it again.
func TestKeepsAFailedInitializationForEveryLaterCall(t *testing.T) {
	var failed initialization

	runs := 0
	initialize := func() int32 {
		runs++

		return 9
	}

	var waiting sync.WaitGroup

	for worker := 0; worker < 16; worker++ {
		waiting.Add(1)

		go func() {
			defer waiting.Done()

			requireDefect(t, failed.run(initialize), 9)
		}()
	}

	waiting.Wait()

	for call := 0; call < 3; call++ {
		requireDefect(t, failed.run(initialize), 9)
	}

	if runs != 1 {
		t.Errorf("the initialization ran %d times", runs)
	}

	var succeeded initialization

	if err := succeeded.run(func() int32 { return Success }); err != nil {
		t.Errorf("an initialization that succeeds gave %v", err)
	}
}

// TestPreparesTheLibrary checks that the library is ready after the initialization, and
// stays so.
func TestPreparesTheLibrary(t *testing.T) {
	for call := 0; call < 2; call++ {
		if err := prepare(); err != nil {
			t.Errorf("the library is not ready: %v", err)
		}
	}

	if initialized.code != Success {
		t.Errorf("the initialization gave the code %d", initialized.code)
	}
}

// TestGivesADocumentForEveryFunction checks that each function of the library writes a
// document for texts that are empty, absent or not what the function takes.
func TestGivesADocumentForEveryFunction(t *testing.T) {
	texts := []Text{{}, Bytes(nil), String("not what the library takes"), Bytes([]byte{0xff, 0x00})}

	for _, text := range texts {
		credential, err := VerifyCredential(text, 1781000000, 0)

		if err != nil || credential.Code == Success || !strings.HasPrefix(string(credential.JSON), `{"valid":false,"error":"TWDIW_ERROR_`) {
			t.Errorf("a credential gave %+v, %v", credential, err)
		}

		presentation, err := VerifyPresentation(&PresentationArguments{Text: text, Audience: text, Nonce: text, Now: 1781000000})

		if err != nil || presentation.Code == Success || !strings.HasPrefix(string(presentation.JSON), `{"valid":false,"error":"TWDIW_ERROR_`) {
			t.Errorf("a presentation gave %+v, %v", presentation, err)
		}

		status, err := CheckStatusList(&StatusListArguments{List: text, Key: text, KeyID: text, StatusList: text, StatusIndex: text, StatusPurpose: text})

		if err != nil || status.Code == Success || !strings.HasSuffix(string(status.JSON), `,"set":true}`) {
			t.Errorf("a status list gave %+v, %v", status, err)
		}
	}

	absent, err := VerifyCredential(Text{}, 1781000000, 0)

	if err != nil || !strings.Contains(string(absent.JSON), "TWDIW_ERROR_POINTER_IS_NULL") {
		t.Errorf("no text gave %+v, %v", absent, err)
	}

	unknown, err := VerifyPresentation(&PresentationArguments{Text: Bytes(nil), Flags: 4})

	if err != nil || !strings.Contains(string(unknown.JSON), "TWDIW_ERROR_INVALID_ARGUMENT") {
		t.Errorf("a flag the library does not know gave %+v, %v", unknown, err)
	}
}
