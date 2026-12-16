// \file native.go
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

// Package native calls the functions of twdiw/simple/simple.h, which are the only ones a
// binding calls.
//
// This package holds all the cgo and all the unsafe code of the binding. What it hands to the
// rest of the binding is safe on its own: functions that take texts, allocate the two buffers
// of a call with the sizes the library asks for, and give back the document the library wrote.
// No function here asks anything of its caller.
//
// The C sources of the library are compiled as part of this package. cgo compiles the C files
// of the folder of a package and no others, so the folder has one small C file for each source
// of the library and of the two vendored libraries, which includes that source from where it
// is in the repository. The sources are compiled one by one, as lib/CMakeLists.txt compiles
// them, because several of them give the same name to functions of their own. They are
// compiled as C99 without extensions and with _DEFAULT_SOURCE, which HACL* needs.
//
// The library has one step that must come before any other in a program with threads,
// twdiw_simple_initialize, which builds the tables of its inflater and must not run at the
// same time as itself or as a status list check. The package takes that step itself: every
// function that verifies or checks runs it through a sync.Once before it calls the library,
// so the step is taken once, by one goroutine, and every other goroutine waits for it.
//
// Memory crosses to C under the rules of cgo. The work buffer and the buffer of the document
// are C memory, allocated for the call and released when it ends. The library gets a pointer
// to the bytes of a text, which hold no pointer, only for the time of the call, and never
// writes through it. The library keeps no pointer after it returns.
//
// A text a slice holds is copied before the call and the library reads the copy, because the
// owner of the slice can write to it while the call runs, and the library reads a text more
// than once. A text a string holds is not copied, because a string does not change.
package native

/*
#cgo CFLAGS: -std=c99 -D_DEFAULT_SOURCE
#cgo CFLAGS: -I${SRCDIR}/../../../../lib/include
#cgo CFLAGS: -I${SRCDIR}/../../../../lib/external/hacl
#cgo CFLAGS: -I${SRCDIR}/../../../../lib/external/hacl/karamel/include
#cgo CFLAGS: -I${SRCDIR}/../../../../lib/external/hacl/karamel/krmllib/dist/minimal
#cgo CFLAGS: -I${SRCDIR}/../../../../lib/external/puff

#include <stdint.h>
#include <stdlib.h>

#include <twdiw/simple/simple.h>

// Gets the address of a byte of C, which is what the library is given for a text of no bytes.
static const char*
twdiw_go_get_empty_text(void)
{
  static const char empty_text[1] = { 0 };

  return empty_text;
}

// Allocates a buffer without clearing it. Returns NULL when there is no memory for it.
static void*
twdiw_go_allocate(size_t size)
{
  return malloc(size);
}
*/
import "C"

import (
	"fmt"
	"sync"
	"unsafe"
)

// Success is the result code of a call that succeeded, which the library names TWDIW_SUCCESS.
const Success int32 = 0

// SkipAudienceCheck is the flag that accepts a presentation made for any audience, which the
// library names TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK.
const SkipAudienceCheck uint32 = C.TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK

// SkipNonceCheck is the flag that accepts a presentation with any nonce, which the library
// names TWDIW_SIMPLE_SKIP_NONCE_CHECK.
const SkipNonceCheck uint32 = C.TWDIW_SIMPLE_SKIP_NONCE_CHECK

// size is the type the library counts bytes with.
type size = C.size_t

// largestSize is the size the library gives when a size cannot be represented. No buffer has
// that size.
const largestSize = ^size(0)

// OutOfMemoryError reports that a buffer of a call could not be allocated.
type OutOfMemoryError struct {
	// Size is the size of the buffer, in bytes.
	Size uint64
}

// Error describes the buffer that could not be allocated.
func (e *OutOfMemoryError) Error() string {
	return fmt.Sprintf("no memory for a buffer of %d bytes", e.Size)
}

// DefectError reports that the library did what it never does: its one-time initialization
// failed, a call wrote no document or a call gave a length beyond its buffer.
type DefectError struct {
	// Code is the result code the library gave at the step that went wrong.
	Code int32
}

// Error describes the defect with its result code and nothing else.
func (e *DefectError) Error() string {
	return fmt.Sprintf("the library has a defect, result code %d", e.Code)
}

// Document is the document a call of the library wrote, and the result code the call gave.
type Document struct {
	// Code is the result code of the call, which is also the one the document holds.
	Code int32
	// JSON is the document, as a copy of the bytes the library wrote.
	JSON []byte
}

// Text is one text handed to the library: its bytes, or no text at all.
//
// The zero value is no text, which reaches the library as a null pointer of length 0.
type Text struct {
	data    *byte
	length  int
	present bool
	shared  bool
}

// Bytes gives the text a slice holds. A slice that is nil or empty is an empty text, not an
// absent one. The bytes are not copied here but when a call takes the text, so nothing is
// allocated for a text that is never handed to the library.
func Bytes(text []byte) Text {
	return Text{data: unsafe.SliceData(text), length: len(text), present: true, shared: true}
}

// OptionalBytes gives the text a slice holds, and no text for a slice that is nil.
func OptionalBytes(text []byte) Text {
	if text == nil {
		return Text{}
	}

	return Bytes(text)
}

// String gives the text a string holds, without copying it.
func String(text string) Text {
	return Text{data: unsafe.StringData(text), length: len(text), present: true}
}

// Present tells whether there is a text, which an empty one is as well.
func (t Text) Present() bool {
	return t.present
}

// Len gives the number of bytes of the text, which is 0 for no text.
func (t Text) Len() int {
	return t.length
}

// stable gives a text that nothing changes while a call runs: a copy of the bytes a slice
// holds, and the text itself when a string holds it, when it has no bytes and when there is
// none.
func (t Text) stable() Text {
	if !t.shared || t.length == 0 {
		return t
	}

	copied := make([]byte, t.length)

	copy(copied, unsafe.Slice(t.data, t.length))

	return Text{data: unsafe.SliceData(copied), length: t.length, present: true}
}

// pointer gives the pointer the library takes for the text: to its first byte, or null for no
// text. An empty text has no first byte, and what a slice or a string of no bytes points to
// is not memory to hand to C, so the library gets the address of a byte of C in its place.
func (t Text) pointer() *C.char {
	if !t.present {
		return nil
	}

	if t.length == 0 {
		return C.twdiw_go_get_empty_text()
	}

	return (*C.char)(unsafe.Pointer(t.data))
}

// size gives the length the library takes for the text.
func (t Text) size() size {
	return size(t.length)
}

// PresentationArguments is what a presentation is verified against.
type PresentationArguments struct {
	// Text is the presentation JWT.
	Text Text
	// Audience is the expected audience, or no text for a null pointer.
	Audience Text
	// Nonce is the expected nonce, or no text for a null pointer.
	Nonce Text
	// Flags holds the flags that skip a check, added together.
	Flags uint32
	// Now is the current time in seconds since the Unix epoch.
	Now int64
	// ClockSkew is the clock skew in seconds.
	ClockSkew uint32
}

// StatusListArguments is a status list, the key it must be signed with and the status entry
// to look up in it.
type StatusListArguments struct {
	// List is the status list as it was downloaded.
	List Text
	// Key is the JSON text of one key or of a key set.
	Key Text
	// KeyID is the key id of the key in a key set, or no text for a null pointer.
	KeyID Text
	// StatusList is the address of the list, from the status entry.
	StatusList Text
	// StatusIndex is the index of the status entry.
	StatusIndex Text
	// StatusPurpose is the purpose of the status entry.
	StatusPurpose Text
	// Now is the current time in seconds since the Unix epoch.
	Now int64
	// ClockSkew is the clock skew in seconds.
	ClockSkew uint32
}

// buffers holds the two buffers of a call as the library takes them: the work buffer and its
// size, the buffer of the document and its size, and the number that receives the length of
// the document.
type buffers struct {
	work     unsafe.Pointer
	workSize size
	json     unsafe.Pointer
	jsonSize size
	length   *size
}

// initialization keeps the result code of the one-time initialization of the library.
//
// sync.Once lets one goroutine run the initialization and makes every other goroutine wait
// until it is done. The code is kept, so a failure is reported by every later call as well.
type initialization struct {
	once sync.Once
	code int32
}

// run runs initialize unless it ran already, and reports a code other than success as a
// defect, on this call and on every later one.
func (i *initialization) run(initialize func() int32) error {
	i.once.Do(func() {
		i.code = initialize()
	})

	if i.code != Success {
		return &DefectError{Code: i.code}
	}

	return nil
}

// initialized is the one-time initialization of the library for the program.
var initialized initialization

// prepare prepares the library before a call, once for the program.
//
// A failure means the inflater of the library does not work on the platform. It is kept and
// given again by every later call, and the library is then never asked anything.
func prepare() error {
	return initialized.run(func() int32 {
		return int32(C.twdiw_simple_initialize())
	})
}

// allocate allocates a buffer of C memory without clearing it, or reports that there is no
// memory for it.
//
// The library does not need its buffers to be initialized. A size the platform cannot
// represent, which the library gives as the largest one, is refused before anything is asked
// of the allocator. The allocator of C is called directly, because C.malloc stops the program
// when there is no memory.
func allocate(bytes size) (unsafe.Pointer, error) {
	if bytes == largestSize {
		return nil, &OutOfMemoryError{Size: uint64(bytes)}
	}

	buffer := C.twdiw_go_allocate(bytes)

	if buffer == nil {
		return nil, &OutOfMemoryError{Size: uint64(bytes)}
	}

	return buffer, nil
}

// readDocument allocates the two buffers of a call, runs the call and copies the document
// out of its buffer.
//
// The buffers have the sizes the library asks for and are released when the function ends,
// on every path.
//
// The library always writes a document into buffers of these sizes. A call that wrote none,
// or that gives a length beyond the buffer, is reported as a defect with its result code, and
// nothing is read from the buffer.
func readDocument(workSize, jsonSize size, call func(buffers) int32) (Document, error) {
	work, err := allocate(workSize)

	if err != nil {
		return Document{}, err
	}

	defer C.free(work)

	json, err := allocate(jsonSize)

	if err != nil {
		return Document{}, err
	}

	defer C.free(json)

	var length size

	code := call(buffers{work: work, workSize: workSize, json: json, jsonSize: jsonSize, length: &length})

	if length == 0 || length >= jsonSize {
		return Document{}, &DefectError{Code: code}
	}

	document := make([]byte, int(length))

	copy(document, unsafe.Slice((*byte)(json), int(length)))

	return Document{Code: code, JSON: document}, nil
}

// credentialSizes gives the sizes of the work buffer and of the buffer of the document the
// library asks for to verify a credential of a length.
func credentialSizes(length size) (work, json size) {
	return C.twdiw_simple_credential_get_work_size(length), C.twdiw_simple_credential_get_json_size(length)
}

// presentationSizes gives the sizes of the work buffer and of the buffer of the document the
// library asks for to verify a presentation of a length.
func presentationSizes(length size) (work, json size) {
	return C.twdiw_simple_presentation_get_work_size(length), C.twdiw_simple_presentation_get_json_size(length)
}

// statusListSizes gives the sizes of the work buffer and of the buffer of the document the
// library asks for to check a status list and a key of two lengths.
func statusListSizes(listLength, keyLength size) (work, json size) {
	return C.twdiw_simple_status_list_get_work_size(listLength, keyLength), C.twdiw_simple_status_list_get_json_size()
}

// Version gets the version of the library, such as 0.1.0. It needs no initialization.
func Version() string {
	return C.GoString(C.twdiw_simple_get_version())
}

// VerifyCredential verifies a credential and gives the document the library wrote.
func VerifyCredential(text Text, now int64, clockSkew uint32) (Document, error) {
	if err := prepare(); err != nil {
		return Document{}, err
	}

	text = text.stable()
	workSize, jsonSize := credentialSizes(text.size())

	return readDocument(workSize, jsonSize,
		func(b buffers) int32 {
			return int32(C.twdiw_simple_credential_verify(
				text.pointer(),
				text.size(),
				C.int64_t(now),
				C.uint32_t(clockSkew),
				(*C.byte_t)(b.work),
				b.workSize,
				(*C.char)(b.json),
				b.jsonSize,
				b.length))
		})
}

// VerifyPresentation verifies a presentation and gives the document the library wrote.
func VerifyPresentation(arguments *PresentationArguments) (Document, error) {
	if err := prepare(); err != nil {
		return Document{}, err
	}

	text, audience, nonce := arguments.Text.stable(), arguments.Audience.stable(), arguments.Nonce.stable()
	workSize, jsonSize := presentationSizes(text.size())

	return readDocument(workSize, jsonSize,
		func(b buffers) int32 {
			return int32(C.twdiw_simple_presentation_verify(
				text.pointer(),
				text.size(),
				audience.pointer(),
				audience.size(),
				nonce.pointer(),
				nonce.size(),
				C.uint32_t(arguments.Flags),
				C.int64_t(arguments.Now),
				C.uint32_t(arguments.ClockSkew),
				(*C.byte_t)(b.work),
				b.workSize,
				(*C.char)(b.json),
				b.jsonSize,
				b.length))
		})
}

// CheckStatusList checks a status entry against a status list and gives the document the
// library wrote.
func CheckStatusList(arguments *StatusListArguments) (Document, error) {
	if err := prepare(); err != nil {
		return Document{}, err
	}

	list, key, keyID := arguments.List.stable(), arguments.Key.stable(), arguments.KeyID.stable()
	statusList := arguments.StatusList.stable()
	statusIndex := arguments.StatusIndex.stable()
	statusPurpose := arguments.StatusPurpose.stable()
	workSize, jsonSize := statusListSizes(list.size(), key.size())

	return readDocument(workSize, jsonSize,
		func(b buffers) int32 {
			return int32(C.twdiw_simple_status_list_check(
				list.pointer(),
				list.size(),
				key.pointer(),
				key.size(),
				keyID.pointer(),
				keyID.size(),
				statusList.pointer(),
				statusList.size(),
				statusIndex.pointer(),
				statusIndex.size(),
				statusPurpose.pointer(),
				statusPurpose.size(),
				C.int64_t(arguments.Now),
				C.uint32_t(arguments.ClockSkew),
				(*C.byte_t)(b.work),
				b.workSize,
				(*C.char)(b.json),
				b.jsonSize,
				b.length))
		})
}
