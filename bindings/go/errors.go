// \file errors.go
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
	"errors"
	"fmt"
)

// The errors errors.Is finds in what a function returns. A credential, a presentation or a
// status list that is refused is not among them: it is a result that says why, with Valid
// false.
var (
	// ErrInputTooLong reports a text that is longer than the input limit of the call. The
	// error is an [*InputTooLongError], which names the text and the limit.
	ErrInputTooLong = errors.New("twdiwverify: a text is longer than the input limit")

	// ErrMaxInputLengthOutOfRange reports an input limit that is negative or beyond
	// [LargestMaxInputLength]. The error is a [*MaxInputLengthError], which holds the limit.
	ErrMaxInputLengthOutOfRange = errors.New("twdiwverify: MaxInputLength is out of range")

	// ErrClockSkewOutOfRange reports a clock skew beyond [MaxClockSkew]. The error is a
	// [*ClockSkewError], which holds the clock skew.
	ErrClockSkewOutOfRange = errors.New("twdiwverify: ClockSkew is out of range")

	// ErrMissingAudience reports options that name no audience while the audience check is
	// not skipped.
	ErrMissingAudience = errors.New("twdiwverify: Audience must be set unless SkipAudienceCheck is set")

	// ErrMissingNonce reports options that name no nonce while the nonce check is not
	// skipped.
	ErrMissingNonce = errors.New("twdiwverify: Nonce must be set unless SkipNonceCheck is set")

	// ErrOutOfMemory reports that there is no memory for a buffer of the call. The error is
	// an [*OutOfMemoryError], which holds the size of the buffer.
	ErrOutOfMemory = errors.New("twdiwverify: no memory for a buffer of the call")

	// ErrInternal reports a defect of the C library or of the package, which no input is
	// meant to cause. The error is an [*InternalError], which holds the result code.
	ErrInternal = errors.New("twdiwverify: the library or the binding has a defect")
)

// InputTooLongError is the error of a text that is longer than the input limit of the call.
// Nothing was allocated for the text. errors.Is finds [ErrInputTooLong] in it.
type InputTooLongError struct {
	// Name is the name of the text: the parameter or the field of the options that holds
	// it, such as text, key or Audience.
	Name string
	// Limit is the input limit of the call, in bytes.
	Limit int
}

// Error names the text and the limit, and says how the limit is changed. It holds nothing of
// the text.
func (e *InputTooLongError) Error() string {
	return fmt.Sprintf(
		"twdiwverify: %s is longer than the limit of %d bytes; set MaxInputLength to change the limit, up to %d",
		e.Name, e.Limit, LargestMaxInputLength)
}

// Is reports whether target is [ErrInputTooLong].
func (e *InputTooLongError) Is(target error) bool {
	return target == ErrInputTooLong
}

// MaxInputLengthError is the error of an input limit that is negative or beyond
// [LargestMaxInputLength]. errors.Is finds [ErrMaxInputLengthOutOfRange] in it.
type MaxInputLengthError struct {
	// MaxInputLength is the limit the options ask for, in bytes.
	MaxInputLength int
}

// Error gives the limit the options ask for and the largest one.
func (e *MaxInputLengthError) Error() string {
	return fmt.Sprintf(
		"twdiwverify: MaxInputLength must be from 0, which means the default, to %d, and is %d",
		LargestMaxInputLength, e.MaxInputLength)
}

// Is reports whether target is [ErrMaxInputLengthOutOfRange].
func (e *MaxInputLengthError) Is(target error) bool {
	return target == ErrMaxInputLengthOutOfRange
}

// ClockSkewError is the error of a clock skew beyond [MaxClockSkew]. errors.Is finds
// [ErrClockSkewOutOfRange] in it.
type ClockSkewError struct {
	// ClockSkew is the clock skew the options ask for, in seconds.
	ClockSkew uint32
}

// Error gives the clock skew the options ask for and the largest one.
func (e *ClockSkewError) Error() string {
	return fmt.Sprintf("twdiwverify: ClockSkew must be from 0 to %d, and is %d", MaxClockSkew, e.ClockSkew)
}

// Is reports whether target is [ErrClockSkewOutOfRange].
func (e *ClockSkewError) Is(target error) bool {
	return target == ErrClockSkewOutOfRange
}

// OutOfMemoryError is the error of a call whose buffers could not be allocated. The call
// leaves nothing behind. errors.Is finds [ErrOutOfMemory] in it.
type OutOfMemoryError struct {
	// Size is the size of the buffer that could not be allocated, in bytes.
	Size uint64
}

// Error gives the size of the buffer that could not be allocated.
func (e *OutOfMemoryError) Error() string {
	return fmt.Sprintf(
		"twdiwverify: no memory for a buffer of %d bytes, which is what the library asks for",
		e.Size)
}

// Is reports whether target is [ErrOutOfMemory].
func (e *OutOfMemoryError) Is(target error) bool {
	return target == ErrOutOfMemory
}

// InternalError is the error of a call in which the C library did what it never does: its
// one-time initialization failed, a call wrote no document, or the document is not one the
// library writes. errors.Is finds [ErrInternal] in it.
//
// This is a defect of the library or of the package to report, not a fault of the texts or
// the options of the call. It is an error and not a panic so that a service is not stopped by
// it. The call verified nothing, and the error carries nothing from the input. A failed
// initialization is kept: every later call gives the same error.
type InternalError struct {
	// Code is the result code the library gave at the step that went wrong. It is the code
	// of success, 0, when the library reported success and what it wrote could not be used.
	Code int32
}

// Error says that the defect is not caused by the input, and gives the result code.
func (e *InternalError) Error() string {
	return fmt.Sprintf(
		"twdiwverify: the library or the binding has a defect, which is not caused by the input; result code %d",
		e.Code)
}

// Is reports whether target is [ErrInternal].
func (e *InternalError) Is(target error) bool {
	return target == ErrInternal
}
