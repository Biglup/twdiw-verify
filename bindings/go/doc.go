// \file doc.go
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

// Package twdiwverify is the Go binding of twdiw-verify, the C library for verifying Taiwan
// Digital Identity Wallet (數位憑證皮夾) credentials.
//
// The package carries the C library compiled in through cgo, so a credential that is accepted
// from C is accepted here, and one that is refused is refused with the same result code. It is
// unofficial: not affiliated with or endorsed by the Ministry of Digital Affairs.
//
//   - [VerifyCredential] verifies a credential.
//   - [VerifyPresentation] verifies a presentation and every credential it carries.
//   - [CheckStatusList] verifies a status list the caller downloaded and reads the bit of one
//     status entry in it.
//
// Nothing is downloaded: status lists and keys are fetched by the caller, and trust in an
// issuer or in a key stays with the caller.
//
// The import path ends in go, which is the folder of the binding in the repository, so the
// package is imported under its own name:
//
//	import twdiwverify "github.com/Biglup/twdiw-verify/bindings/go"
//
// # Results and errors
//
// A check that fails is a result, never an error. A result is read through its methods: Valid,
// ErrorName, ErrorCode, Message, and JSON and JSONText, the JSON document exactly as the C
// library wrote it.
// A result has no Error method, so it is not an error of Go.
// What was verified is reached through [CredentialResult.Credential] and
// [PresentationResult.Presentation], which give nil whenever the result is not valid.
// [StatusListResult.Set] is true on every failure, so a caller that reads it alone fails
// closed.
//
// An error means the call was misused or there was no memory for its buffers:
// [ErrInputTooLong], [ErrMaxInputLengthOutOfRange], [ErrClockSkewOutOfRange],
// [ErrMissingAudience], [ErrMissingNonce] and [ErrOutOfMemory], each of which errors.Is finds.
// One error is apart from those: [ErrInternal], with the type [*InternalError], reports a
// defect of the C library or of the package, which no input is meant to cause. It is an error
// and not a panic, and it carries nothing from the input. The package never panics because of
// something the C library returned.
//
// # Logging
//
// A result is safe to print, to log and to encode. The verbs of fmt, the handlers of log/slog
// and encoding/json write its type, validity, error name and error code, and never the
// document, a claim, an identifier or a key. That holds however the result is reached: as a
// value or through a pointer, in an exported or an unexported field of another struct, in a
// slice, a map or an interface. The result has no field that holds what it discloses, see
// [CredentialResult].
//
// What a result hands out is not safe to log. [Credential], [Presentation], [Claim] and
// [StatusEntry] are plain data, and printing, logging or encoding one of them, or what JSON
// and JSONText give, writes everything in it.
//
// # Time and text
//
// The time is an int64 of seconds since the Unix epoch and reaches the library unchanged. The
// options hold it as a pointer, which [At] makes from seconds and [AtTime] from a time.Time, so
// that the time 0 is not taken for no time.
// The clock of the platform is read only when the options set no time.
//
// Every text is taken as a []byte, and the functions whose name ends in String take a string.
// Both reach the library as the bytes they are: nothing is decoded, normalized or repaired.
// The library reads a copy of a []byte, so a write to the slice while a call runs does not
// change what is verified, and the bytes of a string themselves, which do not change. A
// string of Go is a sequence of bytes that need not be UTF-8, so there is no string for the
// package to refuse, and bytes that are not UTF-8 are for the library to refuse, with a
// result.
//
// Each text may have up to [DefaultMaxInputLength] bytes unless the options set another
// limit, up to [LargestMaxInputLength].
//
// # Concurrency
//
// Every function can be called from several goroutines at the same time. The one step of the
// C library that must come first is taken once, before the first call that verifies or
// checks, whichever goroutine makes it. Each call has its own buffers, and the library keeps
// no other state. Options are only read by a call, and a result is not changed after it is
// returned, so both can be shared between goroutines that do not change them.
package twdiwverify
