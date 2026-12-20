// \file options.go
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

import "time"

// DefaultMaxInputLength is the largest number of bytes a text handed to a call may have when
// the options set no MaxInputLength: 1 MiB, which is far more than a wallet credential, a
// presentation or a status list takes.
const DefaultMaxInputLength = 1048576

// LargestMaxInputLength is the largest value MaxInputLength takes: 4 MiB. The heaviest call,
// a presentation of that length, then asks for about 572 MiB of buffers on a 64 bit platform
// for the time it runs.
const LargestMaxInputLength = 4194304

// MaxClockSkew is the largest value ClockSkew takes: 86400 seconds, which is one day. A larger
// clock skew would keep expired credentials, presentations and status lists in use.
const MaxClockSkew = 86400

// At gives the current time of a call as the options take it: a pointer to a number of
// seconds since the Unix epoch.
//
// The options hold the time as a pointer so that every time can be told from no time, the
// time 0 included.
func At(seconds int64) *int64 {
	return &seconds
}

// AtTime gives the current time of a call as the options take it, from a time of package
// time: its whole seconds since the Unix epoch, as [time.Time.Unix] gives them.
//
// The fraction of a second is dropped, which rounds down, also for a time before 1970. The
// seconds are the full 64 bit number: a time before 1970 gives a negative number, which the
// library refuses, and a time after 2038 is not cut off at 32 bits.
func AtTime(moment time.Time) *int64 {
	return At(moment.Unix())
}

// CredentialOptions holds the time, the clock skew and the input limit [VerifyCredential]
// takes.
//
// The zero value is what a call applies when nothing is set: the clock of the platform, no
// clock skew and an input limit of [DefaultMaxInputLength]. A nil pointer to the options
// means the same.
type CredentialOptions struct {
	// Now is the current time, in seconds since the Unix epoch, see [At] and [AtTime]. It
	// reaches the library unchanged, as the full 64 bit number it is. A negative time is handed
	// to the library, which refuses it. The clock of the platform is read only when Now is nil.
	Now *int64
	// ClockSkew is the number of seconds the clock that gives the time may differ from the
	// clock of the issuer, up to [MaxClockSkew]. Zero is what the wallet verifier applies.
	ClockSkew uint32
	// MaxInputLength is the largest number of bytes the text may have, up to
	// [LargestMaxInputLength]. Zero means [DefaultMaxInputLength]. A longer text is refused
	// with an error before anything is allocated for it.
	MaxInputLength int
}

// PresentationOptions holds what a presentation is checked against, with the time, the clock
// skew and the input limit [VerifyPresentation] takes.
//
// The audience and the nonce are compared byte for byte, with no normalization.
//
// The zero value names no audience and no nonce and skips neither check, so a call with it,
// or with a nil pointer to the options, is misuse: the audience and the nonce have to be set,
// or their checks skipped.
type PresentationOptions struct {
	// Audience is the audience the presentation must be made for: the client_id of the
	// request the verifier sent to the wallet. Nil means none is set. A slice that is empty
	// and not nil is an empty audience, which reaches the library and is refused by it.
	Audience []byte
	// Nonce is the nonce the presentation must carry: the nonce of that request, which has
	// to be new for every request. Nil means none is set. A slice that is empty and not nil
	// is an empty nonce, which reaches the library and is refused by it.
	Nonce []byte
	// SkipAudienceCheck accepts a presentation made for any audience. Without the check a
	// presentation made for one verifier is accepted by another, so setting it has to be a
	// deliberate choice.
	SkipAudienceCheck bool
	// SkipNonceCheck accepts a presentation with any nonce. Without the check a presentation
	// that was seen once is accepted again until it expires, so setting it has to be a
	// deliberate choice.
	SkipNonceCheck bool
	// Now is the current time, in seconds since the Unix epoch, see [CredentialOptions].
	Now *int64
	// ClockSkew is the number of seconds the clock that gives the time may differ from the
	// clock of the wallet and of the issuers, up to [MaxClockSkew].
	ClockSkew uint32
	// MaxInputLength is the largest number of bytes each text may have, up to
	// [LargestMaxInputLength]: the presentation, the audience and the nonce. Zero means
	// [DefaultMaxInputLength].
	MaxInputLength int
}

// StatusListOptions holds the key id, the time, the clock skew and the input limit
// [CheckStatusList] takes.
//
// The zero value is what a call applies when nothing is set: the key id the status list
// names, the clock of the platform, no clock skew and an input limit of
// [DefaultMaxInputLength]. A nil pointer to the options means the same.
type StatusListOptions struct {
	// KeyID is the key id of the key in a key set. Nil means none is set, and the key id the
	// status list names is used. It must be nil when the key is one JSON Web Key. A slice
	// that is empty and not nil is an empty key id, which reaches the library as given.
	KeyID []byte
	// Now is the current time, in seconds since the Unix epoch, see [CredentialOptions].
	Now *int64
	// ClockSkew is the number of seconds the clock that gives the time may differ from the
	// clock of the issuer, up to [MaxClockSkew].
	ClockSkew uint32
	// MaxInputLength is the largest number of bytes each text may have, up to
	// [LargestMaxInputLength]: the status list, the key, the key id and the members of the
	// status entry. Zero means [DefaultMaxInputLength].
	MaxInputLength int
}
