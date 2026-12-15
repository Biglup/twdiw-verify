// \file ffi.rs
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

//! The functions of `twdiw/simple/simple.h`, which are the only ones a binding calls.
//!
//! This module holds all the unsafe code of the crate. What it hands to the rest of the crate
//! is safe, and safe on its own: functions that take slices, allocate the two buffers of a call
//! with the sizes the library asks for, and give back the document the library wrote. No
//! function here asks anything of its caller.
//!
//! The library has one step that must come before any other in a program with threads,
//! `twdiw_simple_initialize`, which builds the tables of its inflater and must not run at the
//! same time as itself or as a status list check. The module takes that step itself: every
//! function that verifies or checks runs it through [`INITIALIZED`] before it calls the
//! library, so the step is taken once, by one thread, and every other thread waits for it.

use std::ffi::{c_char, CStr};
use std::ptr;
use std::sync::OnceLock;

use crate::error::Error;

/// The result code of a call that succeeded, which the library names `TWDIW_SUCCESS`.
pub(crate) const SUCCESS: i32 = 0;

/// The flag that accepts a presentation made for any audience, which the library names
/// `TWDIW_SIMPLE_SKIP_AUDIENCE_CHECK`.
pub(crate) const SKIP_AUDIENCE_CHECK: u32 = 1;

/// The flag that accepts a presentation with any nonce, which the library names
/// `TWDIW_SIMPLE_SKIP_NONCE_CHECK`.
pub(crate) const SKIP_NONCE_CHECK: u32 = 2;

/// The result code of the one-time initialization of the library, once it has run.
///
/// `OnceLock` lets one thread run the initialization and makes every other thread wait until
/// it is done. The code is kept, so a failure is reported by every later call as well.
static INITIALIZED: OnceLock<i32> = OnceLock::new();

unsafe extern "C" {
    fn twdiw_simple_initialize() -> i32;

    safe fn twdiw_simple_get_version() -> *const c_char;

    safe fn twdiw_simple_credential_get_work_size(length: usize) -> usize;

    safe fn twdiw_simple_credential_get_json_size(length: usize) -> usize;

    fn twdiw_simple_credential_verify(
        text: *const c_char,
        length: usize,
        now: i64,
        clock_skew: u32,
        work: *mut u8,
        work_size: usize,
        json: *mut c_char,
        json_size: usize,
        json_length: *mut usize,
    ) -> i32;

    safe fn twdiw_simple_presentation_get_work_size(length: usize) -> usize;

    safe fn twdiw_simple_presentation_get_json_size(length: usize) -> usize;

    fn twdiw_simple_presentation_verify(
        text: *const c_char,
        length: usize,
        audience: *const c_char,
        audience_length: usize,
        nonce: *const c_char,
        nonce_length: usize,
        flags: u32,
        now: i64,
        clock_skew: u32,
        work: *mut u8,
        work_size: usize,
        json: *mut c_char,
        json_size: usize,
        json_length: *mut usize,
    ) -> i32;

    safe fn twdiw_simple_status_list_get_work_size(list_length: usize, key_length: usize) -> usize;

    safe fn twdiw_simple_status_list_get_json_size() -> usize;

    fn twdiw_simple_status_list_check(
        list: *const c_char,
        list_length: usize,
        key: *const c_char,
        key_length: usize,
        key_id: *const c_char,
        key_id_length: usize,
        status_list: *const c_char,
        status_list_length: usize,
        status_index: *const c_char,
        status_index_length: usize,
        status_purpose: *const c_char,
        status_purpose_length: usize,
        now: i64,
        clock_skew: u32,
        work: *mut u8,
        work_size: usize,
        json: *mut c_char,
        json_size: usize,
        json_length: *mut usize,
    ) -> i32;
}

/// The two buffers of a call as the library takes them: the work buffer and its size, the
/// buffer of the document and its size, and the number that receives the length of the
/// document.
struct Buffers {
    work: *mut u8,
    work_size: usize,
    json: *mut c_char,
    json_size: usize,
    json_length: *mut usize,
}

/// The document a call of the library wrote, and the result code the call gave.
#[derive(Debug)]
pub(crate) struct Document {
    /// The result code of the call, which is also the one the document holds.
    pub(crate) code: i32,
    /// The document, as the bytes the library wrote.
    pub(crate) json: Vec<u8>,
}

/// What a presentation is verified against.
pub(crate) struct PresentationArguments<'a> {
    /// The presentation JWT.
    pub(crate) text: &'a [u8],
    /// The expected audience, or `None` for a null pointer.
    pub(crate) audience: Option<&'a [u8]>,
    /// The expected nonce, or `None` for a null pointer.
    pub(crate) nonce: Option<&'a [u8]>,
    /// The flags that skip a check, added together.
    pub(crate) flags: u32,
    /// The current time in seconds since the Unix epoch.
    pub(crate) now: i64,
    /// The clock skew in seconds.
    pub(crate) clock_skew: u32,
}

/// A status list, the key it must be signed with and the status entry to look up in it.
pub(crate) struct StatusListArguments<'a> {
    /// The status list as it was downloaded.
    pub(crate) list: &'a [u8],
    /// The JSON text of one key or of a key set.
    pub(crate) key: &'a [u8],
    /// The key id of the key in a key set, or `None` for a null pointer.
    pub(crate) key_id: Option<&'a [u8]>,
    /// The address of the list, from the status entry.
    pub(crate) status_list: &'a [u8],
    /// The index of the status entry.
    pub(crate) status_index: &'a [u8],
    /// The purpose of the status entry.
    pub(crate) status_purpose: &'a [u8],
    /// The current time in seconds since the Unix epoch.
    pub(crate) now: i64,
    /// The clock skew in seconds.
    pub(crate) clock_skew: u32,
}

/// Gives the pointer the library takes for a text: to its first byte, or null for no text.
fn pointer(text: Option<&[u8]>) -> *const c_char {
    text.map_or(ptr::null(), |bytes| bytes.as_ptr().cast())
}

/// Gives the length the library takes for a text: its number of bytes, or 0 for no text.
fn length(text: Option<&[u8]>) -> usize {
    text.map_or(0, <[u8]>::len)
}

/// Allocates a buffer without clearing it.
///
/// The library does not need its buffers to be initialized, and clearing them would cost a pass
/// over memory that is many times the text.
fn allocate(size: usize) -> Result<Vec<u8>, Error> {
    let mut buffer = Vec::new();

    buffer
        .try_reserve_exact(size)
        .map_err(|_| Error::OutOfMemory { size })?;

    Ok(buffer)
}

/// Runs the one-time initialization unless `initialized` holds its result code already, and
/// reports a code other than success as a defect, on this call and on every later one.
fn initialize_once(
    initialized: &OnceLock<i32>,
    initialize: impl FnOnce() -> i32,
) -> Result<(), Error> {
    match *initialized.get_or_init(initialize) {
        SUCCESS => Ok(()),
        code => Err(Error::Internal { code }),
    }
}

/// Prepares the library before a call, once for the program.
///
/// A failure means the inflater of the library does not work on the platform. It is kept and
/// given again by every later call, and the library is then never asked anything.
fn prepare() -> Result<(), Error> {
    initialize_once(&INITIALIZED, || {
        // SAFETY: The function takes no argument and builds static tables. It must not run at
        // the same time as itself or as a status list check. `OnceLock` runs this closure at
        // most once and blocks every other thread that asks for the result until it is stored,
        // and no function of this module reaches the library before it has that result.
        unsafe { twdiw_simple_initialize() }
    })
}

/// Allocates the two buffers of a call, runs the call and reads the document.
///
/// The buffers have the sizes the library asks for and are released when the function ends.
/// A size the platform cannot represent, which the library gives as the largest `usize`,
/// cannot be allocated and is reported as no memory.
///
/// The library always writes a document into buffers of these sizes. A call that wrote none,
/// or that gives a length beyond the buffer, is reported as a defect with its result code, and
/// nothing is read from the buffer.
///
/// # Safety
///
/// `call` must store through `json_length` no more than the number of bytes it wrote at the
/// start of the buffer of the document, as the functions of the library do, or leave it alone.
unsafe fn read_document(
    work_size: usize,
    json_size: usize,
    call: impl FnOnce(Buffers) -> i32,
) -> Result<Document, Error> {
    let mut work = allocate(work_size)?;
    let mut json = allocate(json_size)?;
    let mut json_length = 0;
    let code = call(Buffers {
        work: work.as_mut_ptr(),
        work_size,
        json: json.as_mut_ptr().cast(),
        json_size,
        json_length: &mut json_length,
    });

    if json_length == 0 || json_length >= json_size {
        return Err(Error::Internal { code });
    }

    // SAFETY: The caller promises that `call` wrote `json_length` bytes at the start of the
    // buffer, so they are initialized, and the check above keeps the length within the
    // `json_size` bytes that were allocated.
    unsafe { json.set_len(json_length) };

    let mut document = allocate(json_length)?;

    document.extend_from_slice(&json);

    Ok(Document {
        code,
        json: document,
    })
}

/// Gets the version of the library. It needs no initialization.
///
/// # Panics
///
/// Panics when the version is not UTF-8. The version is a constant compiled into the library,
/// so this cannot depend on what a caller hands in.
pub(crate) fn version() -> &'static str {
    // SAFETY: The library returns a pointer to a null terminated string that is statically
    // allocated, so it is valid and unchanged for as long as the program runs.
    let version = unsafe { CStr::from_ptr(twdiw_simple_get_version()) };

    version
        .to_str()
        .expect("The library gave a version that is not UTF-8.")
}

/// Verifies a credential and gives the document the library wrote.
pub(crate) fn credential_verify(text: &[u8], now: i64, clock_skew: u32) -> Result<Document, Error> {
    prepare()?;

    // SAFETY: `text` is a slice, so its pointer is valid for reads of its length, which is all
    // the library reads of it. The work buffer and the buffer of the document are valid for
    // writes of the sizes given, belong to this call alone and do not overlap the text, and
    // `json_length` points to a live `usize`, where the library stores the length of the
    // document it wrote. The library keeps none of the pointers after it returns.
    unsafe {
        read_document(
            twdiw_simple_credential_get_work_size(text.len()),
            twdiw_simple_credential_get_json_size(text.len()),
            |buffers| {
                twdiw_simple_credential_verify(
                    text.as_ptr().cast(),
                    text.len(),
                    now,
                    clock_skew,
                    buffers.work,
                    buffers.work_size,
                    buffers.json,
                    buffers.json_size,
                    buffers.json_length,
                )
            },
        )
    }
}

/// Verifies a presentation and gives the document the library wrote.
pub(crate) fn presentation_verify(
    arguments: &PresentationArguments<'_>,
) -> Result<Document, Error> {
    let text = arguments.text;

    prepare()?;

    // SAFETY: Every text is a slice, so its pointer is valid for reads of its length, which is
    // all the library reads of it, or is null with a length of 0, which the library takes for no
    // text. The work buffer and the buffer of the document are valid for writes of the sizes
    // given, belong to this call alone and do not overlap the texts, and `json_length` points to
    // a live `usize`, where the library stores the length of the document it wrote. The library
    // keeps none of the pointers after it returns.
    unsafe {
        read_document(
            twdiw_simple_presentation_get_work_size(text.len()),
            twdiw_simple_presentation_get_json_size(text.len()),
            |buffers| {
                twdiw_simple_presentation_verify(
                    text.as_ptr().cast(),
                    text.len(),
                    pointer(arguments.audience),
                    length(arguments.audience),
                    pointer(arguments.nonce),
                    length(arguments.nonce),
                    arguments.flags,
                    arguments.now,
                    arguments.clock_skew,
                    buffers.work,
                    buffers.work_size,
                    buffers.json,
                    buffers.json_size,
                    buffers.json_length,
                )
            },
        )
    }
}

/// Checks a status entry against a status list and gives the document the library wrote.
pub(crate) fn status_list_check(arguments: &StatusListArguments<'_>) -> Result<Document, Error> {
    let list = arguments.list;
    let key = arguments.key;

    prepare()?;

    // SAFETY: Every text is a slice, so its pointer is valid for reads of its length, which is
    // all the library reads of it, or is null with a length of 0, which the library takes for no
    // key id. The work buffer and the buffer of the document are valid for writes of the sizes
    // given, belong to this call alone and do not overlap the texts, and `json_length` points to
    // a live `usize`, where the library stores the length of the document it wrote. The library
    // keeps none of the pointers after it returns. The tables of the inflater are built and no
    // thread is building them, because `prepare` returned success above.
    unsafe {
        read_document(
            twdiw_simple_status_list_get_work_size(list.len(), key.len()),
            twdiw_simple_status_list_get_json_size(),
            |buffers| {
                twdiw_simple_status_list_check(
                    list.as_ptr().cast(),
                    list.len(),
                    key.as_ptr().cast(),
                    key.len(),
                    pointer(arguments.key_id),
                    length(arguments.key_id),
                    arguments.status_list.as_ptr().cast(),
                    arguments.status_list.len(),
                    arguments.status_index.as_ptr().cast(),
                    arguments.status_index.len(),
                    arguments.status_purpose.as_ptr().cast(),
                    arguments.status_purpose.len(),
                    arguments.now,
                    arguments.clock_skew,
                    buffers.work,
                    buffers.work_size,
                    buffers.json,
                    buffers.json_size,
                    buffers.json_length,
                )
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// Runs `read_document` with a call that touches no buffer and gives a result code.
    fn read_nothing(work_size: usize, json_size: usize, code: i32) -> Result<Document, Error> {
        // SAFETY: The call stores no length.
        unsafe { read_document(work_size, json_size, |_| code) }
    }

    /// A size no buffer has is reported as no memory, not as a panic or an abort.
    #[test]
    fn reports_a_size_that_cannot_be_allocated_as_no_memory() {
        assert_eq!(
            allocate(usize::MAX).unwrap_err(),
            Error::OutOfMemory { size: usize::MAX }
        );
        assert_eq!(
            read_nothing(usize::MAX, 64, SUCCESS).err(),
            Some(Error::OutOfMemory { size: usize::MAX })
        );
        assert_eq!(
            read_nothing(64, usize::MAX, SUCCESS).err(),
            Some(Error::OutOfMemory { size: usize::MAX })
        );
    }

    /// The library gives the largest size for a text whose buffers cannot be represented.
    #[test]
    fn gets_the_largest_size_for_a_length_that_overflows() {
        assert_eq!(
            twdiw_simple_credential_get_work_size(usize::MAX),
            usize::MAX
        );
        assert_eq!(
            twdiw_simple_presentation_get_json_size(usize::MAX),
            usize::MAX
        );
        assert_eq!(
            twdiw_simple_status_list_get_work_size(usize::MAX, usize::MAX),
            usize::MAX
        );
    }

    /// A text that is absent reaches the library as a null pointer of length 0.
    #[test]
    fn gives_a_null_pointer_of_length_0_for_no_text() {
        assert!(pointer(None).is_null());
        assert_eq!(length(None), 0);
        assert!(!pointer(Some(b"")).is_null());
        assert_eq!(length(Some(b"ab")), 2);
    }

    /// A call that writes no document is a defect, reported with the result code of the call,
    /// also when that code says the call succeeded.
    #[test]
    fn reports_a_call_that_writes_no_document_as_a_defect() {
        assert_eq!(
            read_nothing(64, 64, 7).err(),
            Some(Error::Internal { code: 7 })
        );
        assert_eq!(
            read_nothing(64, 64, SUCCESS).err(),
            Some(Error::Internal { code: SUCCESS })
        );
    }

    /// A length beyond the buffer is never trusted.
    #[test]
    fn reports_a_length_beyond_the_buffer_as_a_defect() {
        for stored in [64, 65, usize::MAX] {
            // SAFETY: `json_length` points to the live `usize` `read_document` keeps for the
            // call, and the length stored there is beyond the buffer, so nothing is read.
            let result = unsafe {
                read_document(64, 64, |buffers| {
                    *buffers.json_length = stored;

                    SUCCESS
                })
            };

            assert_eq!(result.err(), Some(Error::Internal { code: SUCCESS }));
        }
    }

    /// A document that was written is given out with the result code of the call.
    #[test]
    fn gives_the_document_and_the_result_code_of_a_call() {
        // SAFETY: The call writes 2 bytes at the start of the buffer of the document, which has
        // 64, and stores that length through the pointer to the live `usize` of the call.
        let document = unsafe {
            read_document(64, 64, |buffers| {
                buffers.json.cast::<u8>().copy_from(b"{}".as_ptr(), 2);
                *buffers.json_length = 2;

                12
            })
        };
        let document = document.expect("The call wrote a document.");

        assert_eq!(document.code, 12);
        assert_eq!(document.json, b"{}");
    }

    /// The initialization runs once, and a failure is given again by every later call without
    /// running it again.
    #[test]
    fn keeps_a_failed_initialization_for_every_later_call() {
        let initialized = OnceLock::new();
        let runs = Cell::new(0);
        let initialize = || {
            runs.set(runs.get() + 1);

            9
        };

        for _ in 0..3 {
            assert_eq!(
                initialize_once(&initialized, initialize),
                Err(Error::Internal { code: 9 })
            );
        }

        assert_eq!(runs.get(), 1);
        assert_eq!(initialize_once(&OnceLock::new(), || SUCCESS), Ok(()));
    }

    /// The library is ready after the initialization, and stays so.
    #[test]
    fn prepares_the_library() {
        assert_eq!(prepare(), Ok(()));
        assert_eq!(prepare(), Ok(()));
        assert_eq!(INITIALIZED.get(), Some(&SUCCESS));
    }
}
