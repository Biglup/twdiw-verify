// \file memory.rs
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

//! Tests that repeated calls leave no memory behind and that running out of memory is an
//! error.

mod common;

use std::env;
use std::fs;
#[cfg(target_os = "linux")]
use std::process::Command;

use common::{read_cases, read_text, run_case, NOW};
use twdiw_verify::{
    verify_credential, verify_presentation, CredentialOptions, Error, PresentationOptions,
    LARGEST_MAX_INPUT_LENGTH,
};

/// Number of times every case of the shared test data runs before the memory is measured, so
/// that what the program allocates once is not counted.
const WARM_UP_ROUNDS: usize = 4;

/// Number of times every case of the shared test data runs between the two measurements.
const ROUNDS: usize = 40;

/// Number of kibibytes the resident set of the program may grow by between the two
/// measurements: 2 MiB.
const ALLOWED_GROWTH: u64 = 2048;

/// The address space the program that must run out of memory limits itself to, in kibibytes:
/// 512 MiB, which is less than the buffers of the largest presentation.
#[cfg(target_os = "linux")]
const ADDRESS_SPACE_LIMIT: u64 = 512 * 1024;

/// The name of the test that runs in a program with limited address space.
#[cfg(target_os = "linux")]
const LIMITED_TEST: &str = "reports_no_memory_as_an_error_in_a_program_with_limited_address_space";

/// The environment variable that tells the limited test it runs in such a program.
const LIMITED_VARIABLE: &str = "TWDIW_VERIFY_ADDRESS_SPACE_IS_LIMITED";

/// Reads the resident set size of the program in kibibytes, where the platform tells it: on
/// Linux, from the `VmRSS` line of `/proc/self/status`.
fn read_resident_set_size() -> Option<u64> {
    fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Runs every case of the shared test data and some misuse a number of times, and gives the
/// number of calls made.
fn run_rounds(rounds: usize) -> usize {
    let cases = read_cases();
    let mut calls = 0;

    for _ in 0..rounds {
        for case in &cases {
            run_case(case);
            calls += 1;
        }

        assert!(verify_credential("ab", &CredentialOptions::new().max_input_length(1)).is_err());
        assert!(verify_presentation("", &PresentationOptions::new()).is_err());
        calls += 2;
    }

    calls
}

/// The resident set of the program does not grow with the number of calls. The measurement is
/// coarse: it catches a call that keeps its buffers or its result, not a leak of a few bytes.
#[test]
fn leaves_no_memory_behind_after_thousands_of_calls() {
    run_rounds(WARM_UP_ROUNDS);

    let before = read_resident_set_size();
    let calls = run_rounds(ROUNDS);
    let after = read_resident_set_size();

    assert!(calls >= 5000);

    match (before, after) {
        (Some(before), Some(after)) => {
            let growth = after.saturating_sub(before);

            assert!(
                growth <= ALLOWED_GROWTH,
                "The resident set grew by {growth} KiB over {calls} calls."
            );
            println!("memory: {calls} calls, the resident set grew by {growth} KiB");
        }
        _ => println!("memory: {calls} calls, the platform does not tell the resident set size"),
    }
}

/// A call whose buffers cannot be allocated gives an error and leaves a working library. The
/// test starts itself again in a program whose address space is limited, which needs a POSIX
/// shell and a platform that enforces the limit, so it runs on Linux only.
#[test]
#[cfg(target_os = "linux")]
fn reports_no_memory_as_an_error_and_works_afterwards() {
    let program = env::current_exe().expect("The test program has a path.");
    let command = format!(
        "ulimit -v {ADDRESS_SPACE_LIMIT} && exec \"$0\" --exact {LIMITED_TEST} --ignored --test-threads=1"
    );
    let finished = Command::new("sh")
        .arg("-c")
        .arg(command)
        .arg(program)
        .env(LIMITED_VARIABLE, "1")
        .output()
        .expect("The shell runs.");
    let output = String::from_utf8_lossy(&finished.stdout);

    assert!(
        finished.status.success() && output.contains("1 passed"),
        "{output}{}",
        String::from_utf8_lossy(&finished.stderr)
    );
}

/// The part of the test above that runs with limited address space. On its own it is skipped:
/// without the limit the buffers of the largest presentation can be allocated.
#[test]
#[ignore = "runs in the program that reports_no_memory_as_an_error_and_works_afterwards starts"]
fn reports_no_memory_as_an_error_in_a_program_with_limited_address_space() {
    assert!(
        env::var_os(LIMITED_VARIABLE).is_some(),
        "The address space is not limited."
    );

    let largest = vec![b'a'; LARGEST_MAX_INPUT_LENGTH];
    let options = PresentationOptions::new()
        .skip_audience_check(true)
        .skip_nonce_check(true)
        .now(NOW)
        .max_input_length(LARGEST_MAX_INPUT_LENGTH);
    let credential = read_text("inputs/credential.txt");

    for _ in 0..3 {
        assert!(matches!(
            verify_presentation(&largest, &options),
            Err(Error::OutOfMemory { size }) if size > 512 * 1024 * 1024
        ));
        assert!(
            verify_credential(&credential, &CredentialOptions::new().now(NOW))
                .expect("A credential needs little memory.")
                .valid()
        );
    }
}
