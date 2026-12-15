// \file first_use.rs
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

//! Tests that threads whose first act is to call the library all get the right answer.
//!
//! The test is alone in its file, and so in its program, so that no other test prepares the
//! library before its threads do. The threads therefore meet at the one-time initialization:
//! one of them runs it and the others wait for it. What the test shows is that none of them is
//! left waiting and that each goes on to the right document.
//!
//! It does not show that the initialization is free of a race, and it would pass without the
//! initialization. That step builds the tables for the fixed codes of the inflater, and the
//! status lists of the shared test data are compressed with dynamic codes, which do not read
//! those tables. That no two threads build the tables at the same time is guaranteed by
//! construction, by the `OnceLock` of the module that calls the C library, and is not covered
//! by a test.

mod common;

use std::sync::Barrier;
use std::thread;

use common::{get_case, read_bytes, run_case};

/// Number of threads that call the library at the same time.
const THREADS: usize = 16;

/// Number of status list checks each thread makes.
const CHECKS: usize = 20;

/// The threads all check a status list as the first call of the program. One of them runs the
/// initialization, the others wait for it, and every check gives the expected document.
#[test]
fn is_ready_for_threads_whose_first_act_is_to_check_a_status_list() {
    let case = get_case("status_list_clear");
    let expected = read_bytes(&case.expected);
    let barrier = Barrier::new(THREADS);
    let wrong: usize = thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();

                    (0..CHECKS)
                        .filter(|_| run_case(&case).json() != expected)
                        .count()
                })
            })
            .collect();

        workers
            .into_iter()
            .map(|worker| worker.join().expect("A thread panicked."))
            .sum()
    });

    assert_eq!(wrong, 0);
    println!(
        "first use: {THREADS} threads made {} status list checks as their first act, with {wrong} wrong \
         documents",
        THREADS * CHECKS
    );
}
