// \file threads.rs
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

//! Tests that the functions give correct results when many threads call them at once.

mod common;

use std::sync::Barrier;
use std::thread;
use std::time::Instant;

use common::{read_bytes, read_cases, run_case};

/// Number of threads that call the library at the same time.
const THREADS: usize = 16;

/// Number of times each thread runs every case of the shared test data.
const ROUNDS: usize = 6;

/// Every thread runs every case, each starting at another one so that the operations are
/// mixed, and every document is compared with the expected one.
#[test]
fn gives_the_expected_document_of_every_case_from_many_threads_at_once() {
    let cases: Vec<_> = read_cases()
        .into_iter()
        .map(|case| {
            let expected = read_bytes(&case.expected);

            (case, expected)
        })
        .collect();
    let barrier = Barrier::new(THREADS);
    let started = Instant::now();
    let counts: Vec<(usize, Vec<String>)> = thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|index| {
                let cases = &cases;
                let barrier = &barrier;

                scope.spawn(move || {
                    let start = index * cases.len() / THREADS;
                    let mut calls = 0;
                    let mut wrong = Vec::new();

                    barrier.wait();

                    for _ in 0..ROUNDS {
                        for (case, expected) in cases[start..].iter().chain(&cases[..start]) {
                            let result = run_case(case);

                            calls += 1;

                            if result.json() != expected || result.error_name() != case.result {
                                wrong.push(case.name.clone());
                            }
                        }
                    }

                    (calls, wrong)
                })
            })
            .collect();

        workers
            .into_iter()
            .map(|worker| worker.join().expect("A thread panicked."))
            .collect()
    });
    let elapsed = started.elapsed();
    let calls: usize = counts.iter().map(|(calls, _)| calls).sum();
    let wrong: Vec<&String> = counts.iter().flat_map(|(_, wrong)| wrong).collect();
    let status_list_calls = THREADS
        * ROUNDS
        * cases
            .iter()
            .filter(|(case, _)| case.operation == "status_list")
            .count();

    assert_eq!(wrong, Vec::<&String>::new());
    assert_eq!(calls, THREADS * ROUNDS * cases.len());
    println!(
        "threads: {THREADS} threads made {calls} calls in {:.2} seconds, {status_list_calls} of them \
         status list checks, with {} wrong documents",
        elapsed.as_secs_f64(),
        wrong.len()
    );
}
