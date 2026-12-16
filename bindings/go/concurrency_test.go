// \file concurrency_test.go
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
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

// workers is the number of goroutines that call the library at the same time.
const workers = 16

// rounds is the number of times each goroutine runs every case of the shared test data.
const rounds = 6

// firstUseVariable is the environment variable that tells the test of the first use that it
// runs in a program of its own.
const firstUseVariable = "TWDIW_VERIFY_FIRST_USE"

// TestGivesTheExpectedDocumentOfEveryCaseFromManyGoroutines runs every case from many
// goroutines at the same moment, each starting at another case so that the operations are
// mixed and each alternating between slices and strings, and compares every document. The
// goroutines also print and read one result they share.
func TestGivesTheExpectedDocumentOfEveryCaseFromManyGoroutines(t *testing.T) {
	cases := readCases(t)
	expected := make([][]byte, len(cases))

	for index := range cases {
		expected[index] = readFile(t, cases[index].Expected)
	}

	shared := verifySample(t)
	start := make(chan struct{})
	calls := make([]int, workers)
	statusListChecks := make([]int, workers)

	var waiting sync.WaitGroup

	for worker := 0; worker < workers; worker++ {
		waiting.Add(1)

		go func(worker int) {
			defer waiting.Done()

			first := worker * len(cases) / workers

			<-start

			for round := 0; round < rounds; round++ {
				for step := range cases {
					index := (first + step) % len(cases)
					c := &cases[index]
					result, err := runCase(t, c, (worker+round+step)%2 == 0)

					if err != nil || !bytes.Equal(result.json, expected[index]) || result.errorName != c.Result {
						t.Errorf("%s gave %s, %v from the goroutine %d", c.Name, result.json, err, worker)
					}

					calls[worker]++

					if c.Operation == "status_list" {
						statusListChecks[worker]++
					}
				}

				if printed := fmt.Sprintf("%v %d", shared, len(shared.Credential().Claims)); !strings.HasSuffix(printed, " 3") {
					t.Errorf("the shared result prints as %s", printed)
				}
			}
		}(worker)
	}

	close(start)
	waiting.Wait()

	total, checks := 0, 0

	for worker := 0; worker < workers; worker++ {
		total += calls[worker]
		checks += statusListChecks[worker]
	}

	if total != workers*rounds*len(cases) || checks == 0 {
		t.Errorf("%d calls were made, %d of them status list checks", total, checks)
	}

	t.Logf("concurrency: %d goroutines made %d calls, %d of them status list checks, and every document is the expected one",
		workers, total, checks)
}

// TestPreparesTheLibraryOnceWhenManyGoroutinesUseItFirst starts the test program again, so
// that the library was never used in it, and has many goroutines check a status list as
// their first act.
func TestPreparesTheLibraryOnceWhenManyGoroutinesUseItFirst(t *testing.T) {
	if os.Getenv(firstUseVariable) != "" {
		checkStatusListFirst(t)

		return
	}

	program, err := os.Executable()

	if err != nil {
		t.Skipf("the test program has no path: %v", err)
	}

	command := exec.Command(program, "-test.run=^TestPreparesTheLibraryOnceWhenManyGoroutinesUseItFirst$", "-test.v")
	command.Env = append(os.Environ(), firstUseVariable+"=1")
	output, err := command.CombinedOutput()

	if err != nil || !strings.Contains(string(output), "first use: ") {
		t.Errorf("the program of the first use gave %v:\n%s", err, output)
	}
}

// checkStatusListFirst has many goroutines check a status list at the same moment, in a
// program that never used the library, and compares every document.
func checkStatusListFirst(t *testing.T) {
	cases := []testCase{getCase(t, "status_list_clear"), getCase(t, "status_list_set"), getCase(t, "status_list_deflate_stream_cut_short")}
	expected := make([][]byte, len(cases))

	for index := range cases {
		expected[index] = readFile(t, cases[index].Expected)
	}

	start := make(chan struct{})

	var waiting sync.WaitGroup

	for worker := 0; worker < workers; worker++ {
		waiting.Add(1)

		go func(worker int) {
			defer waiting.Done()

			<-start

			for step := range cases {
				index := (worker + step) % len(cases)
				result, err := runCase(t, &cases[index], worker%2 == 0)

				if err != nil || !bytes.Equal(result.json, expected[index]) {
					t.Errorf("%s gave %s, %v from the goroutine %d", cases[index].Name, result.json, err, worker)
				}
			}
		}(worker)
	}

	close(start)
	waiting.Wait()

	t.Logf("first use: %d goroutines checked a status list as their first act", workers)
}
