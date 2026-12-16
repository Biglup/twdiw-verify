// \file memory_linux_test.go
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
	"errors"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// warmUpRounds is the number of times every case of the shared test data runs before the
// memory is measured, so that what the program allocates once is not counted.
const warmUpRounds = 4

// memoryRounds is the number of times every case of the shared test data runs between the
// two measurements.
const memoryRounds = 200

// allowedGrowth is the number of kibibytes the resident set of the program may grow by
// between the two measurements: 64 MiB. The race detector takes about 24 MiB of that for
// itself, whatever the number of calls, and a call that keeps one of its buffers takes about
// ten times the allowance or more.
const allowedGrowth = 64 * 1024

// limitedVariable is the environment variable that tells the test of no memory that it runs
// in a program of its own, which may limit its address space.
const limitedVariable = "TWDIW_VERIFY_ADDRESS_SPACE_IS_LIMITED"

// addressSpaceMargin is the number of bytes of address space the program with a limit may
// still take: 256 MiB, which is less than the work buffer of the largest presentation.
const addressSpaceMargin = 256 << 20

// readStatus reads a number of kibibytes from a line of /proc/self/status, such as VmRSS for
// the resident set size and VmSize for the address space.
func readStatus(t *testing.T, name string) uint64 {
	t.Helper()

	content, err := os.ReadFile("/proc/self/status")

	if err != nil {
		t.Skipf("the platform does not tell the memory of the program: %v", err)
	}

	for _, line := range strings.Split(string(content), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == name+":" {
			kibibytes, err := strconv.ParseUint(fields[1], 10, 64)

			if err != nil {
				t.Fatalf("the line %q has no number", line)
			}

			return kibibytes
		}
	}

	t.Skipf("the platform does not tell %s", name)

	return 0
}

// runRounds runs every case of the shared test data and some misuse a number of times, and
// gives the number of calls made.
func runRounds(t *testing.T, cases []testCase, count int) int {
	t.Helper()

	calls := 0

	for round := 0; round < count; round++ {
		for index := range cases {
			if _, err := runCase(t, &cases[index], round%2 == 0); err != nil {
				t.Fatalf("%s gave an error: %v", cases[index].Name, err)
			}

			calls++
		}

		if _, err := VerifyCredential([]byte("ab"), &CredentialOptions{MaxInputLength: 1}); err == nil {
			t.Fatal("a text beyond the limit gave no error")
		}

		if _, err := VerifyPresentation(nil, nil); err == nil {
			t.Fatal("a presentation without options gave no error")
		}

		calls += 2
	}

	return calls
}

// measure gives the resident set size of the program after the memory Go no longer uses was
// given back to the system.
func measure(t *testing.T) uint64 {
	t.Helper()

	runtime.GC()
	debug.FreeOSMemory()

	return readStatus(t, "VmRSS")
}

// TestLeavesNoMemoryBehindAfterTensOfThousandsOfCalls checks that the resident set of the
// program does not grow with the number of calls. The measurement is coarse: it catches a
// call that keeps its buffers or its document, not a leak of a few bytes.
func TestLeavesNoMemoryBehindAfterTensOfThousandsOfCalls(t *testing.T) {
	if testing.Short() {
		t.Skip("tens of thousands of calls take a while")
	}

	cases := readCases(t)

	runRounds(t, cases, warmUpRounds)

	before := measure(t)
	calls := runRounds(t, cases, memoryRounds)
	after := measure(t)

	if calls < 25000 {
		t.Errorf("only %d calls were made", calls)
	}

	growth := int64(after) - int64(before)

	if growth > allowedGrowth {
		t.Errorf("the resident set grew by %d KiB over %d calls", growth, calls)
	}

	t.Logf("memory: %d calls, the resident set went from %d KiB to %d KiB", calls, before, after)
}

// TestReportsNoMemoryAsAnErrorAndWorksAfterwards starts the test program again and has it
// limit its own address space, so that the buffers of the largest presentation cannot be
// allocated: the call must give the error of no memory, and the library must work afterwards.
func TestReportsNoMemoryAsAnErrorAndWorksAfterwards(t *testing.T) {
	if os.Getenv(limitedVariable) != "" {
		runOutOfMemory(t)

		return
	}

	program, err := os.Executable()

	if err != nil {
		t.Skipf("the test program has no path: %v", err)
	}

	command := exec.Command(program, "-test.run=^TestReportsNoMemoryAsAnErrorAndWorksAfterwards$", "-test.v")
	command.Env = append(os.Environ(), limitedVariable+"=1")
	output, err := command.CombinedOutput()

	if err != nil || !strings.Contains(string(output), "no memory: ") {
		t.Errorf("the program with limited address space gave %v:\n%s", err, output)
	}
}

// runOutOfMemory limits the address space of the program to little more than it has, asks
// for the largest presentation and requires the error of no memory, then verifies a
// credential.
func runOutOfMemory(t *testing.T) {
	largest := bytes.Repeat([]byte("a"), LargestMaxInputLength)
	credential := readFile(t, "inputs/credential.txt")
	options := &PresentationOptions{SkipAudienceCheck: true, SkipNonceCheck: true, Now: At(sampleNow), MaxInputLength: LargestMaxInputLength}

	if result, err := VerifyPresentation(largest, options); err != nil || result.Valid() {
		t.Fatalf("without a limit the largest presentation gave %v, %v", result, err)
	}

	limit := readStatus(t, "VmSize")*1024 + addressSpaceMargin

	if err := syscall.Setrlimit(syscall.RLIMIT_AS, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
		t.Skipf("the address space cannot be limited: %v", err)
	}

	for attempt := 0; attempt < 3; attempt++ {
		var outOfMemory *OutOfMemoryError

		result, err := VerifyPresentation(largest, options)

		if result != nil || !errors.Is(err, ErrOutOfMemory) || !errors.As(err, &outOfMemory) || outOfMemory.Size <= addressSpaceMargin {
			t.Fatalf("with a limit the largest presentation gave %v, %v", result, err)
		}

		verified, err := VerifyCredential(credential, &CredentialOptions{Now: At(sampleNow)})

		if err != nil || !verified.Valid() || len(verified.Credential().Claims) != 3 {
			t.Fatalf("after a call without memory a credential gave %v, %v", verified, err)
		}
	}

	t.Logf("no memory: the largest presentation gave the error of no memory 3 times with the address space limited to %d MiB", limit>>20)
}
