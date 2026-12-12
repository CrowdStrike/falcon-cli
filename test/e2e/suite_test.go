// Copyright (c) 2026 CrowdStrike, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

// Package e2e_test runs the built falcon binary against a live Falcon tenant.
//
// The suite builds the binary once and runs each command as a user would, in
// an empty HOME so no local config file can change the result. Specs check
// the exit status, that stdout parses, and that results agree with the flags.
// They don't check data values, because tenant data changes.
//
// Settings, all from the environment:
//
//	FALCON_CLIENT_ID, FALCON_CLIENT_SECRET  required; the suite fails without them
//	FALCON_CLOUD or FALCON_BASE_URL         optional; autodiscover by default
//	FALCON_MEMBER_CID                       optional; for a Flight Control child
//	FALCON_E2E_STRICT=1                     a missing scope, feature or test data
//	                                        fails the spec instead of skipping it
//	FALCON_E2E_WRITE=<CID>                  run the write specs, but only when the
//	                                        API client belongs to this CID
//
// Write specs only change objects that they create and can delete. Commands
// that change an existing object or can't be undone (alerts update, hosts
// contain, rtr run, maintenance-token get, users create) have no live write
// spec; unit tests in pkg/cmd check what they send.
package e2e_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/gexec"
)

// e2ePrefix starts the name of everything the write specs create, so
// `make e2e-sweep` can find what an interrupted run left behind.
const e2ePrefix = "falcon-cli-e2e-"

var (
	// binPath is the falcon binary that the suite built.
	binPath string
	// strict makes a missing scope, feature or test data fail the spec.
	strict bool
)

func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	suiteConfig, reporterConfig := GinkgoConfiguration()
	// Each command makes a few API calls. A few slow pages must not time out
	// the run, but a hung tenant must.
	suiteConfig.Timeout = 20 * time.Minute
	RunSpecs(t, "falcon e2e", suiteConfig, reporterConfig)
}

var _ = SynchronizedBeforeSuite(func(SpecContext) []byte {
	// The suite exists to run against a tenant. A run without credentials
	// tests nothing, so it must not report a pass.
	Expect(os.Getenv("FALCON_CLIENT_ID")).NotTo(BeEmpty(), "set FALCON_CLIENT_ID and FALCON_CLIENT_SECRET to run the e2e suite")
	Expect(os.Getenv("FALCON_CLIENT_SECRET")).NotTo(BeEmpty(), "set FALCON_CLIENT_ID and FALCON_CLIENT_SECRET to run the e2e suite")

	path, err := gexec.Build("github.com/crowdstrike/falcon-cli/cmd/falcon")
	Expect(err).NotTo(HaveOccurred(), "could not build the falcon binary")
	return []byte(path)
}, func(_ SpecContext, path []byte) {
	binPath = string(path)
	strict = os.Getenv("FALCON_E2E_STRICT") == "1"
	if guard := os.Getenv("FALCON_E2E_WRITE"); guard != "" {
		checkWriteGuard(guard)
	}
}, NodeTimeout(5*time.Minute))

var _ = SynchronizedAfterSuite(func() {}, func() {
	gexec.CleanupBuildArtifacts()
})

// testHome makes an empty HOME for one command, so that no
// ~/.falcon/config.yaml on the machine can change the result.
func testHome() string {
	home := GinkgoT().TempDir()
	Expect(os.MkdirAll(filepath.Join(home, ".falcon"), 0o700)).To(Succeed())
	return home
}
