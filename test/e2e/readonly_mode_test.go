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

package e2e_test

import (
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// Every spec here runs without credentials, so no command can reach the
// tenant. A write command that read-only mode refuses exits 1 with the
// read-only error; one that it lets through gets as far as the credentials
// check and exits 4.
var _ = Describe("read-only mode", Label("read-only-mode"), func() {
	const refused = "read-only mode is on"
	const noAuth = "Authentication is required"

	It("refuses a write command from FALCON_READ_ONLY, before the credentials check", func(ctx SpecContext) {
		res := noCreds(falcon("hosts", "contain", "x", "--yes").withEnv("FALCON_READ_ONLY", "true")).
			fails(ctx, "falcon hosts contain changes tenant state, and "+refused)
		Expect(res.Stderr).To(ContainSubstring("--dry-run"))
		Expect(res.Stderr).NotTo(ContainSubstring("Usage:"))
		Expect(strings.Count(res.Stderr, "Error:")).To(Equal(1))
	})

	It("refuses a write command from --read-only", func(ctx SpecContext) {
		noCreds(falcon("cloud-groups", "delete", "--ids", "x", "--yes", "--read-only")).fails(ctx, refused)
	})

	It("refuses a write command from read_only in the falcon section, inherited by a profile", func(ctx SpecContext) {
		home := writeConfig("falcon:\n  read_only: true\neu:\n  cloud: eu-1\n")
		noCreds(falcon("hosts", "uncontain", "x", "--yes", "--profile", "eu").inHome(home)).fails(ctx, refused)
	})

	It("lets --read-only=false override the config file", func(ctx SpecContext) {
		home := writeConfig("falcon:\n  read_only: true\n")
		noCreds(falcon("hosts", "contain", "x", "--yes", "--read-only=false").inHome(home)).failsWith(ctx, 4, noAuth)
	})

	It("fails on a read_only value that is not a bool, before the credentials check", func(ctx SpecContext) {
		noCreds(falcon("hosts", "contain", "x", "--yes").withEnv("FALCON_READ_ONLY", "yes")).
			fails(ctx, `invalid read_only value "yes" (from FALCON_READ_ONLY)`)
		home := writeConfig("falcon:\n  read_only: on\n")
		noCreds(falcon("hosts", "list").inHome(home)).fails(ctx, `invalid read_only value "on"`)
	})

	It("lets --dry-run and read commands through", func(ctx SpecContext) {
		noCreds(falcon("hosts", "contain", "x", "--dry-run", "--read-only")).failsWith(ctx, 4, noAuth)
		noCreds(falcon("hosts", "list", "--read-only")).failsWith(ctx, 4, noAuth)
		noCreds(falcon("version", "--read-only")).ok(ctx)
	})

	It("lets rtr run through only at --level read-only", func(ctx SpecContext) {
		run := []string{"rtr", "run", "--host", "x", "--command", "ps", "--yes", "--read-only"}
		noCreds(falcon(run...)).failsWith(ctx, 4, noAuth)
		noCreds(falcon(append(run, "--level", "read-only")...)).failsWith(ctx, 4, noAuth)
		noCreds(falcon(append(run, "--level", "admin")...)).fails(ctx, "or --level read-only")
	})
})
