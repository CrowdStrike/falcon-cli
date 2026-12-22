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
	"encoding/json"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// unknownDeviceID is a well-formed device ID that no tenant has.
const unknownDeviceID = "ffffffffffff4fff8fffffffffffffff"

var _ = Describe("hosts", Label("hosts"), func() {
	It("lists hosts within --limit and gets each one back by ID", func(ctx SpecContext) {
		list := falcon("hosts", "list", "--limit", "2").records(ctx)
		needData(len(list), 1, "hosts")
		Expect(len(list)).To(BeNumerically("<=", 2))

		ids := field(list, "device_id")
		got := falcon(append([]string{"hosts", "get"}, ids...)...).records(ctx)
		Expect(field(got, "device_id")).To(ConsistOf(ids))
	})

	It("prints the known host, then fails naming an unknown device ID", func(ctx SpecContext) {
		list := falcon("hosts", "list", "--limit", "1").records(ctx)
		needData(len(list), 1, "hosts")
		id := str(list[0], "device_id")

		res := falcon("hosts", "get", id, unknownDeviceID, "--output", "json").fails(ctx, "1 of 2 IDs did not match any host: "+unknownDeviceID)
		Expect(field(mustRecords(res), "device_id")).To(Equal([]string{id}))
	})

	It("returns exactly --limit hosts, with the hint on stderr", Label("pagination"), func(ctx SpecContext) {
		needData(len(falcon("hosts", "list", "--limit", "2").records(ctx)), 2, "hosts")
		res := falcon("hosts", "list", "--limit", "1", "--output", "json").ok(ctx)
		Expect(mustRecords(res)).To(HaveLen(1))
		Expect(res.Stderr).To(HavePrefix("Showing 1 of about "), "2 or more hosts match, so stderr has the hint and nothing else")
	})

	It("rejects --all with --limit, and the removed --offset, before it calls the API", func(ctx SpecContext) {
		falcon("hosts", "list", "--all", "--limit", "5").fails(ctx, "--all and --limit can't be used together")
		falcon("hosts", "list", "--offset", "x").fails(ctx, "unknown flag: --offset")
	})

	It("filters on the API with --filter", func(ctx SpecContext) {
		for _, h := range falcon("hosts", "list", "--limit", "5", "--filter", "status:'normal'").records(ctx) {
			Expect(str(h, "status")).To(Equal("normal"))
		}
	})

	It("prints [] for a filter that matches nothing", func(ctx SpecContext) {
		list := falcon("hosts", "list", "--limit", "1", "--filter", "hostname:'"+e2ePrefix+"no-such-host'").records(ctx)
		Expect(list).To(BeEmpty())
	})

	It("reports a filter the API rejects as a single error line", func(ctx SpecContext) {
		falcon("hosts", "list", "--limit", "1", "--filter", "no_such_field:'x'").fails(ctx, "bad request (HTTP 400)")
	})

	It("selects only --columns in a table", func(ctx SpecContext) {
		rows := lines(falcon("hosts", "list", "--limit", "2", "--columns", "hostname,platform").ok(ctx).Stdout)
		needData(len(rows)-1, 1, "hosts")
		Expect(strings.Fields(rows[0])).To(Equal([]string{"HOSTNAME", "PLATFORM"}))
	})

	It("writes one JSON object per line with --output jsonl", func(ctx SpecContext) {
		out := lines(falcon("hosts", "list", "--limit", "2", "--output", "jsonl").ok(ctx).Stdout)
		needData(len(out), 1, "hosts")
		for _, l := range out {
			var rec map[string]any
			Expect(json.Unmarshal([]byte(l), &rec)).To(Succeed(), "a jsonl line is not a JSON object")
		}
	})

	// contain and uncontain change existing hosts, so they run only with
	// --dry-run. The dry run still looks the hosts up on the live API.
	Describe("contain --dry-run", Label("containment"), func() {
		It("previews a known host and changes nothing", func(ctx SpecContext) {
			list := falcon("hosts", "list", "--limit", "1").records(ctx)
			needData(len(list), 1, "hosts")
			id := str(list[0], "device_id")
			before := str(list[0], "status")

			for _, verb := range []string{"contain", "uncontain"} {
				res := falcon("hosts", verb, id, "--dry-run", "--output", "json").ok(ctx)
				out := mustRecords(res)
				Expect(out).To(HaveLen(1))
				Expect(str(out[0], "device_id")).To(Equal(id))
				Expect(str(out[0], "result")).To(Equal("dry run"))
			}

			after := falcon("hosts", "get", id).records(ctx)
			Expect(str(after[0], "status")).To(Equal(before), "a dry run changed the containment status")
		})

		It("skips an unknown device ID and fails when nothing matched", func(ctx SpecContext) {
			res := falcon("hosts", "contain", unknownDeviceID, "--dry-run", "--output", "json").run(ctx)
			Expect(res.Code).To(Equal(1))
			Expect(res.Stderr).To(ContainSubstring("none of the 1 device IDs matched a host"))
		})

		// There is no live spec for the confirmation prompt: if the prompt
		// check had a bug, the spec would contain a real host. The unit
		// tests in pkg/cmd/hosts cover it.
	})
})
