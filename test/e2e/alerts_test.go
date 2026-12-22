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
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// alerts update runs only with --dry-run. Every real change is to an
// existing alert, and a comment can't be removed. The dry run still looks
// the alerts up on the live API. There is no live spec for the prompt: if
// its check had a bug, the spec would change a real alert. The unit tests in
// pkg/cmd/alerts cover it.
var _ = Describe("alerts", Label("alerts"), func() {
	It("lists alerts within --limit, without hidden ones", func(ctx SpecContext) {
		list := falcon("alerts", "list", "--limit", "5").records(ctx)
		needData(len(list), 1, "alerts")
		Expect(len(list)).To(BeNumerically("<=", 5))
		for _, a := range list {
			Expect(a["show_in_ui"]).To(BeTrue(), "list returned a hidden alert without --include-hidden")
		}
	})

	It("applies the shortcut filter flags on the API", func(ctx SpecContext) {
		list := falcon("alerts", "list", "--severity", "critical,HIGH", "--status", "new,in_progress",
			"--since", "30d", "--limit", "10").records(ctx)
		for _, a := range list {
			Expect(str(a, "severity_name")).To(BeElementOf("Critical", "High"))
			Expect(str(a, "status")).To(BeElementOf("new", "in_progress"))
			created, err := time.Parse(time.RFC3339, str(a, "created_timestamp"))
			Expect(err).NotTo(HaveOccurred())
			Expect(created).To(BeTemporally(">", time.Now().AddDate(0, 0, -31)))
		}
	})

	It("sorts with --sort", func(ctx SpecContext) {
		list := falcon("alerts", "list", "--sort", "created_timestamp|asc", "--since", "7d", "--limit", "10").records(ctx)
		times := field(list, "created_timestamp")
		Expect(slices.IsSorted(times)).To(BeTrue(), "alerts are not in ascending created_timestamp order")
	})

	It("returns exactly --limit alerts across cursor pages, with no repeats and the hint only on stderr", Label("pagination"), func(ctx SpecContext) {
		// One page holds at most 1000 alerts, so 1001 takes a second page.
		list := falcon("alerts", "list", "--since", "30d", "--limit", "1001", "--columns", "id", "--no-headers")
		res := list.ok(ctx)
		ids := strings.Fields(string(res.Stdout))
		needData(len(ids), 1001, "alerts in the last 30 days")
		Expect(ids).To(HaveLen(1001))
		Expect(slices.Compact(slices.Sorted(slices.Values(ids)))).To(HaveLen(1001), "the cursor walk repeats an alert")
		Expect(res.Stderr).NotTo(ContainSubstring("Error"))
		if strings.Contains(res.Stderr, "Showing") {
			Expect(res.Stderr).To(HavePrefix("Showing 1001 of about "), "the only thing on stderr is the hint")
		}
	})

	It("warns before a walk of more than 10,000 alerts and returns them, with no --yes", Label("pagination"), func(ctx SpecContext) {
		res := falcon("alerts", "list", "--limit", "10001", "--include-hidden", "--columns", "id", "--no-headers").ok(ctx)
		ids := strings.Fields(string(res.Stdout))
		needData(len(ids), 10001, "alerts")
		Expect(ids).To(HaveLen(10001))
		Expect(res.Stderr).To(Equal("warning: fetching about 10001 alerts; press Ctrl-C to stop, or narrow the filter\n"))
	})

	It("rejects --all with --limit, and the removed paging flags, before it calls the API", func(ctx SpecContext) {
		falcon("alerts", "list", "--all", "--limit", "5").fails(ctx, "--all and --limit can't be used together")
		falcon("alerts", "list", "--after", "x").fails(ctx, "unknown flag: --after")
		falcon("alerts", "list", "--all", "--max-results", "5").fails(ctx, "unknown flag: --max-results")
	})

	It("rejects an unknown --status before it calls the API", func(ctx SpecContext) {
		falcon("alerts", "list", "--status", "open").fails(ctx, `invalid --status "open"`)
	})

	It("gets the alerts list returned, with IDs read from stdin", func(ctx SpecContext) {
		ids := field(falcon("alerts", "list", "--limit", "3").records(ctx), "composite_id")
		needData(len(ids), 1, "alerts")
		for _, id := range ids {
			Expect(strings.Count(id, ":")).To(BeNumerically(">=", 2), "list returned %q, not a composite ID", id)
		}

		got := falcon("alerts", "get", "-", "--output", "json").withStdin(strings.Join(ids, "\n")).ok(ctx)
		Expect(field(mustRecords(got), "composite_id")).To(ConsistOf(ids))
	})

	It("prints the known alerts, then fails naming an unknown ID", func(ctx SpecContext) {
		ids := field(falcon("alerts", "list", "--limit", "1").records(ctx), "composite_id")
		needData(len(ids), 1, "alerts")

		res := falcon("alerts", "get", ids[0], "not-a-real-id", "--output", "json").fails(ctx, "1 of 2 IDs did not match any alert: not-a-real-id")
		Expect(field(mustRecords(res), "composite_id")).To(Equal(ids))
	})

	It("counts alerts by product within --size", func(ctx SpecContext) {
		buckets := falcon("alerts", "aggregate", "--group-by", "product", "--size", "20").records(ctx)
		needData(len(buckets), 1, "alert products")
		for _, b := range buckets {
			Expect(str(b, "value")).NotTo(BeEmpty())
			Expect(b["count"]).To(BeNumerically(">", 0))
		}
		one := falcon("alerts", "aggregate", "--group-by", "product", "--size", "1").records(ctx)
		Expect(one).To(HaveLen(1))
	})

	Describe("update --dry-run", func() {
		It("looks the alerts up, reports an unknown ID, and changes nothing", func(ctx SpecContext) {
			list := falcon("alerts", "list", "--limit", "2").records(ctx)
			needData(len(list), 2, "alerts")
			ids := field(list, "composite_id")
			before := field(list, "status")

			stdin := strings.Join(append(slices.Clone(ids), "not-a-real-id"), "\n")
			res := falcon("alerts", "update", "-", "--status", "closed", "--comment", "falcon-cli e2e", "--dry-run", "--output", "json").
				withStdin(stdin).ok(ctx)
			out := mustRecords(res)
			Expect(out).To(HaveLen(3))
			Expect(field(out[:2], "composite_id")).To(Equal(ids))
			Expect(field(out[:2], "result")).To(Equal([]string{"dry run", "dry run"}))
			Expect(str(out[2], "result")).To(Equal("not found"))

			after := falcon(append([]string{"alerts", "get"}, ids...)...).records(ctx)
			Expect(field(after, "status")).To(ConsistOf(before), "a dry run changed an alert")
		})

		It("refuses a real update without --yes, before it calls the API", func(ctx SpecContext) {
			falcon("alerts", "update", "-", "--status", "closed").withStdin("a\nb").fails(ctx, "re-run with --yes")
		})
	})

	It("builds a daily histogram with --interval", func(ctx SpecContext) {
		buckets := falcon("alerts", "aggregate", "--group-by", "created_timestamp", "--interval", "day", "--since", "7d").records(ctx)
		Expect(len(buckets)).To(BeNumerically("<=", 9))
	})

	It("prints a table with a header row by default", func(ctx SpecContext) {
		res := falcon("alerts", "list", "--limit", "2").ok(ctx)
		rows := lines(res.Stdout)
		needData(len(rows)-1, 1, "alerts")
		Expect(rows[0]).To(Equal(strings.ToUpper(rows[0])), "the first table row is not a header")
	})
})
