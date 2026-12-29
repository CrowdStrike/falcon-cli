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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// listCommand is a read-only list command that every tenant can run, given
// the scope and the feature.
type listCommand struct {
	label string
	args  []string
	// limit is the page size to ask for. 0 means the command has no
	// --limit flag.
	limit string
	// id is the field that list and get share. "" means there is no get
	// command to check.
	id string
	// get is the get command, given IDs as arguments. nil means none.
	get []string
}

// readOnly are the list commands that only read. Each one must print a JSON
// array that honors --limit; with a get command, get must return the same
// records by ID.
var readOnly = []listCommand{
	{label: "cloud-assets", args: []string{"cloud-assets", "list"}, limit: "2"},
	{label: "iom", args: []string{"iom", "list"}, limit: "2"},
	{label: "risks", args: []string{"risks", "list"}, limit: "2"},
	{label: "iac", args: []string{"iac", "list"}, limit: "2"},
	{label: "container-vulnerabilities", args: []string{"container-vulnerabilities", "list"}, limit: "2"},
	{label: "kubernetes", args: []string{"kubernetes", "clusters", "list"}, limit: "2"},
	{label: "kubernetes", args: []string{"kubernetes", "containers", "list"}, limit: "2"},
	{label: "kubernetes", args: []string{"kubernetes", "detections", "list"}, limit: "2"},
	{label: "kubernetes", args: []string{"kubernetes", "images", "list"}, limit: "2"},
	{label: "image-assessment", args: []string{"image-assessment", "list"}},
	{label: "cloud-registration", args: []string{"cloud-registration", "aws", "list"}, limit: "2"},
	{label: "cloud-registration", args: []string{"cloud-registration", "azure", "list"}, limit: "2"},
	{label: "cloud-registration", args: []string{"cloud-registration", "gcp", "list"}, limit: "2"},
	{label: "cloud-registration", args: []string{"cloud-registration", "oci", "list"}},
	{
		label: "cloud-compliance", args: []string{"cloud-compliance", "frameworks", "list"}, limit: "2",
		id: "id", get: []string{"cloud-compliance", "frameworks", "get"},
	},
	{
		label: "cloud-compliance", args: []string{"cloud-compliance", "rules", "list"}, limit: "2",
		id: "id", get: []string{"cloud-compliance", "rules", "get"},
	},
	{
		label: "cloud-policies", args: []string{"cloud-policies", "rules", "list"}, limit: "2",
		id: "uuid", get: []string{"cloud-policies", "rules", "get"},
	},
	{
		label: "cloud-groups", args: []string{"cloud-groups", "list"}, limit: "2",
		id: "id", get: []string{"cloud-groups", "get"},
	},
	{
		label: "suppression", args: []string{"suppression", "list"}, limit: "2",
		id: "id", get: []string{"suppression", "get"},
	},
	{label: "users", args: []string{"users", "list"}, limit: "2"},
	{label: "users", args: []string{"users", "roles", "list"}},
	{label: "rtr", args: []string{"rtr", "sessions", "list"}, limit: "2"},
	{label: "rtr", args: []string{"rtr", "audit", "list"}, limit: "2"},
	{label: "rtr", args: []string{"rtr", "scripts", "list"}},
	{label: "rtr", args: []string{"rtr", "put-files", "list"}},
	{label: "flight-control", args: []string{"flight-control", "list"}, limit: "2"},
}

var _ = Describe("read-only commands", func() {
	for _, lc := range readOnly {
		name := strings.Join(lc.args, " ") + " "
		It(name+"prints a JSON array within --limit", Label(lc.label), func(ctx SpecContext) {
			args := lc.args
			if lc.limit != "" {
				args = append(append([]string{}, args...), "--limit", lc.limit)
			}
			list := falcon(args...).records(ctx)
			if lc.limit != "" {
				Expect(len(list)).To(BeNumerically("<=", 2))
			}
			if lc.get == nil {
				return
			}

			needData(len(list), 1, name+"results")
			ids := field(list, lc.id)
			got := falcon(append(append([]string{}, lc.get...), ids...)...).records(ctx)
			Expect(field(got, lc.id)).To(ConsistOf(ids))
		})
	}
})

// pagedForYou are the list commands whose --limit is the number of results.
// They reject the removed paging flags before they call the API.
var pagedForYou = []listCommand{
	{label: "cloud-assets", args: []string{"cloud-assets", "list"}},
	{label: "iom", args: []string{"iom", "list"}},
	{label: "rtr", args: []string{"rtr", "audit", "list"}},
	{label: "container-vulnerabilities", args: []string{"container-vulnerabilities", "list"}},
	{label: "kubernetes", args: []string{"kubernetes", "clusters", "list"}},
	{label: "kubernetes", args: []string{"kubernetes", "containers", "list"}},
	{label: "kubernetes", args: []string{"kubernetes", "detections", "list"}},
	{label: "kubernetes", args: []string{"kubernetes", "images", "list"}},
	{label: "risks", args: []string{"risks", "list"}},
	{label: "iac", args: []string{"iac", "list"}},
	{label: "suppression", args: []string{"suppression", "list"}},
	{label: "cloud-policies", args: []string{"cloud-policies", "rules", "list"}},
	{label: "cloud-compliance", args: []string{"cloud-compliance", "controls", "list"}},
	{label: "cloud-compliance", args: []string{"cloud-compliance", "frameworks", "list"}},
	{label: "cloud-compliance", args: []string{"cloud-compliance", "rules", "list"}},
	{label: "cloud-registration", args: []string{"cloud-registration", "aws", "list"}},
	{label: "cloud-registration", args: []string{"cloud-registration", "azure", "list"}},
	{label: "cloud-registration", args: []string{"cloud-registration", "gcp", "list"}},
	{label: "cloud-registration", args: []string{"cloud-registration", "oci", "list"}},
	{label: "cloud-groups", args: []string{"cloud-groups", "list"}},
	{label: "users", args: []string{"users", "list"}},
	{label: "rtr", args: []string{"rtr", "sessions", "list"}},
	{label: "flight-control", args: []string{"flight-control", "list"}},
}

var _ = Describe("commands that page for you", func() {
	for _, lc := range pagedForYou {
		name := strings.Join(lc.args, " ") + " "
		It(name+"rejects --all with --limit, and the removed --offset and --max-results", Label(lc.label, "pagination"), func(ctx SpecContext) {
			with := func(extra ...string) []string { return append(append([]string{}, lc.args...), extra...) }
			falcon(with("--all", "--limit", "5")...).fails(ctx, "--all and --limit can't be used together")
			falcon(with("--offset", "10")...).fails(ctx, "unknown flag: --offset")
			falcon(with("--all", "--max-results", "10")...).fails(ctx, "unknown flag: --max-results")
		})
	}
})

var _ = Describe("iac", Label("iac"), func() {
	// The API can't page past offset+limit 10,000. With more matches than
	// that, --limit 10001 must fail after the first page with nothing on
	// stdout, not at offset 10,000 with HTTP 400.
	It("fails fast when --limit is past the 10,000-result window", Label("pagination"), func(ctx SpecContext) {
		res := falcon("iac", "list", "--limit", "10001", "--columns", "detection_uuid", "--no-headers").run(ctx)
		if res.Code == 0 {
			needData(len(lines(res.Stdout)), 10001, "IaC detections")
		}
		skipIfUnavailable(res)
		Expect(res.Code).To(Equal(1), "stderr:\n%s", res.Stderr)
		Expect(res.Stderr).To(MatchRegexp(`this API matches about \d+ detections and can read only the first 10000, so --limit 10001 can't return them`))
		Expect(res.Stdout).To(BeEmpty())
	})
})

// pagedPastOnePage are the list commands whose API page is 1,000 results.
// --limit 1001 must make two requests and still return at most 1,001.
var pagedPastOnePage = []listCommand{
	{label: "cloud-assets", args: []string{"cloud-assets", "list"}},
	{label: "iom", args: []string{"iom", "list"}},
	{label: "rtr", args: []string{"rtr", "audit", "list"}},
}

var _ = Describe("commands that page for you, past one page", func() {
	for _, lc := range pagedPastOnePage {
		name := strings.Join(lc.args, " ") + " "
		It(name+"returns --limit results across two API pages", Label(lc.label, "pagination"), func(ctx SpecContext) {
			list := falcon(append(append([]string{}, lc.args...), "--limit", "1001")...).records(ctx)
			Expect(len(list)).To(BeNumerically("<=", 1001))
			needData(len(list), 1001, name+"results")
			Expect(list).To(HaveLen(1001))
		})
	}
})

var _ = Describe("users", Label("users"), func() {
	It("gets a user by email and by UUID, once", func(ctx SpecContext) {
		list := falcon("users", "list", "--limit", "1").records(ctx)
		needData(len(list), 1, "users")
		uid, uuid := str(list[0], "uid"), str(list[0], "uuid")

		got := falcon("users", "get", uid, uuid).records(ctx)
		Expect(got).To(HaveLen(1), "the same user given by email and UUID is printed once")
		Expect(str(got[0], "uuid")).To(Equal(uuid))
	})

	// The users query returns at most 500 IDs a page, so --limit 501 takes
	// two pages and --all every user, each one once.
	It("pages past one API page, and --all returns every user once", Label("pagination"), func(ctx SpecContext) {
		all := field(falcon("users", "list", "--all", "--output", "json").records(ctx), "uuid")
		needData(len(all), 501, "users")
		sorted := slices.Sorted(slices.Values(all))
		Expect(slices.Compact(sorted)).To(HaveLen(len(all)), "--all lists each user once")
		Expect(falcon("users", "list", "--limit", "501").records(ctx)).To(HaveLen(501))
	})

	It("reports an unknown email as one error line", func(ctx SpecContext) {
		falcon("users", "get", "nobody-"+e2ePrefix+"@example.com").fails(ctx, "user not found")
	})
})

var _ = Describe("cloud-groups aggregate", Label("cloud-groups"), func() {
	// The counts come from every group, not only the first page of 100.
	It("counts the owners that cloud-groups list --all has", func(ctx SpecContext) {
		groups := falcon("cloud-groups", "list", "--all", "--output", "json").records(ctx)
		needData(len(groups), 101, "cloud groups")
		want := map[string]float64{}
		for _, g := range groups {
			if owners, _ := g["owners"].([]any); len(owners) > 0 {
				if o, _ := owners[0].(string); o != "" {
					want[o]++
				}
			}
		}
		got := map[string]float64{}
		for _, b := range falcon("cloud-groups", "aggregate", "--group-by", "owner", "--output", "json").records(ctx) {
			v, _ := b["value"].(string)
			got[v], _ = b["count"].(float64)
		}
		Expect(got).To(Equal(want))
	})
})

var _ = Describe("rtr", Label("rtr"), func() {
	It("lists put-files without their content", func(ctx SpecContext) {
		for _, f := range falcon("rtr", "put-files", "list").records(ctx) {
			Expect(f).NotTo(HaveKey("content"))
		}
	})
})
