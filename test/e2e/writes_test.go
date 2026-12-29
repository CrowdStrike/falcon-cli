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
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The write specs only create, change and delete objects that they own.
//
// cloud-groups is the one command group with a full create, update and
// delete cycle whose objects can't affect the tenant: the CLI creates a group
// with no selectors, so it matches no assets.
//
// The suppression spec makes a rule that can hide no finding: it selects
// only a policy rule named after itself, which doesn't exist, and only the
// account 000000000000, which no tenant has.
var _ = Describe("writes", Label("write"), func() {
	BeforeEach(requireWrites)

	It("creates, updates, gets and deletes a cloud group", Label("cloud-groups"), func(ctx SpecContext) {
		name := fmt.Sprintf("%s%d", e2ePrefix, time.Now().UnixNano())

		res := falcon("cloud-groups", "create", "--name", name, "--description", "falcon-cli e2e test, safe to delete", "--yes").ok(ctx)
		// Stdout is the new ID alone, so id=$(falcon cloud-groups create ...) works.
		id := strings.TrimSuffix(string(res.Stdout), "\n")
		Expect(id).To(MatchRegexp(`^\S+$`), "create printed more than the ID:\n%s", res.Stdout)

		deleted := false
		DeferCleanup(func(ctx SpecContext) {
			if deleted {
				return
			}
			res := falcon("cloud-groups", "delete", id, "--yes").run(ctx)
			Expect(res.Code).To(BeZero(), "cleanup failed; delete cloud group %s (%s) by hand, or run make e2e-sweep", id, name)
		})

		By("getting it back")
		got := falcon("cloud-groups", "get", id).records(ctx)
		Expect(got).To(HaveLen(1))
		Expect(str(got[0], "name")).To(Equal(name))
		selectors, ok := got[0]["selectors"].(map[string]any)
		Expect(ok).To(BeTrue(), "the group has no selectors object")
		for kind, v := range selectors {
			Expect(v).To(BeNil(), "the group has %s selectors, so it can match assets", kind)
		}

		By("updating its description")
		falcon("cloud-groups", "update", id, "--description", "falcon-cli e2e test, updated", "--yes").ok(ctx)
		got = falcon("cloud-groups", "get", id).records(ctx)
		Expect(str(got[0], "description")).To(Equal("falcon-cli e2e test, updated"))

		By("finding it with a filter")
		Eventually(func(ctx SpecContext) []string {
			return field(falcon("cloud-groups", "list", "--filter", "name:'"+name+"'").records(ctx), "id")
		}).WithContext(ctx).WithTimeout(time.Minute).WithPolling(5 * time.Second).Should(ContainElement(id))

		By("deleting it")
		rows := falcon("cloud-groups", "delete", id, "--yes").records(ctx)
		Expect(rows).To(ConsistOf(map[string]any{"id": id, "result": "deleted"}))
		deleted = true

		Eventually(func(ctx SpecContext) []map[string]any {
			return falcon("cloud-groups", "list", "--filter", "name:'"+name+"'").records(ctx)
		}).WithContext(ctx).WithTimeout(time.Minute).WithPolling(5 * time.Second).Should(BeEmpty())
	})

	It("creates, updates, gets and deletes a suppression rule", Label("suppression"), func(ctx SpecContext) {
		name := fmt.Sprintf("%s%d", e2ePrefix, time.Now().UnixNano())

		res := falcon("suppression", "create", "--name", name, "--description", "falcon-cli e2e test, safe to delete",
			"--rule-name", name, "--cloud-provider", "aws", "--account-id", "000000000000", "--yes").ok(ctx)
		id := strings.TrimSuffix(string(res.Stdout), "\n")
		Expect(id).To(MatchRegexp(`^\S+$`), "create printed more than the ID:\n%s", res.Stdout)

		deleted := false
		DeferCleanup(func(ctx SpecContext) {
			if deleted {
				return
			}
			res := falcon("suppression", "delete", id, "--yes").run(ctx)
			Expect(res.Code).To(BeZero(), "cleanup failed; delete suppression rule %s (%s) by hand, or run make e2e-sweep", id, name)
		})

		By("getting it back, with its filters")
		got := falcon("suppression", "get", id).records(ctx)
		Expect(got).To(HaveLen(1))
		Expect(str(got[0], "rule_selection_type")).To(Equal("rule_selection_filter"))
		Expect(str(got[0], "scope_type")).To(Equal("asset_filter"))
		Expect(got[0]["rule_selection_filter"]).To(HaveKeyWithValue("rule_names", ConsistOf(name)))
		Expect(got[0]["scope_asset_filter"]).To(HaveKeyWithValue("account_ids", ConsistOf("000000000000")))

		By("renaming it, which keeps the rest")
		falcon("suppression", "update", id, "--name", name+"-renamed", "--yes").ok(ctx)
		got = falcon("suppression", "get", id).records(ctx)
		Expect(str(got[0], "name")).To(Equal(name + "-renamed"))
		Expect(str(got[0], "description")).To(Equal("falcon-cli e2e test, safe to delete"))
		Expect(got[0]["scope_asset_filter"]).To(HaveKeyWithValue("account_ids", ConsistOf("000000000000")))

		By("deleting it")
		rows := falcon("suppression", "delete", id, "--yes").records(ctx)
		Expect(rows).To(ConsistOf(map[string]any{"id": id, "result": "deleted"}))
		deleted = true
	})
})
