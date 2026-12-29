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
// suppression create has no live spec. The CLI creates a rule for all
// assets and sends no rule_selection_filter, which the API documents as
// required. What such a rule suppresses is not documented, and it could hide
// real IOM findings while it exists.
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
})
