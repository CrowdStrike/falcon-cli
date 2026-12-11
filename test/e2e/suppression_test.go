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
	"context"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

var _ = Describe("suppression rules", Label("suppression"), func() {
	It("gets back the rules that list found", func(ctx SpecContext) {
		rules := call(ctx, func(ctx context.Context) ([]*models.ApimodelsSuppressionRule, error) {
			return suppression.List(ctx, apiClient, suppression.ListParams{Limit: pageSize})
		})
		within(rules)
		if len(rules) == 0 {
			Skip("the tenant has no suppression rules")
		}
		ids := make([]string, 0, len(rules))
		for _, r := range rules {
			ids = append(ids, falcon.Deref(r.ID))
		}
		got := call(ctx, func(ctx context.Context) ([]*models.ApimodelsSuppressionRule, error) {
			return suppression.Get(ctx, apiClient, ids)
		})
		gotIDs := make([]string, 0, len(got))
		for _, r := range got {
			gotIDs = append(gotIDs, falcon.Deref(r.ID))
		}
		Expect(gotIDs).To(ConsistOf(ids))
	})

	// Suppression rules are few on most tenants, so walking every page
	// one rule at a time is cheap and exercises the offset pager.
	It("walks every page with All and returns each rule once", Label("pagination"), func(ctx SpecContext) {
		all := call(ctx, func(ctx context.Context) ([]*models.ApimodelsSuppressionRule, error) {
			return suppression.List(ctx, apiClient, suppression.ListParams{Limit: 1, All: true})
		})
		seen := map[string]bool{}
		for _, r := range all {
			seen[falcon.Deref(r.ID)] = true
		}
		Expect(seen).To(HaveLen(len(all)), "All returned a rule more than once")

		one := call(ctx, func(ctx context.Context) ([]*models.ApimodelsSuppressionRule, error) {
			return suppression.List(ctx, apiClient, suppression.ListParams{Limit: 1})
		})
		Expect(len(all)).To(BeNumerically(">=", len(one)))
	})

	Describe("writes", Label("write"), func() {
		BeforeEach(requireWrites)

		It("creates, gets and deletes a suppression rule", func(ctx SpecContext) {
			name := fmt.Sprintf("%s%d", e2ePrefix, time.Now().UnixNano())

			ids := call(ctx, func(ctx context.Context) ([]string, error) {
				return suppression.Create(ctx, apiClient, suppression.CreateParams{
					Name:              name,
					Description:       "falcon-cli e2e test, safe to delete",
					Domain:            "cspm",
					Subdomain:         "IOM",
					ScopeType:         "all_assets",
					SuppressionReason: "false_positive",
					RuleSelectionType: "rule_selection_filter",
				})
			})
			Expect(ids).To(HaveLen(1))
			id := ids[0]

			deleted := false
			DeferCleanup(func(ctx SpecContext) {
				if deleted {
					return
				}
				Expect(suppression.Delete(ctx, apiClient, []string{id})).To(Succeed(),
					"cleanup failed; delete suppression rule %s (%s) by hand", id, name)
			})

			got := call(ctx, func(ctx context.Context) ([]*models.ApimodelsSuppressionRule, error) {
				return suppression.Get(ctx, apiClient, []string{id})
			})
			Expect(got).To(HaveLen(1))
			Expect(falcon.Deref(got[0].ID)).To(Equal(id))
			Expect(falcon.Deref(got[0].Name)).To(Equal(name))

			Expect(suppression.Delete(ctx, apiClient, []string{id})).To(Succeed())
			deleted = true

			Eventually(func(ctx context.Context) int {
				rules, err := suppression.List(ctx, apiClient, suppression.ListParams{Filter: fmt.Sprintf("name:'%s'", name), Limit: 1})
				Expect(err).NotTo(HaveOccurred())
				return len(rules)
			}).WithContext(ctx).WithTimeout(time.Minute).WithPolling(5 * time.Second).Should(BeZero())
		})
	})
})
