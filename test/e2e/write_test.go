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
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// The write specs change the tenant, so they run only with FALCON_E2E_WRITE=1,
// on a test tenant. Each one undoes its change in DeferCleanup when it fails
// partway.
var _ = Describe("writes", Label("write"), func() {
	BeforeEach(requireWrites)

	It("creates, gets and deletes a suppression rule", Label("suppression"), func(ctx SpecContext) {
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

	// The alert spec changes one new alert and puts it back. It leaves a
	// comment behind, because the API can't delete comments.
	It("updates an alert's status, tags and visibility, and restores them", Label("alerts"), func(ctx SpecContext) {
		candidates := listAlerts(ctx, alerts.ListParams{Filter: "status:'new'", Limit: 1}).Alerts
		if len(candidates) == 0 {
			Skip("the tenant has no new alerts to change")
		}
		id := falcon.Deref(candidates[0].CompositeID)
		tag := fmt.Sprintf("%s%d", e2ePrefix, time.Now().UnixNano())

		get := func(ctx context.Context) *models.DetectsAlert {
			GinkgoHelper()
			got := call(ctx, func(ctx context.Context) ([]*models.DetectsAlert, error) {
				return alerts.Get(ctx, apiClient, []string{id}, true)
			})
			Expect(got).To(HaveLen(1))
			return got[0]
		}
		update := func(ctx context.Context, p alerts.UpdateParams) {
			GinkgoHelper()
			n := call(ctx, func(ctx context.Context) (int64, error) {
				return alerts.Update(ctx, apiClient, []string{id}, p)
			})
			Expect(n).To(BeEquivalentTo(1))
		}
		byTag := func(includeHidden bool) func(context.Context) []string {
			return func(ctx context.Context) []string {
				res, err := alerts.List(ctx, apiClient, alerts.ListParams{
					Filter: alerts.JoinFilters("tags:'"+tag+"'", "created_timestamp:>'now-1y'"), IncludeHidden: includeHidden, Limit: 10,
				}, nil)
				Expect(err).NotTo(HaveOccurred())
				return compositeIDs(res.Alerts)
			}
		}

		before := get(ctx)
		Expect(falcon.Deref(before.Status)).To(Equal("new"))
		restored := false
		DeferCleanup(func(ctx SpecContext) {
			if restored {
				return
			}
			_, err := alerts.Update(ctx, apiClient, []string{id}, alerts.UpdateParams{
				Status: before.Status, RemoveTags: []string{tag}, ShowInUI: before.ShowInUI,
			})
			Expect(err).NotTo(HaveOccurred(), "cleanup failed; restore alert %s by hand (status %s, remove tag %s)",
				id, falcon.Deref(before.Status), tag)
		})

		By("changing the status and adding a tag and a comment")
		update(ctx, alerts.UpdateParams{
			Status: new("in_progress"), AddTags: []string{tag}, Comment: new("falcon-cli e2e " + tag),
		})
		after := get(ctx)
		Expect(falcon.Deref(after.Status)).To(Equal("in_progress"))
		Expect(slices.Contains(after.Tags, tag)).To(BeTrue(), "the new tag is not on the alert")
		Eventually(byTag(true)).WithContext(ctx).WithTimeout(time.Minute).WithPolling(5 * time.Second).Should(ContainElement(id))

		By("hiding it")
		update(ctx, alerts.UpdateParams{ShowInUI: new(false)})
		Eventually(byTag(false)).WithContext(ctx).WithTimeout(time.Minute).WithPolling(5 * time.Second).ShouldNot(ContainElement(id))
		Expect(byTag(true)(ctx)).To(ContainElement(id))

		By("putting it back")
		update(ctx, alerts.UpdateParams{Status: before.Status, RemoveTags: []string{tag}, ShowInUI: new(true)})
		restored = true
		now := get(ctx)
		Expect(falcon.Deref(now.Status)).To(Equal(falcon.Deref(before.Status)))
		Expect(falcon.Deref(now.ShowInUI)).To(Equal(falcon.Deref(before.ShowInUI)))
		Expect(slices.Contains(now.Tags, tag)).To(BeFalse(), "the tag is still on the alert")
	})

	It("changes nothing for an unknown alert ID", Label("alerts"), func(ctx SpecContext) {
		n := call(ctx, func(ctx context.Context) (int64, error) {
			return alerts.Update(ctx, apiClient, []string{"not-a-real-id"}, alerts.UpdateParams{AddTags: []string{e2ePrefix + "x"}})
		})
		Expect(n).To(BeZero())
	})
})
