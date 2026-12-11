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
	"errors"
	"fmt"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// listAlerts calls alerts.List for one page and skips the spec when the API
// client can't read alerts.
func listAlerts(ctx context.Context, p alerts.ListParams) *alerts.ListResult {
	GinkgoHelper()
	return call(ctx, func(ctx context.Context) (*alerts.ListResult, error) {
		return alerts.List(ctx, apiClient, p, nil)
	})
}

func compositeIDs(list []*models.DetectsAlert) []string {
	ids := make([]string, 0, len(list))
	for _, a := range list {
		ids = append(ids, falcon.Deref(a.CompositeID))
	}
	return ids
}

var _ = Describe("alerts", Label("alerts"), func() {
	// sample is up to ten alerts from the tenant, fetched once.
	var sample []*models.DetectsAlert

	BeforeEach(func(ctx SpecContext) {
		if sample == nil {
			sample = listAlerts(ctx, alerts.ListParams{Limit: 10}).Alerts
		}
		if len(sample) == 0 {
			Skip("the tenant has no alerts")
		}
	})

	Describe("List", func() {
		It("honors the limit and leaves hidden alerts out", func(ctx SpecContext) {
			Expect(len(sample)).To(BeNumerically("<=", 10))
			for _, a := range sample {
				Expect(falcon.Deref(a.ShowInUI)).To(BeTrue(), "List returned a hidden alert by default")
			}
		})

		// Hidden alerts are usually a handful among thousands, so a page of
		// recent alerts rarely contains one. Ask for them by filter instead.
		It("returns hidden alerts only with IncludeHidden", func(ctx SpecContext) {
			hidden := listAlerts(ctx, alerts.ListParams{Filter: "show_in_ui:false", IncludeHidden: true, Limit: 5}).Alerts
			for _, a := range hidden {
				Expect(falcon.Deref(a.ShowInUI)).To(BeFalse())
			}
			visibleOnly := listAlerts(ctx, alerts.ListParams{Filter: "show_in_ui:false", Limit: 5}).Alerts
			Expect(visibleOnly).To(BeEmpty(), "List returned hidden alerts without IncludeHidden")
			if len(hidden) == 0 {
				Skip("the tenant has no hidden alerts, so IncludeHidden can't be told apart")
			}
		})

		It("filters on the fields the shortcut flags use", func(ctx SpecContext) {
			filter := alerts.JoinFilters("product:['epp','cwpp']", "severity_name:['Critical','High']", "status:'new'", "created_timestamp:>'now-30d'")
			for _, a := range listAlerts(ctx, alerts.ListParams{Filter: filter, Limit: 10}).Alerts {
				Expect(falcon.Deref(a.Product)).To(BeElementOf("epp", "cwpp"))
				Expect(falcon.Deref(a.SeverityName)).To(BeElementOf("Critical", "High"))
				Expect(falcon.Deref(a.Status)).To(Equal("new"))
			}
		})

		It("sorts on the API", func(ctx SpecContext) {
			list := listAlerts(ctx, alerts.ListParams{Sort: "created_timestamp|asc", Limit: 10}).Alerts
			times := make([]time.Time, 0, len(list))
			for _, a := range list {
				Expect(a.CreatedTimestamp).NotTo(BeNil())
				times = append(times, time.Time(*a.CreatedTimestamp))
			}
			Expect(slices.IsSortedFunc(times, func(a, b time.Time) int { return a.Compare(b) })).To(BeTrue())
		})

		It("searches with Query", func(ctx SpecContext) {
			Expect(len(listAlerts(ctx, alerts.ListParams{Query: "a", Limit: 5}).Alerts)).To(BeNumerically("<=", 5))
		})

		It("stops an All walk at MaxResults and resumes from Next without overlap", Label("pagination"), func(ctx SpecContext) {
			res, err := alerts.List(ctx, apiClient, alerts.ListParams{All: true, Limit: 2, MaxResults: 4}, nil)
			if res != nil && len(res.Alerts) < 4 {
				Skip("the tenant has fewer than 4 visible alerts")
			}
			Expect(errors.Is(err, alerts.ErrMaxResults)).To(BeTrue(), "All with MaxResults did not stop: %v", err)
			Expect(res.Alerts).To(HaveLen(4))
			Expect(res.Next).NotTo(BeEmpty())

			next := listAlerts(ctx, alerts.ListParams{After: res.Next, Limit: 4})
			Expect(next.Alerts).NotTo(BeEmpty())
			first := compositeIDs(res.Alerts)
			for _, id := range compositeIDs(next.Alerts) {
				Expect(slices.Contains(first, id)).To(BeFalse(), "the next page repeats an alert")
			}
		})

		It("counts the same matches List reports", func(ctx SpecContext) {
			n := call(ctx, func(ctx context.Context) (int64, error) {
				return alerts.Count(ctx, apiClient, "", false)
			})
			Expect(n).To(BeNumerically(">=", len(sample)))
		})
	})

	Describe("Get", func() {
		It("returns the full record for each ID", func(ctx SpecContext) {
			ids := compositeIDs(sample)
			got := call(ctx, func(ctx context.Context) ([]*models.DetectsAlert, error) {
				return alerts.Get(ctx, apiClient, ids, false)
			})
			Expect(compositeIDs(got)).To(ConsistOf(ids))
			Expect(got[0].Product).NotTo(BeNil())
			Expect(got[0].CreatedTimestamp).NotTo(BeNil())
		})

		It("leaves out unknown IDs without an error", func(ctx SpecContext) {
			known := falcon.Deref(sample[0].CompositeID)
			got := call(ctx, func(ctx context.Context) ([]*models.DetectsAlert, error) {
				return alerts.Get(ctx, apiClient, []string{known, "not-a-real-id"}, false)
			})
			Expect(compositeIDs(got)).To(Equal([]string{known}))

			got = call(ctx, func(ctx context.Context) ([]*models.DetectsAlert, error) {
				return alerts.Get(ctx, apiClient, []string{"not-a-real-id"}, false)
			})
			Expect(got).To(BeEmpty())
		})
	})

	Describe("Aggregate", func() {
		It("counts alerts by product within Size", func(ctx SpecContext) {
			buckets := call(ctx, func(ctx context.Context) ([]alerts.Bucket, error) {
				return alerts.Aggregate(ctx, apiClient, alerts.AggregateParams{Field: "product", Size: 20})
			})
			Expect(buckets).NotTo(BeEmpty())
			for _, b := range buckets {
				Expect(b.Value).NotTo(BeEmpty())
				Expect(b.Count).To(BeNumerically(">", 0))
			}

			one := call(ctx, func(ctx context.Context) ([]alerts.Bucket, error) {
				return alerts.Aggregate(ctx, apiClient, alerts.AggregateParams{Field: "product", Size: 1})
			})
			Expect(one).To(HaveLen(1))
		})

		It("builds a daily histogram", func(ctx SpecContext) {
			buckets := call(ctx, func(ctx context.Context) ([]alerts.Bucket, error) {
				return alerts.Aggregate(ctx, apiClient, alerts.AggregateParams{
					Field: "created_timestamp", Interval: "day", Filter: "created_timestamp:>'now-1w'",
				})
			})
			Expect(len(buckets)).To(BeNumerically("<=", 9))
		})

		It("totals the same as Count", func(ctx SpecContext) {
			buckets := call(ctx, func(ctx context.Context) ([]alerts.Bucket, error) {
				return alerts.Aggregate(ctx, apiClient, alerts.AggregateParams{Field: "status", Filter: "severity_name:'High'"})
			})
			var total int64
			for _, b := range buckets {
				total += b.Count
			}
			n := call(ctx, func(ctx context.Context) (int64, error) {
				return alerts.Count(ctx, apiClient, "severity_name:'High'", false)
			})
			// Alerts can arrive between the two calls.
			Expect(total).To(BeNumerically("~", n, 5))
		})
	})

	Describe("writes", Label("write"), func() {
		BeforeEach(requireWrites)

		// The alert spec changes one new alert and puts it back. It leaves a
		// comment behind, because the API can't delete comments.
		It("updates an alert's status, tags and visibility, and restores them", func(ctx SpecContext) {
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

		It("changes nothing for an unknown alert ID", func(ctx SpecContext) {
			n := call(ctx, func(ctx context.Context) (int64, error) {
				return alerts.Update(ctx, apiClient, []string{"not-a-real-id"}, alerts.UpdateParams{AddTags: []string{e2ePrefix + "x"}})
			})
			Expect(n).To(BeZero())
		})
	})
})
