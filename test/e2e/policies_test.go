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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

var _ = Describe("policy rules", Label("cloud-policies"), func() {
	It("gets back the rules that list found", func(ctx SpecContext) {
		rules := call(ctx, func(ctx context.Context) ([]*models.ApimodelsRule, error) {
			return policies.ListRules(ctx, apiClient, policies.ListRulesParams{Limit: pageSize})
		})
		within(rules)
		if len(rules) == 0 {
			Skip("the tenant has no policy rules")
		}
		ids := make([]string, 0, len(rules))
		for _, r := range rules {
			ids = append(ids, falcon.Deref(r.UUID))
		}
		got := call(ctx, func(ctx context.Context) ([]*models.ApimodelsRule, error) {
			return policies.GetRules(ctx, apiClient, ids)
		})
		gotIDs := make([]string, 0, len(got))
		for _, r := range got {
			gotIDs = append(gotIDs, falcon.Deref(r.UUID))
		}
		Expect(gotIDs).To(ConsistOf(ids))
	})
})
