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
	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

var _ = Describe("users", Label("users"), func() {
	It("lists users and resolves each by email and UUID", func(ctx SpecContext) {
		list := call(ctx, func(ctx context.Context) ([]*models.DomainUser, error) {
			return users.List(ctx, apiClient, users.ListParams{Limit: pageSize})
		})
		within(list)
		if len(list) == 0 {
			Skip("the tenant has no users")
		}
		u := list[0]
		found := call(ctx, func(ctx context.Context) ([]*models.DomainUser, error) {
			return users.Lookup(ctx, apiClient, []string{u.UID, u.UUID})
		})
		// The same user given by email and UUID is returned once.
		Expect(found).To(HaveLen(1))
		Expect(found[0].UUID).To(Equal(u.UUID))
	})

	It("reports an unknown email as not found", func(ctx SpecContext) {
		_, err := users.Lookup(ctx, apiClient, []string{"nobody-" + e2ePrefix + "@example.com"})
		skipIfUnavailable(err)
		Expect(err).To(MatchError(users.ErrNotFound))
	})

	It("lists roles", func(ctx SpecContext) {
		roles := call(ctx, func(ctx context.Context) ([]*models.DomainRole, error) {
			return users.ListRoles(ctx, apiClient)
		})
		for _, r := range roles {
			Expect(falcon.Deref(r.ID)).NotTo(BeEmpty())
		}
	})
})
