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
	"github.com/crowdstrike/falcon-cli/pkg/falcon/assets"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/compliance"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/groups"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/iac"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/imageassessment"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/iom"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/kubernetes"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/registration"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/risks"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/users"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/vulnerabilities"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// pageSize is the page the list specs ask for. It is small so they stay fast
// and fetch little tenant data.
const pageSize = 2

// within checks that a single page honored the requested limit.
func within[T any](items []T) {
	GinkgoHelper()
	Expect(len(items)).To(BeNumerically("<=", pageSize))
}

var _ = Describe("cloud security", Label("cloud-security"), func() {
	It("lists cloud assets", Label("cloud-assets"), func(ctx SpecContext) {
		within(call(ctx, func(ctx context.Context) ([]*models.ResourcesCloudResource, error) {
			return assets.List(ctx, apiClient, assets.ListParams{Limit: pageSize})
		}))
	})

	It("lists IOM findings", Label("iom"), func(ctx SpecContext) {
		within(call(ctx, func(ctx context.Context) ([]*models.EvaluationsEvaluation, error) {
			return iom.List(ctx, apiClient, iom.ListParams{Limit: pageSize})
		}))
	})

	It("lists cloud risks", Label("risks"), func(ctx SpecContext) {
		within(call(ctx, func(ctx context.Context) ([]*models.RisksUnionCloudRisk, error) {
			return risks.List(ctx, apiClient, risks.ListParams{Limit: pageSize})
		}))
	})

	It("lists cloud groups", Label("cloud-groups"), func(ctx SpecContext) {
		within(call(ctx, func(ctx context.Context) ([]*models.AssetgroupmanagerV1CloudGroup, error) {
			return groups.List(ctx, apiClient, groups.ListParams{Limit: pageSize})
		}))
	})

	It("lists AWS registrations", Label("cloud-registration"), func(ctx SpecContext) {
		within(call(ctx, func(ctx context.Context) ([]*models.DomainCloudAWSAccountV1, error) {
			return registration.ListAWSAccounts(ctx, apiClient, registration.AWSListParams{Limit: pageSize})
		}))
	})

	It("lists container vulnerabilities", Label("container-vulnerabilities"), func(ctx SpecContext) {
		within(call(ctx, func(ctx context.Context) ([]*models.ModelsAPIVulnerabilityCombined, error) {
			return vulnerabilities.List(ctx, apiClient, vulnerabilities.ListParams{Limit: pageSize})
		}))
	})

	It("lists IaC detections", Label("iac"), func(ctx SpecContext) {
		within(call(ctx, func(ctx context.Context) ([]*models.ModelsAPIDetectionResponse, error) {
			return iac.List(ctx, apiClient, iac.ListParams{Limit: pageSize})
		}))
	})

	It("lists Kubernetes clusters", Label("kubernetes"), func(ctx SpecContext) {
		within(call(ctx, func(ctx context.Context) ([]*models.ModelsCluster, error) {
			return kubernetes.ListClusters(ctx, apiClient, kubernetes.ListParams{Limit: pageSize})
		}))
	})

	It("lists image assessment policies", Label("image-assessment"), func(ctx SpecContext) {
		call(ctx, func(ctx context.Context) ([]*models.ModelsAPIPolicyEntity, error) {
			return imageassessment.List(ctx, apiClient)
		})
	})

	It("summarizes compliance framework posture", Label("cloud-compliance"), func(ctx SpecContext) {
		call(ctx, func(ctx context.Context) ([]*models.ComplianceFrameworkSummary, error) {
			return compliance.FrameworkPostures(ctx, apiClient, compliance.FrameworkPosturesParams{})
		})
	})

	Describe("suppression rules", Label("suppression"), func() {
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
	})

	Describe("policy rules", Label("cloud-policies"), func() {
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
})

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
