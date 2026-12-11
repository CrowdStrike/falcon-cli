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
	"os"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/doctor"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
	gofalcon "github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

var _ = Describe("auth", Label("auth"), func() {
	It("probes every Cloud Security scope", Label("doctor"), func(ctx SpecContext) {
		results := doctor.Check(ctx, apiClient)
		Expect(results).NotTo(BeEmpty())
		for _, r := range results {
			Expect(r.Operation).NotTo(BeEmpty())
			Expect(r.Status).To(BeElementOf(doctor.StatusOK, doctor.StatusAccessDenied, doctor.StatusNotProvisioned, doctor.StatusError))
		}
	})

	It("fails with an authentication error for a bad secret", func(ctx SpecContext) {
		cfg := config.Config{ClientID: os.Getenv("FALCON_CLIENT_ID"), ClientSecret: "not-the-secret", Cloud: "autodiscover"}
		if c := os.Getenv("FALCON_CLOUD"); c != "" {
			cfg.Cloud = c
		}
		apiCfg := cfg.APIConfig("e2e")
		apiCfg.Context = ctx

		// Autodiscovery exchanges the token while building the client, so the
		// error can come from NewClient or from the first call.
		c, err := gofalcon.NewClient(apiCfg)
		if err == nil {
			_, err = hosts.List(ctx, c, hosts.ListParams{Limit: 1})
		}
		Expect(err).To(HaveOccurred())
		Expect(strings.ToLower(err.Error())).To(SatisfyAny(ContainSubstring("token"), ContainSubstring("401")))
	})
})

var _ = Describe("hosts", Label("hosts"), func() {
	It("lists a page with a next-page token and gets each host back", func(ctx SpecContext) {
		page := call(ctx, func(ctx context.Context) (hosts.ListResult, error) {
			return hosts.List(ctx, apiClient, hosts.ListParams{Limit: 2})
		})
		Expect(len(page.Devices)).To(BeNumerically("<=", 2))
		if len(page.Devices) == 0 {
			Skip("the tenant has no hosts")
		}
		if page.Total > int64(len(page.Devices)) {
			Expect(page.Next).NotTo(BeEmpty(), "a partial page has no next-page token")
		}

		ids := make([]string, 0, len(page.Devices))
		for _, d := range page.Devices {
			ids = append(ids, falcon.Deref(d.DeviceID))
		}
		got := call(ctx, func(ctx context.Context) ([]*models.DeviceapiDeviceSwagger, error) {
			return hosts.Get(ctx, apiClient, ids)
		})
		gotIDs := make([]string, 0, len(got))
		for _, d := range got {
			gotIDs = append(gotIDs, falcon.Deref(d.DeviceID))
		}
		Expect(gotIDs).To(ConsistOf(ids))
	})

	It("follows the next-page token without repeating hosts", func(ctx SpecContext) {
		first := call(ctx, func(ctx context.Context) (hosts.ListResult, error) {
			return hosts.List(ctx, apiClient, hosts.ListParams{Limit: 1})
		})
		if first.Next == "" {
			Skip("the tenant has fewer than 2 hosts")
		}
		second := call(ctx, func(ctx context.Context) (hosts.ListResult, error) {
			return hosts.List(ctx, apiClient, hosts.ListParams{Limit: 1, Offset: first.Next})
		})
		Expect(second.Devices).To(HaveLen(1))
		Expect(falcon.Deref(second.Devices[0].DeviceID)).NotTo(Equal(falcon.Deref(first.Devices[0].DeviceID)))
	})

	It("returns found hosts and drops IDs the API does not know", func(ctx SpecContext) {
		page := call(ctx, func(ctx context.Context) (hosts.ListResult, error) {
			return hosts.List(ctx, apiClient, hosts.ListParams{Limit: 1})
		})
		if len(page.Devices) == 0 {
			Skip("the tenant has no hosts")
		}
		known := falcon.Deref(page.Devices[0].DeviceID)

		got := call(ctx, func(ctx context.Context) ([]*models.DeviceapiDeviceSwagger, error) {
			return hosts.Get(ctx, apiClient, []string{known, "ffffffffffff4fff8fffffffffffffff", "not-a-device-id"})
		})
		Expect(got).To(HaveLen(1))
		Expect(falcon.Deref(got[0].DeviceID)).To(Equal(known))

		got = call(ctx, func(ctx context.Context) ([]*models.DeviceapiDeviceSwagger, error) {
			return hosts.Get(ctx, apiClient, []string{"not-a-device-id"})
		})
		Expect(got).To(BeEmpty())
	})

	It("filters on the API with FQL", func(ctx SpecContext) {
		page := call(ctx, func(ctx context.Context) (hosts.ListResult, error) {
			return hosts.List(ctx, apiClient, hosts.ListParams{Limit: 5, Filter: "status:'normal'"})
		})
		for _, d := range page.Devices {
			Expect(d.Status).To(Equal("normal"))
		}
	})

	It("maps a filter the API rejects to a 400 message", func(ctx SpecContext) {
		_, err := hosts.List(ctx, apiClient, hosts.ListParams{Limit: 1, Filter: "no_such_field:'x'"})
		skipIfUnavailable(err)
		Expect(err).To(MatchError(ContainSubstring("bad request (HTTP 400)")))
	})

	It("counts hosts by filter for maintenance-token selection", Label("maintenance-token"), func(ctx SpecContext) {
		ids, total, err := hosts.QueryIDs(ctx, apiClient, "", 2)
		skipIfUnavailable(err)
		Expect(err).NotTo(HaveOccurred())
		Expect(len(ids)).To(BeNumerically("<=", 2))
		Expect(total).To(BeNumerically(">=", len(ids)))
	})
})
