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
	"os"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	gofalcon "github.com/crowdstrike/gofalcon/falcon"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/doctor"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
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
