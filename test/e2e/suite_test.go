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

// Package e2e_test calls the pkg/falcon API packages against a live Falcon
// tenant, the way kubebuilder's controller suites call reconcilers against a
// real API server. One gofalcon client is built for the suite with the same
// config the CLI uses; specs call the code directly and assert on typed
// results.
//
// The suite needs FALCON_CLIENT_ID and FALCON_CLIENT_SECRET (and FALCON_CLOUD
// or FALCON_BASE_URL outside autodiscovery) and is skipped without them.
// Specs only read, except those labelled "write", which also need
// FALCON_E2E_WRITE=1 and undo what they change. Command output, flags and
// config loading are covered by the unit tests in pkg/cmd and pkg/cli.
package e2e_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

// e2ePrefix starts the name or tag of everything the write specs create, so
// leftovers from an interrupted run are easy to find.
const e2ePrefix = "falcon-cli-e2e-"

// apiClient is the live client every spec uses. It is nil when the suite has
// no credentials, and every spec is then skipped.
var apiClient *client.CrowdStrikeAPISpecification

func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	suiteConfig, reporterConfig := GinkgoConfiguration()
	// Each spec makes a few API calls; a few slow pages should not time out
	// the run, but a hung tenant should.
	suiteConfig.Timeout = 20 * time.Minute
	RunSpecs(t, "falcon e2e", suiteConfig, reporterConfig)
}

var _ = BeforeSuite(func(ctx SpecContext) {
	cfg := config.Config{
		ClientID:     os.Getenv("FALCON_CLIENT_ID"),
		ClientSecret: os.Getenv("FALCON_CLIENT_SECRET"),
		MemberCID:    os.Getenv("FALCON_MEMBER_CID"),
		Cloud:        os.Getenv("FALCON_CLOUD"),
		BaseURL:      os.Getenv("FALCON_BASE_URL"),
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return
	}
	if cfg.Cloud == "" {
		cfg.Cloud = "autodiscover"
	}

	// The same ApiConfig the CLI builds: retries, user agent and host
	// override. Debug stays off, because gofalcon's debug transport would
	// write the bearer token and every record to the test log.
	apiCfg := cfg.APIConfig("e2e")
	apiCfg.Context = ctx
	apiCfg.Debug = false

	var err error
	apiClient, err = falcon.NewClient(apiCfg)
	Expect(err).NotTo(HaveOccurred(), "could not build a Falcon API client from FALCON_CLIENT_ID and FALCON_CLIENT_SECRET")
}, NodeTimeout(2*time.Minute))

// requireClient skips the spec when the suite has no credentials.
func requireClient() {
	if apiClient == nil {
		Skip("set FALCON_CLIENT_ID and FALCON_CLIENT_SECRET to run the e2e suite")
	}
}

// requireWrites skips the spec unless writes to the tenant are allowed.
func requireWrites() {
	requireClient()
	if os.Getenv("FALCON_E2E_WRITE") != "1" {
		Skip("set FALCON_E2E_WRITE=1 to run specs that change tenant objects")
	}
}

var _ = BeforeEach(requireClient)

// unavailable are the messages pkg/falcon.HandleAPIError gives when the API
// client lacks a scope or the tenant lacks a feature. Tenants differ in both,
// and neither is a fault in the code under test.
var unavailable = []string{"access denied (HTTP 403)", "feature not available (HTTP 404)"}

// skipIfUnavailable skips the spec when err says the tenant or the API client
// can't use this API.
func skipIfUnavailable(err error) {
	if err == nil {
		return
	}
	for _, msg := range unavailable {
		if strings.Contains(err.Error(), msg) {
			line, _, _ := strings.Cut(err.Error(), "\n")
			Skip(line)
		}
	}
}

// call runs fn with a per-call timeout and skips the spec when the API is
// unavailable to this tenant. It fails the spec on any other error.
func call[T any](ctx context.Context, fn func(context.Context) (T, error)) T {
	GinkgoHelper()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	v, err := fn(ctx)
	skipIfUnavailable(err)
	Expect(err).NotTo(HaveOccurred())
	return v
}

// pageSize is the page the list specs ask for. It is small so they stay fast
// and fetch little tenant data.
const pageSize = 2

// within checks that a single page honored the requested limit.
func within[T any](items []T) {
	GinkgoHelper()
	Expect(len(items)).To(BeNumerically("<=", pageSize))
}
