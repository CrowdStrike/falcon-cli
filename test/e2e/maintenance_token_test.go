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
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/maintenancetoken"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
)

const (
	revealPath    = "/policy/combined/reveal-uninstall-token/v1"
	hostQueryPath = "/devices/queries/devices/v1"
	aid1          = "aid1aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	aid2          = "aid2bbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	tokenAid1     = "tok-aid1-0123456789"
	tokenAid2     = "tok-aid2-9876543210"
	tokenBulk     = "tok-bulk-5555555555"
)

// revealRequest is the decoded body of one reveal-uninstall-token call.
type revealRequest struct {
	DeviceID     string `json:"device_id"`
	AuditMessage string `json:"audit_message"`
}

// tokenServer is a mock Falcon API for the maintenance-token commands. Reveal
// calls all POST to one path, so it picks the fixture by device_id and records
// every request body for assertions.
type tokenServer struct {
	*httptest.Server

	mu         sync.Mutex
	reveals    []revealRequest
	hostFilter string
}

type tokenServerConfig struct {
	// revealFixtures maps device_id to fixture; a missing id returns 404.
	revealFixtures map[string]string
	revealStatus   int
	hostsFixture   string
}

func newTokenServer(cfg tokenServerConfig) *tokenServer {
	ts := &tokenServer{}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == revealPath:
			var req revealRequest
			Expect(json.NewDecoder(r.Body).Decode(&req)).To(Succeed())
			ts.mu.Lock()
			ts.reveals = append(ts.reveals, req)
			ts.mu.Unlock()

			fixture, ok := cfg.revealFixtures[req.DeviceID]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"errors":[{"code":404,"message":"device not found"}],"resources":[]}`))
				return
			}
			status := cfg.revealStatus
			if status == 0 {
				status = http.StatusOK
			}
			w.WriteHeader(status)
			_, _ = w.Write(mustReadFixture(fixture))

		case r.Method == http.MethodGet && r.URL.Path == hostQueryPath && cfg.hostsFixture != "":
			ts.mu.Lock()
			ts.hostFilter = r.URL.Query().Get("filter")
			ts.mu.Unlock()
			_, _ = w.Write(mustReadFixture(cfg.hostsFixture))

		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[{"code":404,"message":"not found"}]}`))
		}
	}))
	return ts
}

func (ts *tokenServer) revealCalls() []revealRequest {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return append([]revealRequest(nil), ts.reveals...)
}

// runMaintenanceToken executes a maintenance-token subcommand in-process.
func runMaintenanceToken(f *factory.Factory, stdout *bytes.Buffer, args ...string) (string, error) {
	stdout.Reset()
	cmd := maintenancetoken.NewMaintenanceTokenCmd(f)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err := cmd.Execute()
	return stdout.String(), err
}

var _ = Describe("falcon maintenance-token", Label("maintenance-token"), func() {
	allTokens := map[string]string{
		aid1:          "maintenance_token_aid1.json",
		aid2:          "maintenance_token_aid2.json",
		"MAINTENANCE": "maintenance_token_bulk.json",
	}

	Describe("get", func() {
		It("prints only the token for a single device in table output", func() {
			ts := newTokenServer(tokenServerConfig{revealFixtures: allTokens})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			out, err := runMaintenanceToken(f, stdout, "get", "--device-id", aid1, "--audit-message", "INC-1 reinstall")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal(tokenAid1 + "\n"))
			Expect(ts.revealCalls()).To(Equal([]revealRequest{{DeviceID: aid1, AuditMessage: "INC-1 reinstall"}}))
		})

		It("reveals the bulk token using the MAINTENANCE device id", func() {
			ts := newTokenServer(tokenServerConfig{revealFixtures: allTokens})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			out, err := runMaintenanceToken(f, stdout, "get", "--bulk", "--audit-message", "CHG-42")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal(tokenBulk + "\n"))
			Expect(ts.revealCalls()).To(Equal([]revealRequest{{DeviceID: "MAINTENANCE", AuditMessage: "CHG-42"}}))
		})

		It("prints a DEVICE_ID/TOKEN table for several devices and dedupes ids", func() {
			ts := newTokenServer(tokenServerConfig{revealFixtures: allTokens})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			out, err := runMaintenanceToken(f, stdout, "get",
				"--device-id", aid1+","+aid2, "--device-id", aid1, "--audit-message", "CHG-42", "--no-truncate")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("DEVICE_ID"))
			Expect(out).To(ContainSubstring("TOKEN"))
			Expect(out).To(MatchRegexp(aid1 + `\s+` + tokenAid1))
			Expect(out).To(MatchRegexp(aid2 + `\s+` + tokenAid2))
			Expect(ts.revealCalls()).To(HaveLen(2))
		})

		It("outputs JSON records for a single device", func() {
			ts := newTokenServer(tokenServerConfig{revealFixtures: allTokens})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			out, err := runMaintenanceToken(f, stdout, "get", "--device-id", aid1, "--audit-message", "x", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)

			var got []map[string]any
			Expect(json.Unmarshal([]byte(out), &got)).To(Succeed(), out)
			Expect(got).To(HaveLen(1))
			Expect(got[0]).To(HaveKeyWithValue("device_id", aid1))
			Expect(got[0]).To(HaveKeyWithValue("uninstall_token", tokenAid1))
		})

		It("outputs JSONL with one line per device", func() {
			ts := newTokenServer(tokenServerConfig{revealFixtures: allTokens})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			out, err := runMaintenanceToken(f, stdout, "get", "--device-id", aid1, "--device-id", aid2, "--audit-message", "x", "--output", "jsonl")
			Expect(err).NotTo(HaveOccurred(), out)
			lines := bytes.Split(bytes.TrimSpace([]byte(out)), []byte("\n"))
			Expect(lines).To(HaveLen(2))
			Expect(string(lines[1])).To(ContainSubstring(tokenAid2))
		})

		It("outputs TOON", func() {
			ts := newTokenServer(tokenServerConfig{revealFixtures: allTokens})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			out, err := runMaintenanceToken(f, stdout, "get", "--bulk", "--audit-message", "x", "--output", "toon")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("device_id"))
			Expect(out).To(ContainSubstring(tokenBulk))
		})

		It("resolves hosts with --filter and reveals each token", func() {
			ts := newTokenServer(tokenServerConfig{revealFixtures: allTokens, hostsFixture: "maintenance_token_hosts.json"})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			out, err := runMaintenanceToken(f, stdout, "get", "--filter", "platform_name:'Windows'", "--audit-message", "x", "--no-truncate")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("DEVICE_ID"))
			Expect(out).To(ContainSubstring(tokenAid1))
			Expect(out).To(ContainSubstring(tokenAid2))
			Expect(ts.hostFilter).To(Equal("platform_name:'Windows'"))
			Expect(ts.revealCalls()).To(HaveLen(2))
		})

		It("refuses a --filter that matches more hosts than --max-devices", func() {
			ts := newTokenServer(tokenServerConfig{revealFixtures: allTokens, hostsFixture: "maintenance_token_hosts_over.json"})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			_, err := runMaintenanceToken(f, stdout, "get", "--filter", "platform_name:'Windows'", "--max-devices", "1", "--audit-message", "x")
			Expect(err).To(MatchError(ContainSubstring("matched 2 hosts")))
			Expect(ts.revealCalls()).To(BeEmpty())
		})

		It("maps a 403 to the required scope without printing partial tokens", func() {
			ts := newTokenServer(tokenServerConfig{
				revealFixtures: map[string]string{aid1: "maintenance_token_forbidden.json"},
				revealStatus:   http.StatusForbidden,
			})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			out, err := runMaintenanceToken(f, stdout, "get", "--device-id", aid1, "--audit-message", "x")
			Expect(err).To(MatchError(ContainSubstring("Sensor Update Policies: Write")))
			Expect(out).To(BeEmpty())
		})

		It("fails on the first device that errors and prints nothing", func() {
			ts := newTokenServer(tokenServerConfig{revealFixtures: map[string]string{aid1: "maintenance_token_aid1.json"}})
			defer ts.Close()
			f, stdout := newTestFactory(ts.Server)

			out, err := runMaintenanceToken(f, stdout, "get", "--device-id", aid1+",unknown-aid", "--audit-message", "x")
			Expect(err).To(MatchError(ContainSubstring("unknown-aid")))
			Expect(out).To(BeEmpty())
		})

		DescribeTable("rejects invalid flags before calling the API",
			func(want string, args ...string) {
				ts := newTokenServer(tokenServerConfig{revealFixtures: allTokens})
				defer ts.Close()
				f, stdout := newTestFactory(ts.Server)

				_, err := runMaintenanceToken(f, stdout, append([]string{"get"}, args...)...)
				Expect(err).To(MatchError(ContainSubstring(want)))
				Expect(ts.revealCalls()).To(BeEmpty())
			},
			Entry("no target", "specify one of", "--audit-message", "x"),
			Entry("device id and bulk", "mutually exclusive", "--device-id", aid1, "--bulk", "--audit-message", "x"),
			Entry("bulk and filter", "mutually exclusive", "--bulk", "--filter", "hostname:'a'", "--audit-message", "x"),
			Entry("missing audit message", "--audit-message is required", "--bulk"),
			Entry("blank audit message", "--audit-message is required", "--bulk", "--audit-message", "  "),
			Entry("bare-word filter", "invalid FQL filter", "--filter", "hostname", "--audit-message", "x"),
		)
	})
})
