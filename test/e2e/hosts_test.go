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
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/hosts"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
)

const (
	hostsCombinedPath   = "/devices/combined/devices/v1"
	hostsDetailsPath    = "/devices/entities/devices/v2"
	hostsNextPageCursor = "FQluY2x1ZGVfY29udGV4dF91dWlkDnF1ZXJ5VGhlbkZldGNoAQ"
)

// hostsRequest captures what the CLI sent to a hostsServer so specs can
// assert on it.
type hostsRequest struct {
	Method string
	Path   string
	Query  url.Values
	Body   []byte
}

// hostsServer is a mock device API that records every request. The combined
// endpoint serves the last page when an offset token is supplied, so specs
// can exercise pagination.
type hostsServer struct {
	*httptest.Server

	mu        sync.Mutex
	requests  []hostsRequest
	forbidden bool
}

func newHostsServer() *hostsServer {
	hs := &hostsServer{}
	hs.Server = httptest.NewServer(http.HandlerFunc(hs.handle))
	return hs
}

func (hs *hostsServer) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	hs.mu.Lock()
	hs.requests = append(hs.requests, hostsRequest{
		Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Body: body,
	})
	forbidden := hs.forbidden
	hs.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")

	var fixture string
	switch {
	case forbidden:
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(mustReadFixture("hosts_forbidden.json"))
		return
	case r.Method == http.MethodGet && r.URL.Path == hostsCombinedPath:
		fixture = "hosts_combined.json"
		if r.URL.Query().Get("offset") != "" {
			fixture = "hosts_combined_last.json"
		}
	case r.Method == http.MethodPost && r.URL.Path == hostsDetailsPath:
		fixture = "hosts_details.json"
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"code":404,"message":"not found"}]}`))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(mustReadFixture(fixture))
}

// denyAll makes every subsequent request return HTTP 403.
func (hs *hostsServer) denyAll() {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	hs.forbidden = true
}

func (hs *hostsServer) recorded() []hostsRequest {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return append([]hostsRequest(nil), hs.requests...)
}

// newHostsFactory returns a factory wired to hs with stdout and stderr
// captured separately, so specs can verify machine-readable stdout stays clean.
func newHostsFactory(hs *hostsServer) (*factory.Factory, *bytes.Buffer, *bytes.Buffer) {
	f, stdout := newTestFactory(hs.Server)
	stderr := &bytes.Buffer{}
	f.IOStreams.ErrOut = stderr
	return f, stdout, stderr
}

// runHosts executes a hosts subcommand in-process.
func runHosts(f *factory.Factory, stdout, stderr *bytes.Buffer, args ...string) (string, string, error) {
	stdout.Reset()
	stderr.Reset()
	cmd := hosts.NewHostsCmd(f)
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

var _ = Describe("falcon hosts", Label("hosts"), func() {
	var (
		hs     *hostsServer
		f      *factory.Factory
		stdout *bytes.Buffer
		stderr *bytes.Buffer
	)

	BeforeEach(func() {
		hs = newHostsServer()
		DeferCleanup(hs.Close)
		f, stdout, stderr = newHostsFactory(hs)
	})

	Describe("list", func() {
		It("renders the host table and prints the next page token to stderr", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "list", "--limit", "3")
			Expect(err).NotTo(HaveOccurred(), out+errOut)

			for _, h := range []string{"DEVICE_ID", "HOSTNAME", "PLATFORM", "OS_VERSION", "STATUS", "LAST_SEEN", "AGENT_VERSION", "LOCAL_IP", "TAGS", "GROUPS"} {
				Expect(out).To(ContainSubstring(h))
			}
			Expect(out).To(ContainSubstring("web-prod-01"))
			Expect(out).To(ContainSubstring("WIN-FINANCE-07"))
			Expect(out).To(ContainSubstring("contained"))
			Expect(out).To(ContainSubstring("2026-11-30"))
			Expect(out).To(ContainSubstring("7.18.17106.0"))
			Expect(out).To(ContainSubstring("10.0.4.21"))
			Expect(out).NotTo(ContainSubstring(hostsNextPageCursor))

			Expect(errOut).To(ContainSubstring("Fetched 3 of 5 matching hosts"))
			Expect(errOut).To(ContainSubstring("--offset " + hostsNextPageCursor))
		})

		It("forwards filter, sort, limit and offset to the API", func() {
			_, _, err := runHosts(f, stdout, stderr, "list",
				"--filter", "platform_name:'Linux'",
				"--sort", "last_seen.desc",
				"--limit", "3",
				"--offset", hostsNextPageCursor)
			Expect(err).NotTo(HaveOccurred())

			reqs := hs.recorded()
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].Method).To(Equal(http.MethodGet))
			Expect(reqs[0].Path).To(Equal(hostsCombinedPath))
			Expect(reqs[0].Query.Get("filter")).To(Equal("platform_name:'Linux'"))
			Expect(reqs[0].Query.Get("sort")).To(Equal("last_seen.desc"))
			Expect(reqs[0].Query.Get("limit")).To(Equal("3"))
			Expect(reqs[0].Query.Get("offset")).To(Equal(hostsNextPageCursor))
		})

		It("omits the offset on the first page and prints no hint on the last page", func() {
			_, _, err := runHosts(f, stdout, stderr, "list")
			Expect(err).NotTo(HaveOccurred())
			Expect(hs.recorded()[0].Query.Has("offset")).To(BeFalse())
			Expect(hs.recorded()[0].Query.Get("limit")).To(Equal("100"))

			out, errOut, err := runHosts(f, stdout, stderr, "list", "--offset", hostsNextPageCursor)
			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(ContainSubstring("db-prod-02"))
			Expect(errOut).To(BeEmpty())
		})

		It("emits full device objects as valid JSON on stdout", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)

			var devices []map[string]any
			Expect(json.Unmarshal([]byte(out), &devices)).To(Succeed(), out)
			Expect(devices).To(HaveLen(3))
			Expect(devices[0]).To(HaveKeyWithValue("device_id", "0a1b2c3d4e5f40718293a4b5c6d7e8f9"))
			Expect(devices[0]).To(HaveKeyWithValue("kernel_version", "5.15.0-122-generic"))
			Expect(devices[0]).To(HaveKey("device_policies"))
			Expect(errOut).To(ContainSubstring(hostsNextPageCursor))
		})

		It("emits one device per line as JSONL", func() {
			out, _, err := runHosts(f, stdout, stderr, "list", "--output", "jsonl")
			Expect(err).NotTo(HaveOccurred())
			Expect(strings.Split(strings.TrimSpace(out), "\n")).To(HaveLen(3))
		})

		It("emits CSV on stdout and keeps the page token on stderr", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "list", "--output", "csv", "--columns", "hostname,status")
			Expect(err).NotTo(HaveOccurred(), out)
			lines := strings.Split(strings.TrimSpace(out), "\n")
			Expect(lines).To(HaveLen(4))
			Expect(lines[0]).To(Equal("HOSTNAME,STATUS"))
			Expect(lines).To(ContainElement("WIN-FINANCE-07,contained"))
			Expect(out).NotTo(ContainSubstring(hostsNextPageCursor))
			Expect(errOut).To(ContainSubstring(hostsNextPageCursor))
		})

		It("applies client-side grep and column selection", func() {
			out, _, err := runHosts(f, stdout, stderr, "list", "--grep", "windows", "--columns", "hostname,status")
			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(ContainSubstring("WIN-FINANCE-07"))
			Expect(out).NotTo(ContainSubstring("web-prod-01"))
			Expect(out).NotTo(ContainSubstring("AGENT_VERSION"))
		})

		It("sorts client-side by column", func() {
			out, _, err := runHosts(f, stdout, stderr, "list", "--sort-by", "-last_seen", "--columns", "hostname")
			Expect(err).NotTo(HaveOccurred())
			Expect(strings.Index(out, "mbp-dev-22")).To(BeNumerically("<", strings.Index(out, "web-prod-01")))
			Expect(strings.Index(out, "web-prod-01")).To(BeNumerically("<", strings.Index(out, "WIN-FINANCE-07")))
		})

		It("rejects an out-of-range limit without calling the API", func() {
			_, _, err := runHosts(f, stdout, stderr, "list", "--limit", "10001")
			Expect(err).To(MatchError(ContainSubstring("between 1 and 10000")))
			_, _, err = runHosts(f, stdout, stderr, "list", "--limit", "0")
			Expect(err).To(HaveOccurred())
			Expect(hs.recorded()).To(BeEmpty())
		})

		It("rejects a bare field name as invalid FQL", func() {
			_, _, err := runHosts(f, stdout, stderr, "list", "--filter", "hostname")
			Expect(err).To(MatchError(ContainSubstring("invalid FQL filter")))
			Expect(hs.recorded()).To(BeEmpty())
		})

		It("names the required scope on HTTP 403", func() {
			hs.denyAll()
			_, _, err := runHosts(f, stdout, stderr, "list")
			Expect(err).To(MatchError(ContainSubstring("Required scope: Hosts: Read")))
		})
	})

	Describe("get", func() {
		It("describes hosts by ID and reports IDs that were not found", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "get",
				"0a1b2c3d4e5f40718293a4b5c6d7e8f9", "ffffffffffff4fff8fffffffffffffff")
			Expect(err).NotTo(HaveOccurred(), out+errOut)
			Expect(out).To(ContainSubstring("web-prod-01"))
			Expect(out).To(ContainSubstring("Ubuntu 22.04"))
			Expect(errOut).To(ContainSubstring("Not found: ffffffffffff4fff8fffffffffffffff"))
		})

		It("posts de-duplicated IDs in the request body", func() {
			_, _, err := runHosts(f, stdout, stderr, "get",
				"0a1b2c3d4e5f40718293a4b5c6d7e8f9", "0a1b2c3d4e5f40718293a4b5c6d7e8f9", "1b2c3d4e5f60718293a4b5c6d7e8f90a")
			Expect(err).NotTo(HaveOccurred())

			reqs := hs.recorded()
			Expect(reqs).To(HaveLen(1))
			Expect(reqs[0].Method).To(Equal(http.MethodPost))
			Expect(reqs[0].Path).To(Equal(hostsDetailsPath))
			var body struct {
				IDs []string `json:"ids"`
			}
			Expect(json.Unmarshal(reqs[0].Body, &body)).To(Succeed())
			Expect(body.IDs).To(Equal([]string{"0a1b2c3d4e5f40718293a4b5c6d7e8f9", "1b2c3d4e5f60718293a4b5c6d7e8f90a"}))
		})

		It("emits full device objects as JSON", func() {
			out, _, err := runHosts(f, stdout, stderr, "get", "0a1b2c3d4e5f40718293a4b5c6d7e8f9", "--output", "json")
			Expect(err).NotTo(HaveOccurred())

			var devices []map[string]any
			Expect(json.Unmarshal([]byte(out), &devices)).To(Succeed(), out)
			Expect(devices).To(HaveLen(1))
			Expect(devices[0]).To(HaveKeyWithValue("instance_id", "i-0123456789abcdef0"))
		})

		It("requires at least one device ID", func() {
			_, _, err := runHosts(f, stdout, stderr, "get")
			Expect(err).To(MatchError(ContainSubstring("requires at least 1 arg")))
			Expect(hs.recorded()).To(BeEmpty())
		})

		It("names the required scope on HTTP 403", func() {
			hs.denyAll()
			_, _, err := runHosts(f, stdout, stderr, "get", "0a1b2c3d4e5f40718293a4b5c6d7e8f9")
			Expect(err).To(MatchError(ContainSubstring("Required scope: Hosts: Read")))
		})
	})
})
