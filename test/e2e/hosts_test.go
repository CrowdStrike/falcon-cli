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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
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
	hostsActionPath     = "/devices/entities/devices-actions/v2"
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

// actionIDs decodes the ids from a PerformActionV2 request body.
func (r hostsRequest) actionIDs() []string {
	var body struct {
		IDs []string `json:"ids"`
	}
	Expect(json.Unmarshal(r.Body, &body)).To(Succeed())
	return body.IDs
}

// hostsServer is a mock device API that records every request. The combined
// endpoint serves the last page when an offset token is supplied, so specs
// can exercise pagination.
type hostsServer struct {
	*httptest.Server

	mu        sync.Mutex
	requests  []hostsRequest
	forbidden bool
	// actionForbidden makes only PerformActionV2 return HTTP 403.
	actionForbidden bool
	// actionFixture, when set, replaces the generated PerformActionV2
	// response with this fixture served as HTTP 409.
	actionFixture string
	// generatedHosts, when non-zero, makes the combined endpoint return that
	// many synthetic hosts on a single page.
	generatedHosts int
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
	forbidden, actionForbidden := hs.forbidden, hs.actionForbidden
	actionFixture, generated := hs.actionFixture, hs.generatedHosts
	hs.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")

	isAction := r.Method == http.MethodPost && r.URL.Path == hostsActionPath
	var fixture string
	switch {
	case forbidden, actionForbidden && isAction:
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(mustReadFixture("hosts_forbidden.json"))
		return
	case isAction && actionFixture != "":
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write(mustReadFixture(actionFixture))
		return
	case isAction:
		writeActionAccepted(w, body)
		return
	case r.Method == http.MethodGet && r.URL.Path == hostsCombinedPath && generated > 0:
		writeGeneratedHosts(w, generated)
		return
	case r.Method == http.MethodGet && r.URL.Path == hostsCombinedPath:
		fixture = "hosts_combined.json"
		if r.URL.Query().Get("offset") != "" {
			fixture = "hosts_combined_last.json"
		}
	case r.Method == http.MethodPost && r.URL.Path == hostsDetailsPath:
		writeDeviceDetails(w, body)
		return
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"code":404,"message":"not found"}]}`))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(mustReadFixture(fixture))
}

// writeActionAccepted answers PerformActionV2 the way the API does on full
// success: HTTP 202 with every requested ID echoed back as a resource.
func writeActionAccepted(w http.ResponseWriter, reqBody []byte) {
	var req struct {
		IDs []string `json:"ids"`
	}
	_ = json.Unmarshal(reqBody, &req)
	resources := make([]map[string]string, len(req.IDs))
	for i, id := range req.IDs {
		resources[i] = map[string]string{"id": id, "path": ""}
	}
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"meta":      map[string]any{"trace_id": "00000000-0000-4000-8000-000000000006"},
		"resources": resources,
		"errors":    []any{},
	})
}

// writeGeneratedHosts serves n synthetic hosts on one page with no next token.
func writeGeneratedHosts(w http.ResponseWriter, n int) {
	devices := make([]map[string]string, n)
	for i := range devices {
		devices[i] = map[string]string{
			"device_id": generatedHostID(i),
			"hostname":  fmt.Sprintf("lab-%03d", i),
			"status":    "normal",
		}
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"meta":      map[string]any{"pagination": map[string]any{"total": n, "next": ""}},
		"resources": devices,
	})
}

func generatedHostID(i int) string {
	return fmt.Sprintf("%032x", i+1)
}

// writeDeviceDetails answers PostDeviceDetailsV2 the way the API does: it
// returns the requested hosts from hosts_details.json alongside one error per
// unknown ID. A well-formed ID with no host gets "No matching device found for
// ID <id>" and makes the status HTTP 404; any other ID gets "invalid device id
// [<id>]", which is HTTP 400 when no ID was well-formed.
var wellFormedDeviceID = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

func writeDeviceDetails(w http.ResponseWriter, reqBody []byte) {
	var req struct {
		IDs []string `json:"ids"`
	}
	_ = json.Unmarshal(reqBody, &req)

	var fixture struct {
		Meta      json.RawMessage  `json:"meta"`
		Resources []map[string]any `json:"resources"`
	}
	_ = json.Unmarshal(mustReadFixture("hosts_details.json"), &fixture)
	byID := map[string]map[string]any{}
	for _, d := range fixture.Resources {
		if id, ok := d["device_id"].(string); ok {
			byID[strings.ToLower(id)] = d
		}
	}

	resources := []map[string]any{}
	apiErrors := []map[string]any{}
	status := http.StatusOK
	for _, id := range req.IDs {
		switch d, ok := byID[strings.ToLower(id)]; {
		case ok:
			resources = append(resources, d)
		case wellFormedDeviceID.MatchString(id):
			apiErrors = append(apiErrors, map[string]any{"code": 404, "message": "No matching device found for ID " + strings.ToLower(id)})
			status = http.StatusNotFound
		default:
			apiErrors = append(apiErrors, map[string]any{"code": 400, "message": "invalid device id [" + id + "]"})
			if status == http.StatusOK {
				status = http.StatusBadRequest
			}
		}
	}

	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"meta": fixture.Meta, "resources": resources, "errors": apiErrors})
}

// denyAll makes every subsequent request return HTTP 403.
func (hs *hostsServer) denyAll() {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	hs.forbidden = true
}

// set changes server behaviour under the lock.
func (hs *hostsServer) set(fn func(*hostsServer)) {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	fn(hs)
}

func (hs *hostsServer) recorded() []hostsRequest {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return append([]hostsRequest(nil), hs.requests...)
}

// actionRequests returns the PerformActionV2 calls received so far.
func (hs *hostsServer) actionRequests() []hostsRequest {
	var out []hostsRequest
	for _, r := range hs.recorded() {
		if r.Path == hostsActionPath {
			out = append(out, r)
		}
	}
	return out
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

		It("reports malformed IDs as not found alongside the hosts it found", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "get",
				"0a1b2c3d4e5f40718293a4b5c6d7e8f9", "abc123", "ffffffffffff4fff8fffffffffffffff", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out+errOut)
			var devices []map[string]any
			Expect(json.Unmarshal([]byte(out), &devices)).To(Succeed(), out)
			Expect(devices).To(HaveLen(1))
			Expect(errOut).To(ContainSubstring("Not found: abc123, ffffffffffff4fff8fffffffffffffff"))
		})

		It("reports a malformed ID as not found when it is the only one", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "get", "abc123", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out+errOut)
			Expect(strings.TrimSpace(out)).To(Equal("[]"))
			Expect(errOut).To(ContainSubstring("Not found: abc123"))
		})

		It("reports every ID as not found when none of them match a host", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "get", "ffffffffffff4fff8fffffffffffffff", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out+errOut)
			Expect(strings.TrimSpace(out)).To(Equal("[]"))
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

	Describe("contain and uncontain", func() {
		const (
			webProd   = "0a1b2c3d4e5f40718293a4b5c6d7e8f9"
			winFin    = "1b2c3d4e5f60718293a4b5c6d7e8f90a"
			unknownID = "ffffffffffff4fff8fffffffffffffff"
		)

		It("contains hosts by ID, posting action_name=contain", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "contain", webProd, "--yes")
			Expect(err).NotTo(HaveOccurred(), out+errOut)

			Expect(errOut).To(ContainSubstring("1 host will be network contained: web-prod-01"))
			Expect(errOut).To(ContainSubstring("Request accepted for 1 host"))
			for _, h := range []string{"DEVICE_ID", "HOSTNAME", "STATUS", "RESULT", "ERROR"} {
				Expect(out).To(ContainSubstring(h))
			}
			Expect(out).To(MatchRegexp(webProd + `\s+web-prod-01\s+normal\s+accepted`))

			actions := hs.actionRequests()
			Expect(actions).To(HaveLen(1))
			Expect(actions[0].Method).To(Equal(http.MethodPost))
			Expect(actions[0].Query.Get("action_name")).To(Equal("contain"))
			Expect(actions[0].actionIDs()).To(Equal([]string{webProd}))
		})

		It("lifts containment with action_name=lift_containment", func() {
			_, errOut, err := runHosts(f, stdout, stderr, "uncontain", webProd, "-y")
			Expect(err).NotTo(HaveOccurred(), errOut)
			Expect(errOut).To(ContainSubstring("will have network containment lifted"))

			actions := hs.actionRequests()
			Expect(actions).To(HaveLen(1))
			Expect(actions[0].Query.Get("action_name")).To(Equal("lift_containment"))
		})

		It("skips IDs with no host record and exits non-zero", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "contain", webProd, unknownID, "--yes")
			Expect(err).To(MatchError(ContainSubstring("1 of 2 hosts accepted, 1 not changed")))
			Expect(errOut).To(ContainSubstring("Not found, skipping: " + unknownID))
			Expect(out).To(MatchRegexp(unknownID + `\s+skipped\s+host not found`))

			actions := hs.actionRequests()
			Expect(actions).To(HaveLen(1))
			Expect(actions[0].actionIDs()).To(Equal([]string{webProd}))
		})

		It("refuses to act when no requested ID matches a host", func() {
			_, _, err := runHosts(f, stdout, stderr, "contain", unknownID, "--yes")
			Expect(err).To(MatchError(ContainSubstring("none of the 1 device IDs matched a host")))
			Expect(hs.actionRequests()).To(BeEmpty())
		})

		It("selects hosts by filter, paging through every match", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "contain", "--filter", "platform_name:'Linux'", "--yes")
			Expect(err).NotTo(HaveOccurred(), out+errOut)

			var queries []hostsRequest
			for _, r := range hs.recorded() {
				if r.Path == hostsCombinedPath {
					queries = append(queries, r)
				}
			}
			Expect(queries).To(HaveLen(2))
			Expect(queries[0].Query.Get("filter")).To(Equal("platform_name:'Linux'"))
			Expect(queries[0].Query.Get("limit")).To(Equal("10000"))
			Expect(queries[0].Query.Has("offset")).To(BeFalse())
			Expect(queries[1].Query.Get("offset")).To(Equal(hostsNextPageCursor))

			Expect(errOut).To(ContainSubstring("4 hosts will be network contained: web-prod-01, WIN-FINANCE-07, mbp-dev-22, db-prod-02"))
			actions := hs.actionRequests()
			Expect(actions).To(HaveLen(1))
			Expect(actions[0].actionIDs()).To(HaveLen(4))
			Expect(out).To(ContainSubstring("db-prod-02"))
		})

		It("batches more than 100 hosts across several calls", func() {
			hs.set(func(s *hostsServer) { s.generatedHosts = 230 })
			out, errOut, err := runHosts(f, stdout, stderr, "contain", "--filter", "tags:'FalconGroupingTags/lab'", "--yes", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), errOut)
			Expect(errOut).To(ContainSubstring("230 hosts will be network contained: lab-000, lab-001, lab-002, lab-003, lab-004 and 225 more"))

			actions := hs.actionRequests()
			Expect(actions).To(HaveLen(3))
			var sent []string
			for i, want := range []int{100, 100, 30} {
				ids := actions[i].actionIDs()
				Expect(ids).To(HaveLen(want))
				sent = append(sent, ids...)
			}
			Expect(sent[0]).To(Equal(generatedHostID(0)))
			Expect(sent[229]).To(Equal(generatedHostID(229)))

			var results []map[string]any
			Expect(json.Unmarshal([]byte(out), &results)).To(Succeed(), out)
			Expect(results).To(HaveLen(230))
			Expect(results[0]).To(HaveKeyWithValue("result", "accepted"))
			Expect(results[0]).To(HaveKeyWithValue("hostname", "lab-000"))
		})

		It("reports per-host failures and exits non-zero with the success count", func() {
			hs.set(func(s *hostsServer) { s.actionFixture = "hosts_action_conflict.json" })
			out, errOut, err := runHosts(f, stdout, stderr, "contain", "--filter", "platform_name:'Linux'", "--yes", "--no-truncate")
			Expect(err).To(MatchError(ContainSubstring("contain: 3 of 4 hosts accepted, 1 not changed")))
			Expect(out).To(MatchRegexp(winFin + `\s+WIN-FINANCE-07\s+contained\s+failed\s+Device ` + winFin + ` is already contained \(code 409\)`))
			Expect(out).To(MatchRegexp(webProd + `\s+web-prod-01\s+normal\s+accepted`))
			Expect(errOut).NotTo(ContainSubstring("Request accepted"))
		})

		It("refuses without --yes when it cannot prompt, and makes no action call", func() {
			_, errOut, err := runHosts(f, stdout, stderr, "contain", "--filter", "platform_name:'Linux'")
			Expect(err).To(MatchError(ContainSubstring("refusing to contain 4 hosts without confirmation")))
			Expect(err).To(MatchError(ContainSubstring("--yes")))
			Expect(errOut).To(ContainSubstring("4 hosts will be network contained"))
			Expect(hs.actionRequests()).To(BeEmpty())
		})

		It("lists affected hosts on --dry-run without calling PerformActionV2", func() {
			out, errOut, err := runHosts(f, stdout, stderr, "uncontain", "--filter", "platform_name:'Linux'", "--dry-run")
			Expect(err).NotTo(HaveOccurred(), errOut)
			Expect(errOut).To(ContainSubstring("4 hosts will have network containment lifted"))
			Expect(out).To(MatchRegexp(winFin + `\s+WIN-FINANCE-07\s+contained\s+dry run`))
			Expect(strings.Count(out, "dry run")).To(Equal(4))
			Expect(hs.actionRequests()).To(BeEmpty())
		})

		It("names the Hosts: Write scope on HTTP 403", func() {
			hs.set(func(s *hostsServer) { s.actionForbidden = true })
			out, _, err := runHosts(f, stdout, stderr, "contain", webProd, "--yes")
			Expect(err).To(MatchError(ContainSubstring("PerformActionV2: access denied (HTTP 403)")))
			Expect(err).To(MatchError(ContainSubstring("Required scope: Hosts: Write")))
			Expect(out).To(BeEmpty())
		})

		It("succeeds with nothing to do when the filter matches no hosts", func() {
			emptyServer := newMockServer([]route{{method: http.MethodGet, prefix: hostsCombinedPath, fixture: "hosts_combined_empty.json"}})
			DeferCleanup(emptyServer.Close)
			ef, eout := newTestFactory(emptyServer)
			eerr := &bytes.Buffer{}
			ef.IOStreams.ErrOut = eerr
			out, errOut, err := runHosts(ef, eout, eerr, "contain", "--filter", "hostname:'none'", "--yes")
			Expect(err).NotTo(HaveOccurred())
			Expect(errOut).To(ContainSubstring("No hosts match the filter"))
			Expect(out).To(BeEmpty())
		})

		DescribeTable("rejects invalid selections before calling the API",
			func(want string, args ...string) {
				_, _, err := runHosts(f, stdout, stderr, args...)
				Expect(err).To(MatchError(ContainSubstring(want)))
				Expect(hs.recorded()).To(BeEmpty())
			},
			Entry("no IDs and no filter", "at least one device ID or --filter", "contain", "--yes"),
			Entry("both IDs and filter", "not both", "contain", webProd, "--filter", "status:'normal'", "--yes"),
			Entry("blank IDs only", "at least one device ID or --filter", "uncontain", " ", "--yes"),
			Entry("malformed FQL", "invalid FQL filter", "contain", "--filter", "hostname", "--yes"),
		)
	})
})
