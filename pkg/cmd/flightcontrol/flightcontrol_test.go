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

package flightcontrol

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

const (
	queryChildrenPath    = "/mssp/queries/children/v1"
	childrenEntitiesPath = "/mssp/entities/children/GET/v2"
	acmeCID              = "1111111111111111111111111111111a"
	globexCID            = "2222222222222222222222222222222b"
)

var children = []map[string]any{
	{"child_cid": acmeCID, "child_of": "ffffffffffffffffffffffffffffffff", "checksum": "4f", "name": "Acme Corp", "status": "active", "domains": []string{"acme.example.com"}},
	{"child_cid": globexCID, "child_of": "ffffffffffffffffffffffffffffffff", "checksum": "9c", "name": "Globex Inc", "status": "active", "domains": []string{}},
	{"child_cid": "3333333333333333333333333333333c", "child_of": "ffffffffffffffffffffffffffffffff", "checksum": "07", "name": "Initech", "status": "inactive", "domains": []string{"initech.example.com", "initech.example.org"}},
}

func listRoutes() cmdtest.Routes {
	ids := []string{}
	for _, c := range children {
		ids = append(ids, c["child_cid"].(string)) //nolint:forcetypeassert // test data
	}
	return cmdtest.Routes{
		"GET " + queryChildrenPath: cmdtest.OK(map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"offset": 0, "limit": 100, "total": len(ids)}},
			"resources": ids,
		}),
		"POST " + childrenEntitiesPath: cmdtest.OK(map[string]any{"resources": children}),
	}
}

// getRoutes answers GetChildrenV2 with only Acme Corp, whatever it is sent.
func getRoutes() cmdtest.Routes {
	return cmdtest.Routes{"POST " + childrenEntitiesPath: cmdtest.OK(map[string]any{"resources": children[:1]})}
}

func TestList(t *testing.T) {
	t.Parallel()

	t.Run("table lists every child", func(t *testing.T) {
		t.Parallel()
		env := cmdtest.NewEnv(t, listRoutes().Handler(t))

		out, stderr, err := env.Run(NewFlightControlCmd(env.Factory), "list")
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		for _, s := range []string{"CID", "NAME", "CHECKSUM", "PARENT_CID", "Acme Corp", "Initech", "initech.example.com,initech.example.org"} {
			if !strings.Contains(out, s) {
				t.Errorf("stdout missing %q:\n%s", s, out)
			}
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty", stderr)
		}
	})

	t.Run("json output", func(t *testing.T) {
		t.Parallel()
		env := cmdtest.NewEnv(t, listRoutes().Handler(t))

		out, _, err := env.Run(NewFlightControlCmd(env.Factory), "list", "-o", "json")
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		var got []map[string]any
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%s", err, out)
		}
		if len(got) != 3 || got[0]["child_cid"] != acmeCID || got[0]["checksum"] != "4f" {
			t.Errorf("json = %v", got)
		}
	})

	t.Run("grep filters client-side", func(t *testing.T) {
		t.Parallel()
		env := cmdtest.NewEnv(t, listRoutes().Handler(t))

		out, _, err := env.Run(NewFlightControlCmd(env.Factory), "list", "--grep", "acme")
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		if !strings.Contains(out, "Acme Corp") || strings.Contains(out, "Globex Inc") {
			t.Errorf("stdout = %q, want only Acme Corp", out)
		}
	})

	t.Run("sort-by orders client-side and nothing is sent to the API", func(t *testing.T) {
		t.Parallel()
		rec := cmdtest.NewRecorder(listRoutes().Handler(t))
		env := cmdtest.NewEnv(t, rec)

		out, _, err := env.Run(NewFlightControlCmd(env.Factory), "list", "--sort-by", "-name", "--columns", "name", "--no-headers")
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		if got := strings.Fields(out); !slices.Equal(got, []string{"Initech", "Globex", "Inc", "Acme", "Corp"}) {
			t.Errorf("stdout = %q, want Initech, Globex Inc, Acme Corp", out)
		}
		for _, r := range rec.Requests(queryChildrenPath) {
			if r.Query.Has("sort") {
				t.Errorf("QueryChildren sent sort=%q", r.Query.Get("sort"))
			}
		}
	})

	t.Run("has no --filter or --sort", func(t *testing.T) {
		t.Parallel()
		env := cmdtest.NewEnv(t, listRoutes().Handler(t))

		for _, flag := range []string{"--filter", "--sort"} {
			_, _, err := env.Run(NewFlightControlCmd(env.Factory), "list", flag, "x")
			if err == nil || !strings.Contains(err.Error(), "unknown flag: "+flag) {
				t.Errorf("error = %v, want unknown flag %s", err, flag)
			}
		}
	})
}

func TestGet(t *testing.T) {
	t.Parallel()

	t.Run("normalizes CIDs and sends each once", func(t *testing.T) {
		t.Parallel()
		rec := cmdtest.NewRecorder(getRoutes().Handler(t))
		env := cmdtest.NewEnv(t, rec)

		out, _, err := env.Run(NewFlightControlCmd(env.Factory), "get", strings.ToUpper(acmeCID)+"-4F", acmeCID)
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		if !strings.Contains(out, "Acme Corp") {
			t.Errorf("stdout = %q, want Acme Corp", out)
		}
		reqs := rec.Requests(childrenEntitiesPath)
		if len(reqs) != 1 {
			t.Fatalf("GetChildrenV2 requests = %d, want 1", len(reqs))
		}
		var body struct {
			IDs []string `json:"ids"`
		}
		if err := json.Unmarshal([]byte(reqs[0].Body), &body); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if !slices.Equal(body.IDs, []string{acmeCID}) {
			t.Errorf("ids sent = %v, want [%s]", body.IDs, acmeCID)
		}
		if got := rec.Requests(queryChildrenPath); len(got) != 0 {
			t.Errorf("QueryChildren requests = %d, want 0", len(got))
		}
	})

	t.Run("prints what it found, then fails naming the unknown CIDs", func(t *testing.T) {
		t.Parallel()
		env := cmdtest.NewEnv(t, getRoutes().Handler(t))

		out, _, err := env.Run(NewFlightControlCmd(env.Factory), "get", acmeCID, globexCID)
		if !strings.Contains(out, "Acme Corp") {
			t.Errorf("stdout = %q, want Acme Corp", out)
		}
		if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2") || !strings.Contains(err.Error(), globexCID) {
			t.Errorf("error = %v, want ErrIncomplete naming %s", err, globexCID)
		}
	})

	t.Run("all-unknown CIDs print nothing and are named", func(t *testing.T) {
		t.Parallel()
		// The live API answers 404 with one error per unknown CID.
		h := cmdtest.Routes{"POST " + childrenEntitiesPath: cmdtest.Response{Status: http.StatusNotFound, Body: map[string]any{
			"errors":    []map[string]any{{"code": 404, "id": globexCID, "message": "cid, " + globexCID + ", was not found"}},
			"resources": []any{},
		}}}.Handler(t)
		env := cmdtest.NewEnv(t, h)

		out, _, err := env.Run(NewFlightControlCmd(env.Factory), "get", globexCID, "-o", "json")
		if strings.TrimSpace(out) != "[]" {
			t.Errorf("stdout = %q, want []", out)
		}
		if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 1 IDs did not match any child CID: "+globexCID) {
			t.Errorf("error = %v, want ErrIncomplete naming %s", err, globexCID)
		}
	})

	t.Run("reads CIDs from stdin with -", func(t *testing.T) {
		t.Parallel()
		env := cmdtest.NewEnv(t, getRoutes().Handler(t))
		env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(acmeCID + "\n\n"))

		out, _, err := env.Run(NewFlightControlCmd(env.Factory), "get", "-")
		if err != nil {
			t.Fatalf("error = %v", err)
		}
		if !strings.Contains(out, "Acme Corp") {
			t.Errorf("stdout = %q, want Acme Corp", out)
		}
	})

	t.Run("- with CID arguments is rejected before any request", func(t *testing.T) {
		t.Parallel()
		rec := cmdtest.NewRecorder(getRoutes().Handler(t))
		env := cmdtest.NewEnv(t, rec)

		_, _, err := env.Run(NewFlightControlCmd(env.Factory), "get", "-", acmeCID)
		if err == nil || !strings.Contains(err.Error(), "can't be combined") {
			t.Fatalf("error = %v, want - rejected", err)
		}
		if got := rec.Requests(""); len(got) != 0 {
			t.Errorf("requests = %d, want none", len(got))
		}
	})

	t.Run("values that aren't CIDs are named and rejected before any request", func(t *testing.T) {
		t.Parallel()
		rec := cmdtest.NewRecorder(getRoutes().Handler(t))
		env := cmdtest.NewEnv(t, rec)

		_, _, err := env.Run(NewFlightControlCmd(env.Factory), "get", acmeCID, "not-a-cid", acmeCID[:31], acmeCID+"-zz")
		if err == nil {
			t.Fatal("error = nil, want the bad values named")
		}
		for _, want := range []string{"not a CID", "not-a-cid", acmeCID[:31] + ",", acmeCID + "-zz"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error = %q, want it to contain %q", err, want)
			}
		}
		if got := rec.Requests(""); len(got) != 0 {
			t.Errorf("requests = %d, want none", len(got))
		}
	})

	t.Run("a bad CID on stdin is rejected too", func(t *testing.T) {
		t.Parallel()
		rec := cmdtest.NewRecorder(getRoutes().Handler(t))
		env := cmdtest.NewEnv(t, rec)
		env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(acmeCID + "\n  bogus  \n"))

		_, _, err := env.Run(NewFlightControlCmd(env.Factory), "get", "-")
		if err == nil || !strings.Contains(err.Error(), "not a CID") || !strings.HasSuffix(err.Error(), ": bogus") {
			t.Errorf("error = %v, want bogus named", err)
		}
		if got := rec.Requests(""); len(got) != 0 {
			t.Errorf("requests = %d, want none", len(got))
		}
	})

	t.Run("blank CIDs are rejected before any request", func(t *testing.T) {
		t.Parallel()
		rec := cmdtest.NewRecorder(getRoutes().Handler(t))
		env := cmdtest.NewEnv(t, rec)

		_, _, err := env.Run(NewFlightControlCmd(env.Factory), "get", " ")
		if err == nil || !strings.Contains(err.Error(), "at least one non-empty CID") {
			t.Fatalf("error = %v", err)
		}
		if got := rec.Requests(""); len(got) != 0 {
			t.Errorf("requests = %d, want none", len(got))
		}
	})
}

// TestParentClient checks that both commands use ParentFalconClient, which
// ignores the member CID, rather than FalconClient.
func TestParentClient(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"list"}, {"get", acmeCID}} {
		t.Run(args[0], func(t *testing.T) {
			t.Parallel()
			env := cmdtest.NewEnv(t, listRoutes().Handler(t))
			env.Factory.ParentFalconClient = env.Factory.FalconClient
			env.Factory.FalconClient = func() (*client.CrowdStrikeAPISpecification, error) {
				return nil, errors.New("member-CID client used")
			}

			out, _, err := env.Run(NewFlightControlCmd(env.Factory), args...)
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if !strings.Contains(out, "Acme Corp") {
				t.Errorf("stdout = %q, want the children", out)
			}
		})
	}
}
