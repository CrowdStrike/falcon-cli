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

// Package cmdtest runs cobra commands in-process against a fake Falcon API,
// for unit tests of the pkg/cmd packages.
package cmdtest

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/spf13/cobra"
)

// Request is one HTTP request the fake API received.
type Request struct {
	Method string
	Path   string
	Query  url.Values
	Body   string
}

// JSON decodes the request body as a JSON object, and fails the test when
// it isn't one.
func (r Request) JSON(t testing.TB) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(r.Body), &body); err != nil {
		t.Fatalf("%s %s body %q: %v", r.Method, r.Path, r.Body, err)
	}
	return body
}

// Recorder wraps an http.Handler and records every request it serves.
type Recorder struct {
	h http.Handler

	mu   sync.Mutex
	reqs []Request
}

// NewRecorder returns a Recorder that serves requests with h.
func NewRecorder(h http.Handler) *Recorder {
	return &Recorder{h: h}
}

// ServeHTTP records r, then hands it to the wrapped handler.
func (rec *Recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))

	rec.mu.Lock()
	rec.reqs = append(rec.reqs, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Body: string(body)})
	rec.mu.Unlock()

	rec.h.ServeHTTP(w, r)
}

// Requests returns the recorded requests whose path starts with prefix, in
// arrival order. An empty prefix returns every request.
func (rec *Recorder) Requests(prefix string) []Request {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	var out []Request
	for _, r := range rec.reqs {
		if strings.HasPrefix(r.Path, prefix) {
			out = append(out, r)
		}
	}
	return out
}

// Env is a Factory wired to a fake API, with stdout and stderr captured
// separately so a test can check that machine-readable output stays clean.
type Env struct {
	Factory *factory.Factory
	Stdout  *bytes.Buffer
	Stderr  *bytes.Buffer
	// Config is what Factory.Config returns. Tests may change it before Run.
	Config config.Config
}

// NewEnv starts a fake Falcon API that serves h and returns an Env whose
// Factory talks to it. Stdin is empty and not a terminal, so commands that
// prompt behave as they do in a script.
func NewEnv(t testing.TB, h http.Handler) *Env {
	t.Helper()
	c := falcontest.NewClient(t, h)
	e := &Env{
		Stdout: &bytes.Buffer{},
		Stderr: &bytes.Buffer{},
		Config: config.Config{ClientID: "test-client-id", ClientSecret: "test-secret"},
	}
	fake := func() (*client.CrowdStrikeAPISpecification, error) { return c, nil }
	e.Factory = &factory.Factory{
		IOStreams: &iostreams.IOStreams{
			In:     io.NopCloser(strings.NewReader("")),
			Out:    e.Stdout,
			ErrOut: e.Stderr,
		},
		Config:             func() (config.Config, error) { return e.Config, nil },
		FalconClient:       fake,
		ParentFalconClient: fake,
	}
	return e
}

// Run executes cmd with args, after clearing any output from a previous run,
// and returns stdout, stderr and the command's error.
func (e *Env) Run(cmd *cobra.Command, args ...string) (stdout, stderr string, err error) {
	e.Stdout.Reset()
	e.Stderr.Reset()
	cmd.SetArgs(args)
	cmd.SetOut(e.Stdout)
	cmd.SetErr(e.Stderr)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err = cmd.Execute()
	return e.Stdout.String(), e.Stderr.String(), err
}

// Routes is a fake API that answers "METHOD /path" with a fixed status and
// JSON body. A request that matches no route gets HTTP 404.
type Routes map[string]Response

// Response is one canned reply from Routes.
type Response struct {
	Status int
	Body   any
}

// OK is a 200 Response with body.
func OK(body any) Response { return Response{Status: http.StatusOK, Body: body} }

// Handler returns an http.Handler that serves the routes. Routes match on the
// exact method and path; the query string is ignored.
func (rs Routes) Handler(t testing.TB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, ok := rs[r.Method+" "+r.URL.Path]
		if !ok {
			falcontest.WriteJSON(t, w, http.StatusNotFound, map[string]any{
				"errors": []map[string]any{{"code": 404, "message": "no route for " + r.Method + " " + r.URL.Path}},
			})
			return
		}
		falcontest.WriteJSON(t, w, resp.Status, resp.Body)
	})
}
