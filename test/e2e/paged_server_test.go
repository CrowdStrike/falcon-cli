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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
)

// pagedRoute serves a different fixture per value of one query parameter,
// so a spec can walk an offset- or token-paged endpoint page by page.
type pagedRoute struct {
	method string
	prefix string
	// param is the query parameter that selects the page, e.g. "offset" or
	// "after".
	param string
	// pages maps a param value to a fixture. The key "" matches a request
	// without the param. A value with no entry gets HTTP 500, which lets a
	// spec make a later page fail.
	pages map[string]string
}

// requestLog records the query string of every request the mock server
// receives, keyed by path prefix.
type requestLog struct {
	mu      sync.Mutex
	queries map[string][]url.Values
}

// queriesFor returns the recorded queries for requests under prefix, in the
// order they arrived.
func (l *requestLog) queriesFor(prefix string) []url.Values {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]url.Values(nil), l.queries[prefix]...)
}

// paramsFor returns the value of param in each recorded request under prefix.
func (l *requestLog) paramsFor(prefix, param string) []string {
	var vals []string
	for _, q := range l.queriesFor(prefix) {
		vals = append(vals, q.Get(param))
	}
	return vals
}

func (l *requestLog) record(prefix string, q url.Values) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queries[prefix] = append(l.queries[prefix], q)
}

// newPagedMockServer serves paged routes first, then falls back to the plain
// routes of newMockServer. Every matched request is recorded in the log.
func newPagedMockServer(paged []pagedRoute, routes []route) (*httptest.Server, *requestLog) {
	log := &requestLog{queries: map[string][]url.Values{}}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for _, pr := range paged {
			if r.Method != pr.method || !strings.HasPrefix(r.URL.Path, pr.prefix) {
				continue
			}
			q := r.URL.Query()
			log.record(pr.prefix, q)
			fixture, ok := pr.pages[q.Get(pr.param)]
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"errors":[{"code":500,"message":"no fixture for this page"}]}`))
				return
			}
			_, _ = w.Write(mustReadFixture(fixture))
			return
		}
		for _, rt := range routes {
			if r.Method != rt.method || !strings.HasPrefix(r.URL.Path, rt.prefix) {
				continue
			}
			log.record(rt.prefix, r.URL.Query())
			status := rt.status
			if status == 0 {
				status = http.StatusOK
			}
			w.WriteHeader(status)
			_, _ = w.Write(mustReadFixture(rt.fixture))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"message":"not found"}]}`))
	})
	return httptest.NewServer(handler), log
}
