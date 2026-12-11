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

package config

import (
	"testing"
	"time"

	httptransport "github.com/go-openapi/runtime/client"
	"github.com/spf13/viper"
)

func TestAPIConfig_Retry(t *testing.T) {
	t.Parallel()
	a := Config{ClientID: "id", ClientSecret: "secret"}.APIConfig("")
	b := Config{ClientID: "id", ClientSecret: "secret"}.APIConfig("")

	if a.RetryConfig == nil {
		t.Fatal("RetryConfig is nil, want retries enabled")
	}
	if a.RetryConfig == b.RetryConfig {
		t.Error("APIConfig calls share one RetryConfig, want a copy each")
	}
	if a.RetryConfig.MaxTries < 2 {
		t.Errorf("MaxTries = %d, want at least one retry", a.RetryConfig.MaxTries)
	}

	// Every attempt shares the per-request timeout, so the longest possible
	// waits must leave room for the final attempt.
	var worstWait time.Duration
	for range a.RetryConfig.MaxTries - 1 {
		worstWait += a.RetryConfig.MaxInterval
	}
	if budget := httptransport.DefaultTimeout; worstWait >= budget*3/4 {
		t.Errorf("worst-case retry wait %s leaves too little of the %s request timeout", worstWait, budget)
	}
}

func TestPageSize(t *testing.T) {
	viper.Set("profile", "pagetest")
	t.Cleanup(func() { viper.Set("profile", ""); viper.Set("pagetest.page_size", nil) })

	t.Setenv("FALCON_PAGE_SIZE", "")
	if got := PageSize(); got != DefaultPageSize {
		t.Errorf("PageSize() = %d, want the default %d", got, DefaultPageSize)
	}
	viper.Set("pagetest.page_size", 50)
	if got := PageSize(); got != 50 {
		t.Errorf("PageSize() = %d, want 50 from the profile", got)
	}
	t.Setenv("FALCON_PAGE_SIZE", "12")
	if got := PageSize(); got != 12 {
		t.Errorf("PageSize() = %d, want 12: FALCON_PAGE_SIZE wins over the profile", got)
	}
	t.Setenv("FALCON_PAGE_SIZE", "zero")
	if got := PageSize(); got != 50 {
		t.Errorf("PageSize() = %d, want 50: an invalid FALCON_PAGE_SIZE is ignored", got)
	}
}
