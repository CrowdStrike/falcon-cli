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

package vault

import (
	"context"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"
)

var want = []string{"client_id", "client_secret", "cid", "member_cid", "cloud", "base_url", "page_size"}

func TestLocatorProvider(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		loc     Locator
		want    string
		wantErr string
	}{
		{name: "none", wantErr: "no vault is set"},
		{name: "aws", loc: Locator{AWSSecretName: "s", AWSSecretRegion: "us-east-1"}, want: ProviderAWS},
		{name: "aws without a region", loc: Locator{AWSSecretName: "s"}, want: ProviderAWS},
		{name: "aws region alone", loc: Locator{AWSSecretRegion: "us-east-1"}, wantErr: "aws vault: set aws_secret_name"},
		{name: "azure", loc: Locator{AzureVaultName: "kv"}, want: ProviderAzure},
		{name: "azure identity alone", loc: Locator{AzureManagedIdentityClientID: "id"}, wantErr: "azure vault: set azure_vault_name"},
		{name: "gcp", loc: Locator{GCPProjectID: "p"}, want: ProviderGCP},
		{name: "oci", loc: Locator{OCIVaultName: "v", OCICompartmentID: "c"}, want: ProviderOCI},
		{name: "oci without a compartment", loc: Locator{OCIVaultName: "v"}, wantErr: "oci vault: set oci_compartment_id"},
		{name: "oci compartment alone", loc: Locator{OCICompartmentID: "c"}, wantErr: "oci vault: set oci_vault_name"},
		{name: "two providers", loc: Locator{AWSSecretName: "s", GCPProjectID: "p"}, wantErr: "more than one vault are set (aws, gcp)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.loc.Provider()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Provider() = %q, %v; want an error containing %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("Provider() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
	if _, err := (Locator{}).Provider(); !errors.Is(err, ErrNoVault) {
		t.Errorf("empty Locator: error = %v, want ErrNoVault", err)
	}
}

func TestNewLocatorTrims(t *testing.T) {
	t.Parallel()
	loc := NewLocator(func(key string) string {
		if key == KeyGCPProjectID {
			return "  proj \n"
		}
		return ""
	})
	if loc.GCPProjectID != "proj" {
		t.Errorf("GCPProjectID = %q, want %q", loc.GCPProjectID, "proj")
	}
	for _, p := range Providers {
		for _, key := range ProviderKeys[p] {
			l := NewLocator(func(k string) string {
				if k == key {
					return "x"
				}
				return ""
			})
			if l.Get(key) != "x" {
				t.Errorf("NewLocator doesn't round-trip %s", key)
			}
		}
	}
}

func TestNormalize(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"FALCON-CLIENT-ID":     "client_id",
		"falcon_client_secret": "client_secret",
		"Falcon-Member-CID":    "member_cid",
		"client-id":            "client_id",
		"cloud":                "cloud",
		" FALCON_PAGE_SIZE ":   "page_size",
		"falconcloud":          "falconcloud",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPick(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		names         []string
		requirePrefix bool
		want          map[string]string
		wantErr       string
	}{
		{
			name:          "prefixed names only",
			names:         []string{"falcon-client-id", "FALCON_CLIENT_SECRET", "client-id", "db-password", "falcon-unknown"},
			requirePrefix: true,
			want:          map[string]string{"client_id": "falcon-client-id", "client_secret": "FALCON_CLIENT_SECRET"},
		},
		{
			name:  "JSON keys need no prefix",
			names: []string{"client_id", "FALCON_CLOUD", "other"},
			want:  map[string]string{"client_id": "client_id", "cloud": "FALCON_CLOUD"},
		},
		{
			name:          "two names for one setting",
			names:         []string{"falcon-client-id", "FALCON_CLIENT_ID"},
			requirePrefix: true,
			wantErr:       "name the setting client_id",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := pick(tt.names, want, tt.requirePrefix)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("pick() error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !maps.Equal(got, tt.want) {
				t.Fatalf("pick() = %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestParseJSONSettings(t *testing.T) {
	t.Parallel()
	const secret = "do-not-print-me"
	tests := []struct {
		name    string
		data    string
		want    map[string]string
		wantErr string
	}{
		{
			name: "installer-style keys",
			data: `{"FALCON_CLIENT_ID": " id ", "falcon-client-secret": "` + secret + `", "FALCON_PAGE_SIZE": 50, "unrelated": "x"}`,
			want: map[string]string{"client_id": "id", "client_secret": secret, "page_size": "50"},
		},
		{name: "null is unset", data: `{"client_id": null}`, want: map[string]string{}},
		{name: "a blank value", data: `{"client_id": "  ", "client_secret": "` + secret + `"}`, wantErr: `"client_id" is empty`},
		{name: "an empty value", data: `{"FALCON_CLOUD": ""}`, wantErr: `"FALCON_CLOUD" is empty`},
		{name: "not JSON", data: secret, wantErr: "is not a JSON object"},
		{name: "a JSON array", data: `["` + secret + `"]`, wantErr: "is not a JSON object"},
		{name: "a nested object", data: `{"cloud": {"x": 1}}`, wantErr: `"cloud" must be a string`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseJSONSettings(tt.data, want, "secret")
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("the error quotes the secret value: %v", err)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseJSONSettings() error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !maps.Equal(got, tt.want) {
				t.Fatalf("parseJSONSettings() = %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestCollect(t *testing.T) {
	t.Parallel()
	store := map[string]string{"falcon-client-id": "id\n", "FALCON_CLIENT_SECRET": "s", "db-password": "never-read"}
	var mu sync.Mutex
	var read []string
	get := func(_ context.Context, name string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		read = append(read, name)
		return store[name], nil
	}
	names := []string{"db-password", "falcon-client-id", "FALCON_CLIENT_SECRET"}
	got, err := collect(context.Background(), names, want, get)
	if err != nil {
		t.Fatal(err)
	}
	if w := map[string]string{"client_id": "id", "client_secret": "s"}; !maps.Equal(got, w) {
		t.Errorf("collect() = %v, want %v", got, w)
	}
	for _, name := range read {
		if name == "db-password" {
			t.Error("collect read a secret without the falcon prefix")
		}
	}

	errDenied := errors.New("denied")
	_, err = collect(context.Background(), names, want, func(context.Context, string) (string, error) { return "", errDenied })
	if !errors.Is(err, errDenied) {
		t.Errorf("collect() error = %v, want %v", err, errDenied)
	}
}

// TestCollectBlank checks that a blank secret is an error that names it,
// rather than a value that overrides the config file.
func TestCollectBlank(t *testing.T) {
	t.Parallel()
	store := map[string]string{"falcon-client-id": "id", "falcon-client-secret": " \n\t"}
	get := func(_ context.Context, name string) (string, error) { return store[name], nil }
	_, err := collect(context.Background(), []string{"falcon-client-id", "falcon-client-secret"}, want, get)
	if err == nil || !strings.Contains(err.Error(), `secret "falcon-client-secret" is empty`) {
		t.Errorf("collect() error = %v, want it to name the blank secret", err)
	}
}

// TestCollectConcurrent checks that the reads overlap: each get waits until
// every get has started, so sequential reads would deadlock until the
// context times out.
func TestCollectConcurrent(t *testing.T) {
	t.Parallel()
	names := []string{"falcon-client-id", "falcon-client-secret", "falcon-cid", "falcon-cloud"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var started sync.WaitGroup
	started.Add(len(names))
	allStarted := make(chan struct{})
	go func() { started.Wait(); close(allStarted) }()
	get := func(ctx context.Context, name string) (string, error) {
		started.Done()
		select {
		case <-allStarted:
			return "v-" + name, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	got, err := collect(ctx, names, want, get)
	if err != nil {
		t.Fatalf("collect() error = %v, want the reads to run concurrently", err)
	}
	if len(got) != len(names) {
		t.Errorf("collect() = %v, want %d settings", got, len(names))
	}
}

func TestWithContext(t *testing.T) {
	t.Parallel()
	got, err := withContext(context.Background(), func() (string, error) { return "ok", nil })
	if got != "ok" || err != nil {
		t.Errorf("withContext() = %q, %v; want ok", got, err)
	}

	// A lookup that never returns, like the instance principal lookup
	// outside OCI, must still give up when the context ends.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	start := time.Now()
	_, err = withContext(ctx, func() (string, error) { <-block; return "late", nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("withContext() error = %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("withContext() returned after %s, want soon after the deadline", d)
	}
}

// withSource makes Fetch use fetch for every provider. Tests that call it
// don't run in parallel.
func withSource(t *testing.T, fetch func(context.Context, []string) (map[string]string, error)) *string {
	t.Helper()
	var got string
	prev := newSource
	newSource = func(provider string, _ Locator) source {
		got = provider
		return source{describe: "fake " + provider, fetch: fetch}
	}
	t.Cleanup(func() { newSource = prev })
	return &got
}

func TestFetch(t *testing.T) {
	provider := withSource(t, func(_ context.Context, w []string) (map[string]string, error) {
		if len(w) != len(want) {
			t.Errorf("fetch asked for %v, want %v", w, want)
		}
		return map[string]string{"client_id": "id"}, nil
	})
	got, err := Fetch(context.Background(), Locator{AzureVaultName: "kv"}, want)
	if err != nil || got["client_id"] != "id" || *provider != ProviderAzure {
		t.Fatalf("Fetch() = %v, %v via %q; want client_id from azure", got, err, *provider)
	}

	if _, err := Fetch(context.Background(), Locator{}, want); !errors.Is(err, ErrNoVault) {
		t.Errorf("Fetch() with no vault: error = %v, want ErrNoVault", err)
	}
}

func TestFetchEmpty(t *testing.T) {
	withSource(t, func(context.Context, []string) (map[string]string, error) { return map[string]string{}, nil })
	_, err := Fetch(context.Background(), Locator{GCPProjectID: "p"}, want)
	if err == nil || !strings.Contains(err.Error(), "holds no Falcon settings: name its secrets falcon-client-id") {
		t.Errorf("Fetch() error = %v, want the naming hint", err)
	}
	_, err = Fetch(context.Background(), Locator{AWSSecretName: "s"}, want)
	if err == nil || !strings.Contains(err.Error(), "must be a JSON object") {
		t.Errorf("Fetch() error = %v, want the JSON hint", err)
	}
}

func TestFetchTimeout(t *testing.T) {
	prev := Timeout
	Timeout = 10 * time.Millisecond
	t.Cleanup(func() { Timeout = prev })
	withSource(t, func(ctx context.Context, _ []string) (map[string]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	_, err := Fetch(context.Background(), Locator{GCPProjectID: "p"}, want)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "did not answer within") {
		t.Errorf("Fetch() error = %v, want a timeout", err)
	}
}

func TestAzureVaultURL(t *testing.T) {
	t.Parallel()
	if got := azureVaultURL("kv"); got != "https://kv.vault.azure.net/" {
		t.Errorf("azureVaultURL(kv) = %q", got)
	}
	if got := azureVaultURL("https://kv.vault.usgovcloudapi.net/"); got != "https://kv.vault.usgovcloudapi.net/" {
		t.Errorf("azureVaultURL(url) = %q", got)
	}
}
