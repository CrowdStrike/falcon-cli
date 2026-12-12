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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// commandTimeout is the longest one falcon command may run.
const commandTimeout = 2 * time.Minute

// passEnv are the variables a command gets from the test's environment. All
// other FALCON_* variables (FALCON_PROFILE, FALCON_PAGE_SIZE, ...) stay out,
// so the developer's shell can't change the result.
var passEnv = []string{
	"FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_CLOUD", "FALCON_BASE_URL", "FALCON_MEMBER_CID",
	"PATH", "TMPDIR", "SYSTEMROOT", // SYSTEMROOT: Go's net stack needs it on Windows.
}

// result is what one falcon command did.
type result struct {
	Args   []string
	Stdout []byte
	Stderr string
	Code   int
}

// cmd is one falcon command to run. Build it with falcon(), then call run,
// ok or fails.
type cmd struct {
	args  []string
	env   map[string]string
	home  string
	stdin string
}

// falcon starts a command line for the binary under test.
func falcon(args ...string) *cmd {
	return &cmd{args: args, env: map[string]string{}}
}

// withEnv sets an environment variable for the command. An empty value
// removes a variable that passEnv would copy.
func (c *cmd) withEnv(k, v string) *cmd {
	c.env[k] = v
	return c
}

// inHome runs the command with HOME set to home, for specs that write a
// config file there.
func (c *cmd) inHome(home string) *cmd {
	c.home = home
	return c
}

// withStdin gives the command this text on stdin, for commands that read
// IDs from "-".
func (c *cmd) withStdin(s string) *cmd {
	c.stdin = s
	return c
}

// run runs the command and returns what it did. It fails the spec on a
// panic or a timeout, and on nothing else.
func (c *cmd) run(ctx context.Context) result {
	GinkgoHelper()
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	home := c.home
	if home == "" {
		// Not testHome: run is also called from DeferCleanup, where Ginkgo
		// doesn't allow a new cleanup, so remove the directory here.
		dir, err := os.MkdirTemp("", "falcon-e2e-home-")
		Expect(err).NotTo(HaveOccurred())
		defer os.RemoveAll(dir)
		home = dir
	}
	env := []string{"HOME=" + home, "USERPROFILE=" + home}
	for _, k := range passEnv {
		if _, set := c.env[k]; set {
			continue
		}
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range c.env {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}

	var stdout, stderr bytes.Buffer
	// #nosec G204 G702 -- the binary is the one the suite built, and the specs
	// choose the arguments.
	x := exec.CommandContext(ctx, binPath, c.args...)
	x.Env = env
	x.Stdin = strings.NewReader(c.stdin)
	x.Stdout = &stdout
	x.Stderr = &stderr
	err := x.Run()

	res := result{Args: c.args, Stdout: stdout.Bytes(), Stderr: stderr.String()}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.Code = exitErr.ExitCode()
	default:
		Fail(fmt.Sprintf("falcon %s: %v", shown(c.args), err))
	}
	Expect(ctx.Err()).NotTo(HaveOccurred(), "falcon %s did not finish in %s", shown(c.args), commandTimeout)

	// Log the command and stderr. Stdout stays out of the log, because it
	// is tenant data.
	fmt.Fprintf(GinkgoWriter, "$ falcon %s  (exit %d)\n", shown(c.args), res.Code)
	if res.Stderr != "" {
		fmt.Fprintf(GinkgoWriter, "%s\n", redact(strings.TrimRight(res.Stderr, "\n")))
	}

	Expect(res.Stderr).NotTo(ContainSubstring("panic:"), "falcon %s panicked", shown(c.args))
	Expect(res.Stderr).NotTo(ContainSubstring("goroutine "), "falcon %s panicked", shown(c.args))
	return res
}

// ok runs the command, skips the spec when the tenant or API client can't
// use the API, and otherwise requires exit status 0. It returns stdout and
// stderr.
func (c *cmd) ok(ctx context.Context) result {
	GinkgoHelper()
	res := c.run(ctx)
	if res.Code != 0 {
		skipIfUnavailable(res)
	}
	Expect(res.Code).To(BeZero(), "falcon %s failed:\n%s", shown(res.Args), res.Stderr)
	return res
}

// fails runs the command and requires exit status 1 and a single error
// line that contains want. It also requires that the usage text is not
// printed, because the error is not a usage mistake.
func (c *cmd) fails(ctx context.Context, want string) result {
	GinkgoHelper()
	res := c.run(ctx)
	Expect(res.Code).To(Equal(1), "falcon %s: want exit status 1", shown(res.Args))
	Expect(res.Stderr).To(ContainSubstring(want))
	Expect(strings.Count(res.Stderr, "Error:")).To(Equal(1), "the error is printed more than once:\n%s", res.Stderr)
	Expect(res.Stderr).NotTo(ContainSubstring("Usage:"), "a runtime error printed the usage text")
	return res
}

// records runs the command with --output json and returns the list it
// printed. It requires a JSON array, so that scripts can always iterate.
func (c *cmd) records(ctx context.Context) []map[string]any {
	GinkgoHelper()
	c.args = append(c.args, "--output", "json")
	return mustRecords(c.ok(ctx))
}

// mustRecords parses the JSON array on the stdout of res. It requires an
// array, not null, so that scripts can always iterate over it.
func mustRecords(res result) []map[string]any {
	GinkgoHelper()
	var list []map[string]any
	Expect(json.Unmarshal(res.Stdout, &list)).To(Succeed(), "falcon %s: stdout is not a JSON array", shown(res.Args))
	Expect(list).NotTo(BeNil(), "falcon %s printed null, want [] for no results", shown(res.Args))
	return list
}

// shown is the command line for logs and failure messages, with secrets
// replaced by "***".
func shown(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		switch {
		case i > 0 && (args[i-1] == "--client-secret" || args[i-1] == "-s"):
			out[i] = "***"
		default:
			out[i] = redact(a)
		}
	}
	return strings.Join(out, " ")
}

// redact replaces the client secret in s with "***".
func redact(s string) string {
	if secret := os.Getenv("FALCON_CLIENT_SECRET"); secret != "" {
		return strings.ReplaceAll(s, secret, "***")
	}
	return s
}

// unavailable are the messages the CLI prints when the API client lacks a
// scope or the tenant lacks a feature. Tenants differ in both, and neither
// is a fault in the CLI.
var unavailable = []string{"access denied (HTTP 403)", "feature not available (HTTP 404)"}

// skipIfUnavailable skips the spec when res failed because the tenant or
// the API client can't use the API. With FALCON_E2E_STRICT=1 it fails the
// spec instead, so that a wrong endpoint (also a 404) can't hide as a skip.
func skipIfUnavailable(res result) {
	GinkgoHelper()
	for _, msg := range unavailable {
		if strings.Contains(res.Stderr, msg) {
			line, _, _ := strings.Cut(strings.TrimSpace(res.Stderr), "\n")
			if strict {
				Fail("FALCON_E2E_STRICT: " + line)
			}
			Skip(line)
		}
	}
}

// needData skips the spec when the tenant has too little data for it. With
// FALCON_E2E_STRICT=1 it fails the spec instead, because the team test
// tenant is expected to have the data.
func needData(have, want int, what string) {
	GinkgoHelper()
	if have >= want {
		return
	}
	msg := fmt.Sprintf("the tenant has %d %s, the spec needs %d", have, what, want)
	if strict {
		Fail("FALCON_E2E_STRICT: " + msg)
	}
	Skip(msg)
}

// str returns the string field key of a JSON record.
func str(rec map[string]any, key string) string {
	GinkgoHelper()
	v, ok := rec[key]
	Expect(ok).To(BeTrue(), "the record has no %q field", key)
	s, ok := v.(string)
	Expect(ok).To(BeTrue(), "field %q is %T, not a string", key, v)
	return s
}

// field returns field key of every record.
func field(list []map[string]any, key string) []string {
	GinkgoHelper()
	out := make([]string, 0, len(list))
	for _, rec := range list {
		out = append(out, str(rec, key))
	}
	return out
}

// lines splits stdout into its non-empty lines.
func lines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// token returns the value after flag (for example --after or --offset) in
// the next-page hint on stderr, or "" when there is no hint.
func token(stderr, flag string) string {
	m := regexp.MustCompile(regexp.QuoteMeta(flag) + `\s+(\S+)`).FindStringSubmatch(stderr)
	if m == nil {
		return ""
	}
	return m[1]
}
