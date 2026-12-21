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
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	gofalcon "github.com/crowdstrike/gofalcon/falcon"
)

// writeConfig writes a config file with the given YAML into a new HOME, and
// returns that HOME.
func writeConfig(yaml string) string {
	GinkgoHelper()
	home := testHome()
	Expect(os.WriteFile(filepath.Join(home, ".falcon", "config.yaml"), []byte(yaml), 0o600)).To(Succeed())
	return home
}

// profileYAML is a config profile with the suite's credentials.
func profileYAML(name string) string {
	s := fmt.Sprintf("%s:\n  client_id: %s\n  client_secret: %s\n", name, os.Getenv("FALCON_CLIENT_ID"), os.Getenv("FALCON_CLIENT_SECRET"))
	if c := os.Getenv("FALCON_CLOUD"); c != "" {
		s += "  cloud: " + c + "\n"
	}
	if u := os.Getenv("FALCON_BASE_URL"); u != "" {
		s += "  base_url: " + u + "\n"
	}
	if m := os.Getenv("FALCON_MEMBER_CID"); m != "" {
		s += "  member_cid: " + m + "\n"
	}
	return s
}

// discoveredCloud returns the cloud region of the suite's API client, so a
// spec can set FALCON_CLOUD and skip autodiscovery.
func discoveredCloud(ctx context.Context) string {
	GinkgoHelper()
	cloud := gofalcon.Cloud("autodiscover")
	err := cloud.Autodiscover(ctx, os.Getenv("FALCON_CLIENT_ID"), os.Getenv("FALCON_CLIENT_SECRET"))
	Expect(err).NotTo(HaveOccurred(), "could not autodiscover the cloud of the API client")
	return cloud.String()
}

// noCreds removes the suite's credentials from a command's environment.
func noCreds(c *cmd) *cmd {
	for _, k := range []string{"FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_CLOUD", "FALCON_BASE_URL", "FALCON_MEMBER_CID"} {
		c.withEnv(k, "")
	}
	return c
}

var _ = Describe("auth and config", Label("auth"), func() {
	It("asks for credentials when there are none, with exit status 4", func(ctx SpecContext) {
		res := noCreds(falcon("hosts", "list", "--limit", "1")).failsWith(ctx, 4, "Authentication is required")
		Expect(res.Stderr).NotTo(ContainSubstring("Usage:"))
	})

	It("runs version and help without credentials", func(ctx SpecContext) {
		noCreds(falcon("version")).ok(ctx)
		noCreds(falcon("alerts", "--help")).ok(ctx)
		noCreds(falcon("completion", "zsh")).ok(ctx)
	})

	It("reports a bad secret once, without the secret, with exit status 4", func(ctx SpecContext) {
		res := falcon("hosts", "list", "--limit", "1").withEnv("FALCON_CLIENT_SECRET", "not-the-secret").failsWith(ctx, 4, "403")
		Expect(res.Stderr).NotTo(ContainSubstring("not-the-secret"))
		Expect(strings.Count(res.Stderr, "Error:")).To(Equal(1))
		Expect(res.Stderr).NotTo(ContainSubstring("Usage:"))
	})

	It("reports a bad secret with exit status 4 when the cloud is set", func(ctx SpecContext) {
		cloud := os.Getenv("FALCON_CLOUD")
		if cloud == "" || cloud == "autodiscover" {
			cloud = discoveredCloud(ctx)
		}
		falcon("hosts", "list", "--limit", "1").
			withEnv("FALCON_CLIENT_SECRET", "not-the-secret").
			withEnv("FALCON_CLOUD", cloud).failsWith(ctx, 4, "cannot fetch token")
	})

	It("prints the usage after a usage error, with exit status 1", func(ctx SpecContext) {
		res := noCreds(falcon("hosts", "list", "--bogus")).fails(ctx, "unknown flag: --bogus")
		Expect(res.Stderr).To(ContainSubstring("Usage:"))
		Expect(strings.Count(res.Stderr, "Error:")).To(Equal(1))
	})

	It("reads credentials from the falcon section of the config file", func(ctx SpecContext) {
		home := writeConfig(profileYAML("falcon"))
		noCreds(falcon("hosts", "list", "--limit", "1").inHome(home)).records(ctx)
	})

	It("reads credentials from --profile", func(ctx SpecContext) {
		home := writeConfig("falcon:\n  client_id: wrong\n  client_secret: wrong\n" + profileYAML("e2e"))
		noCreds(falcon("hosts", "list", "--limit", "1", "--profile", "e2e").inHome(home)).records(ctx)
		noCreds(falcon("hosts", "list", "--limit", "1").inHome(home).withEnv("FALCON_PROFILE", "e2e")).records(ctx)
	})

	It("gives flags precedence over the environment", func(ctx SpecContext) {
		falcon("hosts", "list", "--limit", "1",
			"--client-id", os.Getenv("FALCON_CLIENT_ID"), "--client-secret", os.Getenv("FALCON_CLIENT_SECRET")).
			withEnv("FALCON_CLIENT_ID", "wrong").
			withEnv("FALCON_CLIENT_SECRET", "wrong").records(ctx)
	})

	It("gives the environment precedence over the config file", func(ctx SpecContext) {
		home := writeConfig("falcon:\n  client_id: wrong\n  client_secret: wrong\n")
		falcon("hosts", "list", "--limit", "1").inHome(home).records(ctx)
	})

	It("rejects an unknown --output value before it calls the API", func(ctx SpecContext) {
		noCreds(falcon("hosts", "list", "-o", "josn")).fails(ctx, `invalid argument "josn" for "-o, --output"`)
	})

	It("refuses a write without --yes when it can't prompt, before it calls the API", func(ctx SpecContext) {
		res := falcon("cloud-groups", "delete", "--ids", "not-a-real-id").fails(ctx, "re-run with --yes")
		Expect(res.Stderr).NotTo(ContainSubstring("Deleted"))
	})

	It("fails clearly on a config file that is not YAML", func(ctx SpecContext) {
		home := writeConfig("falcon: [unclosed\n")
		falcon("hosts", "list", "--limit", "1").inHome(home).fails(ctx, "reading config file")
	})

	It("rejects an unknown credential_store only for commands that need credentials", func(ctx SpecContext) {
		home := writeConfig("falcon:\n  client_id: id\n  credential_store: bogus\n")
		noCreds(falcon("hosts", "list", "--limit", "1").inHome(home)).fails(ctx, `credential_store "bogus"`)
		noCreds(falcon("version").inHome(home)).ok(ctx)
		// auth config can still fix it. With a new secret, a move to the
		// file store doesn't read the keychain.
		noCreds(falcon("auth", "config", "--client-secret", "s", "--credential-store", "file").inHome(home)).ok(ctx)
		data, err := os.ReadFile(filepath.Join(home, ".falcon", "config.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(data)).NotTo(ContainSubstring("credential_store"))
	})

	// These specs stop before any cloud request, so they need no cloud
	// credentials.
	It("saves a vault with auth config and checks it before a command runs", func(ctx SpecContext) {
		home := testHome()
		// A vault flag alone doesn't choose the vault store.
		noCreds(falcon("auth", "config", "--oci-vault-name", "v", "--oci-compartment-id", "c").inHome(home)).
			fails(ctx, "needs --credential-store vault")
		noCreds(falcon("auth", "config", "--credential-store", "vault", "--oci-vault-name", "v", "--oci-compartment-id", "c").inHome(home)).ok(ctx)
		data, err := os.ReadFile(filepath.Join(home, ".falcon", "config.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(data)).To(Equal("falcon:\n  credential_store: vault\n  oci_vault_name: v\n  oci_compartment_id: c\n"))

		// A vault flag for a second provider is an error, not a guess.
		noCreds(falcon("hosts", "list", "--limit", "1", "--gcp-project-id", "p").inHome(home)).
			failsWith(ctx, 1, "more than one vault are set (gcp, oci)")
		noCreds(falcon("version").inHome(home)).ok(ctx)
	})

	It("reads a vault only with credential_store: vault", func(ctx SpecContext) {
		home := writeConfig("falcon:\n  client_id: id\n  credential_store: keychain\n")
		noCreds(falcon("hosts", "list", "--limit", "1").inHome(home).withEnv("FALCON_AZURE_VAULT_NAME", "kv")).
			failsWith(ctx, 1, "credential_store is keychain")
		noCreds(falcon("hosts", "list", "--limit", "1", "--gcp-project-id", "p").inHome(testHome())).
			failsWith(ctx, 1, "credential_store is not set")
	})
})
