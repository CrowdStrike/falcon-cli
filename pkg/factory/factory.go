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
package factory

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/crowdstrike/falcon-cli/pkg/keychain"
	"github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

type Factory struct {
	IOStreams *iostreams.IOStreams

	// Context is used for the token requests of the clients FalconClient
	// builds, so a cancelled command stops them. cli.Run sets it; when it is
	// nil they use context.Background.
	Context context.Context

	Config       func() (config.Config, error)
	FalconClient func() (*client.CrowdStrikeAPISpecification, error)
	// ParentFalconClient returns a client authenticated as the parent CID,
	// ignoring any configured Flight Control member CID. Commands that
	// inspect the parent's child CIDs use it so that a wrong member CID
	// does not lock them out.
	ParentFalconClient func() (*client.CrowdStrikeAPISpecification, error)
}

func New(appVersion string) *Factory {
	f := &Factory{
		Config: configFunc(),
	}

	f.FalconClient = falconClientFunc(f, appVersion, false) // Depends on Config
	f.ParentFalconClient = falconClientFunc(f, appVersion, true)
	f.IOStreams = ioStreams()

	return f
}

func configFunc() func() (config.Config, error) {
	// Some commands build more than one client, so remember each keychain
	// answer and ask the OS (and the user, if it prompts) once per run.
	var mu sync.Mutex
	secrets := map[string]string{}
	get := func(account string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if s, ok := secrets[account]; ok {
			return s, nil
		}
		s, err := keychain.Get(account)
		if err != nil {
			return "", err
		}
		secrets[account] = s
		return s, nil
	}

	return func() (config.Config, error) {
		cfg, err := config.NewConfig()
		if err != nil {
			return cfg, err
		}
		return withKeychainSecret(cfg, get)
	}
}

// withKeychainSecret reads the client secret from the OS keychain when the
// section that holds it sets credential_store: keychain and no flag, env var
// or client_secret in the file set one. Without a client ID there is nothing
// to authenticate, so the keychain isn't read.
func withKeychainSecret(cfg config.Config, get func(string) (string, error)) (config.Config, error) {
	if cfg.CredentialStore != config.CredentialStoreKeychain || cfg.ClientSecret != "" || cfg.ClientID == "" {
		return cfg, nil
	}
	secret, err := get(cfg.SecretSection)
	if err != nil {
		return cfg, fmt.Errorf("%w (credential_store is keychain in section %q; run 'falcon auth config' to save the secret again)",
			err, cfg.SecretSection)
	}
	cfg.ClientSecret = secret
	return cfg, nil
}

// falconClientFunc returns a function that builds a gofalcon client from
// the current config. With parentOnly it ignores the configured member CID.
func falconClientFunc(f *Factory, appVersion string, parentOnly bool) func() (*client.CrowdStrikeAPISpecification, error) {
	return func() (*client.CrowdStrikeAPISpecification, error) {
		apiCfg, err := apiConfig(f, appVersion, parentOnly)
		if err != nil {
			return nil, err
		}
		return falcon.NewClient(apiCfg)
	}
}

// apiConfig builds the gofalcon config for falconClientFunc. With parentOnly
// it clears the member CID, so the token is issued for the parent CID.
func apiConfig(f *Factory, appVersion string, parentOnly bool) (*falcon.ApiConfig, error) {
	cfg, err := f.Config()
	if err != nil {
		return nil, err
	}
	if parentOnly {
		cfg.MemberCID = ""
	}

	apiCfg := cfg.APIConfig(appVersion)
	if f.Context != nil {
		apiCfg.Context = f.Context
	}
	return apiCfg, nil
}

func ioStreams() *iostreams.IOStreams {
	i := &iostreams.IOStreams{}
	io := i.NewIOStreams()

	// check if env var FALCON_DIABLE_PROMPT is set to true || TRUE
	if strings.EqualFold(os.Getenv("FALCON_DISABLE_PROMPT"), "true") {
		io.SetNeverPrompt(true)
	} else {
		io.SetNeverPrompt(false)
	}
	// AI_AGENT is the variable agent tools such as Claude Code set for the
	// commands they run.
	io.SetAgent(os.Getenv("AI_AGENT") != "")

	return io
}
