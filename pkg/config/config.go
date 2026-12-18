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
	"context"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/crowdstrike/falcon-cli/internal/version"
	"github.com/crowdstrike/gofalcon/falcon"
	"github.com/go-viper/encoding/ini"
	"github.com/spf13/viper"
)

// Config holds persistent configuration for falcon.
type Config struct {
	// The Falcon Customer ID
	CID string `yaml:"cid,omitempty"`
	// The Falcon API client ID.
	ClientID string `yaml:"client_id"`
	// The Falcon API client secret.
	ClientSecret string `yaml:"client_secret"`
	// The Falcon API base URL.
	MemberCID string `yaml:"member_cid,omitempty"`
	// The Falcon API cloud region.
	Cloud string `yaml:"cloud,omitempty"`
	// BaseURL overrides the Falcon API host (e.g. https://api.eu-1.crowdstrike.com).
	BaseURL string `yaml:"base_url,omitempty"`
	// The OAuth token returned from the Falcon API.
	OauthToken string `yaml:"oauth_token,omitempty"`
	// The Container Registry OAuth token returned from the Falcon API.
	RegistryToken string `yaml:"registry_token,omitempty"`
	// The Profile to use for the CLI
	Profile string `yaml:"profile,omitempty"`
	// PageSize is the number of results list commands return per page when
	// --limit is not set. 0 means DefaultPageSize.
	PageSize int64 `yaml:"page_size,omitempty"`
}

// DefaultPageSize is the page size of list commands when neither --limit,
// FALCON_PAGE_SIZE nor page_size in the profile sets one.
const DefaultPageSize = int64(30)

// PageSize returns the page size for list commands: FALCON_PAGE_SIZE, then
// page_size in the active profile, then DefaultPageSize. Values that are not
// positive integers are ignored.
func PageSize() int64 {
	if n, err := strconv.ParseInt(os.Getenv("FALCON_PAGE_SIZE"), 10, 64); err == nil && n > 0 {
		return n
	}
	profile := viper.GetViper().GetString("profile")
	if n, err := strconv.ParseInt(getViperKey("page_size", profile), 10, 64); err == nil && n > 0 {
		return n
	}
	return DefaultPageSize
}

var ConfigFile string

// BaseSection is the reserved top-level section of the config file that
// holds the base settings. Keys the selected profile doesn't set fall back
// to it.
const BaseSection = "falcon"

// Codecs returns the config file formats: viper's YAML, JSON and TOML, plus
// INI, which viper no longer decodes itself.
func Codecs() (*viper.DefaultCodecRegistry, error) {
	r := viper.NewCodecRegistry()
	if err := r.RegisterCodec("ini", ini.Codec{}); err != nil {
		return nil, fmt.Errorf("registering the ini config format: %w", err)
	}
	return r, nil
}

// defaultRetryConfig retries rate-limited (429), failed (5xx) and network
// errors with exponential backoff. Each request has a 30 second timeout that
// covers all of its attempts, so the waits between them, each capped at
// MaxInterval, must leave time for the last attempt to return the API's own
// error.
var defaultRetryConfig = falcon.RetryConfig{
	MaxTries:        3,
	InitialInterval: time.Second,
	MaxInterval:     10 * time.Second,
}

func NewConfig() (Config, error) {
	c := &Config{}

	if c.Cloud == "" {
		c.Cloud = "autodiscover"
	}

	profile := viper.GetViper().GetString("profile")

	c.CID = getViperKey("cid", profile)
	c.ClientID = getViperKey("client_id", profile)
	c.ClientSecret = getViperKey("client_secret", profile)
	c.MemberCID = getViperKey("member_cid", profile)
	c.Cloud = getViperKey("cloud", profile)
	c.BaseURL = getViperKey("base_url", profile)

	return *c, nil
}

func (c Config) APIConfig(_ string) *falcon.ApiConfig {
	retry := defaultRetryConfig
	cfg := &falcon.ApiConfig{
		ClientId:          c.ClientID,
		ClientSecret:      c.ClientSecret,
		MemberCID:         c.MemberCID,
		Cloud:             falcon.Cloud(c.Cloud),
		Context:           context.Background(),
		UserAgentOverride: fmt.Sprintf("falcon-cli/%s", version.Version),
		Debug:             viper.GetViper().GetBool("verbose"),
		RetryConfig:       &retry,
	}
	if c.BaseURL != "" {
		if u, err := url.Parse(c.BaseURL); err == nil && u.Host != "" {
			cfg.HostOverride = u.Host
		} else {
			cfg.HostOverride = c.BaseURL
		}
	}
	return cfg
}

func getViperKey(key string, profile string) string {
	if profile == "" {
		return key
	}

	profileKey := fmt.Sprintf("%s.%s", profile, key)
	return viper.GetViper().GetString(profileKey)
}
