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
	"slices"
	"strconv"
	"strings"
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
	// The Flight Control (MSSP) child CID to act on. When set, the parent
	// API client's token is scoped to this child CID.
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
	// CredentialStore is where the client secret is kept when no flag, env
	// var or client_secret in the file sets it: CredentialStoreKeychain,
	// CredentialStoreVault, or "" or CredentialStoreFile for the config file.
	CredentialStore string `yaml:"credential_store,omitempty"`
	// SecretSection is the config section that holds the client secret, and
	// so the OS keychain account it is stored under. See SecretSection.
	SecretSection string `yaml:"-"`
}

// The values of the credential_store setting.
const (
	CredentialStoreFile     = "file"
	CredentialStoreKeychain = "keychain"
	// CredentialStoreVault reads the settings from the cloud vault that the
	// section's vault settings (aws_secret_name, azure_vault_name, ...) name.
	CredentialStoreVault = "vault"
)

// CredentialStores are the values of the credential_store setting.
var CredentialStores = []string{CredentialStoreFile, CredentialStoreKeychain, CredentialStoreVault}

// VaultSettings are the settings a cloud vault can hold. With
// credential_store: vault, each one the vault holds overrides the config
// file, and a flag or FALCON_* env var overrides the vault.
var VaultSettings = []string{"client_id", "client_secret", "cid", "member_cid", "cloud", "base_url", "page_size"}

// VaultLocatorKeys are the settings that name a cloud vault.
var VaultLocatorKeys = []string{
	"aws_secret_name", "aws_secret_region",
	"azure_vault_name", "azure_managed_identity_client_id",
	"gcp_project_id",
	"oci_vault_name", "oci_compartment_id",
}

// secretKeys are the settings a profile inherits from the falcon section as
// a group: a profile that sets any of them inherits none, so a profile's own
// credential_store, client_secret or vault never mixes with the global ones.
var secretKeys = append([]string{"client_secret", "credential_store"}, VaultLocatorKeys...)

// IsSecretKey reports whether key is client_secret, credential_store or a
// vault setting such as aws_secret_name.
func IsSecretKey(key string) bool {
	return slices.Contains(secretKeys, strings.ToLower(key))
}

// SecretSection returns the section of the config file that holds the
// client secret of profile: profile itself when it sets client_secret,
// credential_store or a vault setting, else the falcon section it inherits
// them from.
func SecretSection(v *viper.Viper, profile string) string {
	profile = strings.ToLower(profile)
	if profile == "" || profile == BaseSection {
		return BaseSection
	}
	for _, key := range secretKeys {
		if v.InConfig(profile + "." + key) {
			return profile
		}
	}
	return BaseSection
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

	c.SecretSection = SecretSection(viper.GetViper(), profile)
	if profile != "" {
		c.CredentialStore = strings.ToLower(viper.GetViper().GetString(profile + ".credential_store"))
	}
	if !ValidCredentialStore(c.CredentialStore) {
		return *c, fmt.Errorf("credential_store %q in section %q: use %s",
			c.CredentialStore, c.SecretSection, CredentialStoreChoices())
	}

	return *c, nil
}

// ValidCredentialStore reports whether store, in lower case, is blank or one
// of CredentialStores.
func ValidCredentialStore(store string) bool {
	return store == "" || slices.Contains(CredentialStores, store)
}

// CredentialStoreChoices lists CredentialStores for messages: "file,
// keychain or vault".
func CredentialStoreChoices() string {
	n := len(CredentialStores)
	return strings.Join(CredentialStores[:n-1], ", ") + " or " + CredentialStores[n-1]
}

func (c Config) APIConfig(_ string) *falcon.ApiConfig {
	retry := defaultRetryConfig
	cfg := &falcon.ApiConfig{
		ClientId:          c.ClientID,
		ClientSecret:      c.ClientSecret,
		MemberCID:         NormalizeCID(c.MemberCID),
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
