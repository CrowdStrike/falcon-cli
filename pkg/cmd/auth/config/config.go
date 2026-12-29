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
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/AlecAivazis/survey/v2"
	"github.com/AlecAivazis/survey/v2/terminal"
	"github.com/MakeNowJust/heredoc"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/crowdstrike/falcon-cli/pkg/keychain"
	"github.com/crowdstrike/falcon-cli/pkg/utils"
	"github.com/crowdstrike/gofalcon/falcon"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"k8s.io/kubectl/pkg/util/templates"
)

type Options struct {
	IO          *iostreams.IOStreams
	Interactive bool

	Selector string
	// ConfigFormat is the format of a new config file: yaml, json, toml or ini.
	ConfigFormat string
	// CredentialStore is where the client secret goes when --credential-store
	// is set: file or keychain. Without the flag, auth config asks, or without
	// a terminal keeps the section's current store.
	CredentialStore string
}

func NewCmdConfig(f *factory.Factory) *cobra.Command {
	opts := &Options{
		IO: f.IOStreams,
	}

	cmd := &cobra.Command{
		Use:   "config [profile]",
		Short: "Configures a profile to use with CrowdStrike Falcon API",
		Long: templates.LongDesc(`
		Configure falcon CLI with CrowdStrike Falcon API.

		Without a profile, the settings are saved as the global settings (the
		falcon section of the config file). A profile uses the global value of
		every setting it doesn't set, so in a profile, leave a setting blank to
		inherit it. Flags such as --client-id answer their prompt, so with flags
		the command also runs without a terminal.

		A new config file is YAML unless --config-format names another format.
		An existing file keeps its format: YAML keeps its comments, while JSON,
		TOML and INI files are rewritten without comments.

		The client secret is saved in the config file unless you choose the OS
		keychain (macOS Keychain, Windows Credential Manager or the Linux Secret
		Service), at the prompt or with --credential-store keychain. The config
		file then no longer holds the secret. Instead, credential_store:
		keychain tells the CLI to read it from the keychain. Without a terminal
		and without --credential-store, a section keeps the store it already
		uses. Changing the store of a section without a new secret moves its
		secret to the new store.

		With --credential-store vault and a vault flag such as
		--aws-secret-name, the settings are read from a cloud vault (AWS
		Secrets Manager, Azure Key Vault, GCP Secret Manager or OCI Vault)
		each time a command runs. auth config saves only the vault's name, and
		never writes to the vault.
		`),
		Example: templates.Examples(`
		# Save the global credentials, with the secret in the OS keychain
		falcon auth config --client-id <id> --client-secret <secret> --credential-store keychain

		# Move the global secret from the config file to the OS keychain
		falcon auth config --credential-store keychain

		# Read the settings of profile prod from an AWS Secrets Manager secret
		falcon auth config prod --credential-store vault --aws-secret-name falcon-cli --aws-secret-region us-east-1
		`),
		Aliases: []string{"init"},
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				opts.Selector = args[0]
			}
			return configRun(cmd.Flags(), opts)
		},
	}
	cmd.Flags().StringVar(&opts.ConfigFormat, "config-format", "yaml",
		"Format of a new config file: "+strings.Join(formats, ", "))
	cmd.Flags().StringVar(&opts.CredentialStore, "credential-store", config.CredentialStoreFile,
		"Client secret storage: "+config.CredentialStoreChoices())
	_ = cmd.RegisterFlagCompletionFunc("config-format", cobra.FixedCompletions(formats, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("credential-store", cobra.FixedCompletions(config.CredentialStores, cobra.ShellCompDirectiveNoFileComp))
	utils.DisableAuthCheck(cmd)

	return cmd
}

// field is a setting that auth config saves, and the root flag that sets it.
type field struct {
	key      string
	flag     string
	message  string
	secret   bool
	required bool // required in the global settings
}

var fields = []field{
	{key: "client_id", flag: "client-id", message: "Enter your CrowdStrike API Client ID:", required: true},
	{key: "client_secret", flag: "client-secret", message: "Enter your CrowdStrike API Client Secret:", secret: true, required: true},
	{key: "cid", flag: "cid", message: "Enter your CrowdStrike Customer ID (CID) (optional):"},
	{key: "member_cid", flag: "member-cid", message: "Enter your CrowdStrike MSSP Member CID (optional):"},
	{key: "cloud", flag: "cloud", message: "Enter your CrowdStrike Cloud (autodiscover, us-1, us-2, eu-1, ...):"},
}

func configRun(flags *pflag.FlagSet, opts *Options) error {
	// A changed flag answers its prompt. Env vars never do, so exported
	// FALCON_* credentials aren't saved by accident.
	answers := map[string]string{}
	for _, f := range fields {
		if flags.Changed(f.flag) {
			v, err := flags.GetString(f.flag)
			if err != nil {
				return err
			}
			answers[f.key] = v
		}
	}
	if err := validCloud(answers["cloud"]); err != nil {
		return fmt.Errorf("--cloud: %w", err)
	}
	// The vault settings (--aws-secret-name, ...) given as flags.
	locators := map[string]string{}
	for _, key := range config.VaultLocatorKeys {
		if f := flags.Lookup(flagName(key)); f != nil && f.Changed {
			locators[key] = strings.TrimSpace(f.Value.String())
		}
	}

	format, err := validFormat(opts.ConfigFormat)
	if err != nil {
		return err
	}
	path, err := configPath(format)
	if err != nil {
		return err
	}
	// --config-format picks the format of a new file; it never converts one.
	if flags.Changed("config-format") && formatOf(path) != format {
		return fmt.Errorf("--config-format %s doesn't match the config file %s", format, path)
	}

	canPrompt := opts.IO.CanPrompt()
	if !canPrompt && len(answers) == 0 && len(locators) == 0 && !flags.Changed("credential-store") {
		return errors.New(heredoc.Doc(`
			Interactive mode is disabled in this terminal.

			Run this command in an interactive terminal, or pass the settings as
			flags, for example --client-id and --client-secret.
		`))
	}
	// Without --credential-store, keep the section's store or ask for one; the
	// flag's default only describes the store a new section gets.
	var store string
	if flags.Changed("credential-store") {
		if store, err = validStore(opts.CredentialStore); err != nil {
			return err
		}
	}

	section := opts.Selector
	if section == "" && canPrompt {
		err := askOne(&survey.Input{
			Message: "Profile to configure (blank for the global settings):",
		}, &section)
		if err != nil {
			return err
		}
	}
	section = strings.TrimSpace(section)
	base := section == "" || strings.EqualFold(section, config.BaseSection)
	if base {
		section = config.BaseSection
	}

	// Ask where the secret goes before asking for it. The file may not exist
	// yet, and then its format is asked last, but a new file uses no store.
	if store == "" && canPrompt {
		if err := askOne(&survey.Select{
			Message: "Where should the client secret be stored?",
			Options: storeChoices,
			Default: currentStore(path, section),
			Description: func(value string, _ int) string {
				switch value {
				case config.CredentialStoreKeychain:
					return "the OS keychain"
				case config.CredentialStoreVault:
					return "a cloud vault: AWS, Azure, GCP or OCI"
				}
				return "the config file"
			},
		}, &store); err != nil {
			return err
		}
	}
	// A vault flag such as --aws-secret-name needs the vault store, from
	// --credential-store vault, the prompt, or a section that already uses
	// it. A vault is never inferred from its settings.
	if len(locators) > 0 {
		effective := store
		if effective == "" {
			effective = currentStore(path, section)
		}
		if effective != config.CredentialStoreVault {
			return fmt.Errorf("--%s needs --credential-store vault", flagName(sortedKeys(locators)[0]))
		}
	}
	if store == config.CredentialStoreVault && canPrompt {
		if err := askVault(path, section, locators); err != nil {
			return err
		}
	}
	if !base && canPrompt {
		fmt.Fprintln(opts.IO.ErrOut, "Leave a setting blank to use its global value.")
	}

	// Without a terminal, only the flags are saved and other keys are kept.
	// With a vault, the vault holds these settings, so they aren't asked.
	var settings []setting
	for _, f := range fields {
		v, ok := answers[f.key]
		if !ok && canPrompt && store != config.CredentialStoreVault {
			if f.secret && store == config.CredentialStoreKeychain {
				f.message = "Enter your CrowdStrike API Client Secret (saved to the OS keychain):"
			}
			var err error
			if v, err = ask(f, base); err != nil {
				return err
			}
			ok = true
		}
		if ok {
			settings = append(settings, setting{key: f.key, value: v})
		}
	}

	// Ask for the format last, and only when this run creates the config
	// file. A --config path names its format by its extension, so it isn't
	// asked.
	if canPrompt && !flags.Changed("config-format") && config.ConfigFile == "" {
		if err := askOne(&survey.Select{
			Message: "Config file format:",
			Options: formats,
			Default: "yaml",
		}, &format); err != nil {
			return err
		}
		if path, err = configPath(format); err != nil {
			return err
		}
	}

	settings, cleanup, inKeychain, err := applyCredentialStore(path, section, store, settings)
	if err != nil {
		return err
	}
	if settings, err = applyVault(path, section, settings, locators); err != nil {
		return err
	}

	if err := saveSettings(path, section, settings); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}
	if base {
		fmt.Fprintf(opts.IO.ErrOut, "Saved the global settings to %s\n", path)
	} else {
		fmt.Fprintf(opts.IO.ErrOut, "Saved profile %q to %s\n", section, path)
	}
	if inKeychain {
		fmt.Fprintf(opts.IO.ErrOut, "Saved the client secret to the OS keychain (service %q, account %q)\n",
			keychain.Service, strings.ToLower(section))
	}
	if cleanup != nil {
		if err := cleanup(); err != nil {
			fmt.Fprintf(opts.IO.ErrOut, "Warning: %v\n", err)
		}
	}
	return nil
}

// storeChoices are the answers to the credential store prompt.
var storeChoices = config.CredentialStores

// validStore returns store in lower case, or an error when it isn't file,
// keychain, vault or blank.
func validStore(store string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(store))
	if s != "" && !slices.Contains(storeChoices, s) {
		return "", fmt.Errorf("--credential-store %q: use %s", store, config.CredentialStoreChoices())
	}
	return s, nil
}

// currentStore returns the credential store section uses in the config file
// at path: keychain or vault, or file when it sets none. Vault settings such
// as aws_secret_name don't count: the CLI reads a vault only with
// credential_store: vault.
func currentStore(path, section string) string {
	switch s := strings.ToLower(sectionValue(path, section, "credential_store")); s {
	case config.CredentialStoreKeychain, config.CredentialStoreVault:
		return s
	}
	return config.CredentialStoreFile
}

// applyCredentialStore puts the client secret of section where store says,
// and returns settings with client_secret and credential_store set to match.
// A blank store keeps the section's current one. It saves a secret that goes
// to the keychain itself, before the file is written, so a keychain failure
// leaves the file as it was. When no client secret was given and the store
// changes, the section's existing secret moves to the new store.
//
// cleanup, when not nil, deletes the keychain entry the section no longer
// uses; call it after the file is saved. inKeychain reports whether a secret
// was saved to the keychain.
func applyCredentialStore(path, section, store string, settings []setting) (out []setting, cleanup func() error, inKeychain bool, err error) {
	account := strings.ToLower(section)
	current := currentStore(path, section)
	requested := store
	if store == "" {
		store = current
	}

	secret, given := "", false
	for _, s := range settings {
		if s.key == "client_secret" {
			secret, given = s.value, true
		} else {
			out = append(out, s)
		}
	}

	// The vault holds the secret, so the file and the keychain don't. The
	// CLI never writes to a vault. A blank secret without a new store still
	// means: inherit the secret and its store from falcon.
	if store == config.CredentialStoreVault && (!given || secret != "" || requested != "") {
		if secret != "" {
			return nil, nil, false, errors.New("--client-secret can't be saved with the vault store, which reads the secret from the vault: save it in the vault, or use --credential-store file or keychain")
		}
		if current == config.CredentialStoreKeychain {
			cleanup = func() error { return keychain.Delete(account) }
		}
		out = append(out, setting{"client_secret", ""}, setting{"credential_store", config.CredentialStoreVault})
		return out, cleanup, false, nil
	}
	if current == config.CredentialStoreVault && !given {
		// The secret is in the vault, never on this machine, so there is
		// nothing to move.
		return nil, nil, false, fmt.Errorf("section %q reads its secret from a vault: pass --client-secret to save one with --credential-store %s", section, store)
	}

	if !given {
		switch store {
		case current:
			return settings, nil, false, nil
		case config.CredentialStoreKeychain:
			if secret = sectionValue(path, section, "client_secret"); secret == "" {
				return nil, nil, false, fmt.Errorf("section %q has no client secret to move to the OS keychain: pass --client-secret", section)
			}
		default:
			if secret, err = keychain.Get(account); err != nil {
				return nil, nil, false, err
			}
		}
	}

	if current == config.CredentialStoreKeychain && (secret == "" || store != config.CredentialStoreKeychain) {
		cleanup = func() error { return keychain.Delete(account) }
	}
	switch {
	case secret == "":
		// A blank secret in a profile means: inherit both from falcon.
		out = append(out, setting{"client_secret", ""}, setting{"credential_store", ""})
	case store == config.CredentialStoreKeychain:
		if err := keychain.Set(account, secret); err != nil {
			return nil, nil, false, fmt.Errorf("%w; to keep the secret in the config file, use --credential-store file", err)
		}
		out = append(out, setting{"client_secret", ""}, setting{"credential_store", config.CredentialStoreKeychain})
		inKeychain = true
	default:
		out = append(out, setting{"client_secret", secret}, setting{"credential_store", ""})
	}
	return out, cleanup, inKeychain, nil
}

// ask prompts for one setting. In a profile every setting may be left blank,
// which removes it so the profile inherits the global value.
func ask(f field, base bool) (string, error) {
	var prompt survey.Prompt
	switch {
	case f.key == "cloud" && base:
		prompt = &survey.Input{Message: f.message, Default: "autodiscover"}
	case f.secret:
		prompt = &survey.Password{Message: f.message}
	default:
		prompt = &survey.Input{Message: f.message}
	}

	var askOpts []survey.AskOpt
	if base && f.required {
		askOpts = append(askOpts, survey.WithValidator(survey.Required))
	}
	if f.key == "cloud" {
		askOpts = append(askOpts, survey.WithValidator(validCloud))
	}

	var answer string
	if err := askOne(prompt, &answer, askOpts...); err != nil {
		return "", err
	}
	return answer, nil
}

// askOne is survey.AskOne, with Ctrl-C at the prompt returned as
// cmdutil.ErrCancel so the CLI exits with its cancel code.
func askOne(p survey.Prompt, response any, opts ...survey.AskOpt) error {
	err := surveyAskOne(p, response, opts...)
	if errors.Is(err, terminal.InterruptErr) {
		return cmdutil.ErrCancel
	}
	return err
}

// surveyAskOne shows a prompt. Tests replace it to answer prompts without a
// terminal.
var surveyAskOne = survey.AskOne

// validFormat returns format in lower case, or an error when auth config
// can't write it. yml is the same as yaml.
func validFormat(format string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "yml" {
		f = "yaml"
	}
	if !slices.Contains(formats, f) {
		return "", fmt.Errorf("--config-format %q: use one of %s", format, strings.Join(formats, ", "))
	}
	return f, nil
}

// validCloud accepts a cloud name gofalcon knows, such as us-1 or eu-1, or a
// blank answer.
func validCloud(ans any) error {
	s, ok := ans.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return nil
	}
	_, err := falcon.CloudValidate(s)
	return err
}
