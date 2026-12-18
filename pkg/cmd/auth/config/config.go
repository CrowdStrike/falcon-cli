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
	if !canPrompt && len(answers) == 0 {
		return errors.New(heredoc.Doc(`
			Interactive mode is disabled in this terminal.

			Run this command in an interactive terminal, or pass the settings as
			flags, for example --client-id and --client-secret.
		`))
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
	} else if canPrompt {
		fmt.Fprintln(opts.IO.ErrOut, "Leave a setting blank to use its global value.")
	}

	// Without a terminal, only the flags are saved and other keys are kept.
	var settings []setting
	for _, f := range fields {
		v, ok := answers[f.key]
		if !ok && canPrompt {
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

	if err := saveSettings(path, section, settings); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}
	if base {
		fmt.Fprintf(opts.IO.ErrOut, "Saved the global settings to %s\n", path)
	} else {
		fmt.Fprintf(opts.IO.ErrOut, "Saved profile %q to %s\n", section, path)
	}
	return nil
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
	err := survey.AskOne(p, response, opts...)
	if errors.Is(err, terminal.InterruptErr) {
		return cmdutil.ErrCancel
	}
	return err
}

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
