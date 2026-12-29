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

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/MakeNowJust/heredoc"
	"github.com/crowdstrike/falcon-cli/internal/version"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/root"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/keychain"
	"github.com/crowdstrike/falcon-cli/pkg/utils"
	"github.com/crowdstrike/falcon-cli/pkg/vault"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// Exit codes returned by Run.
const (
	exitOK     = 0
	exitError  = 1 // the command failed, including a usage error
	exitCancel = 2 // the user cancelled: Ctrl-C, or no at a confirmation prompt
	exitAuth   = 4 // no credentials, or the API refused them
)

// interruptGrace is how long Run waits, after the first Ctrl-C, for the
// command to return before it exits anyway. Some calls don't watch the
// context, such as gofalcon's token request and reading a prompt's answer.
const interruptGrace = 2 * time.Second

// errNoCredentials is returned when a command that needs the Falcon API runs
// without a client ID and secret.
var errNoCredentials = errors.New(strings.TrimSpace(heredoc.Doc(`
	Authentication is required for this command. Please use 'falcon auth config' to configure your credentials.

	For more information, run: 'falcon auth config --help'
	`)))

// runtimeError marks an error returned once a command started running, as
// opposed to one Cobra raised while parsing flags and arguments.
type runtimeError struct{ err error }

func (e *runtimeError) Error() string { return e.err.Error() }

func (e *runtimeError) Unwrap() error { return e.err }

// Run runs the falcon command named by os.Args, prints any error once to
// stderr, and returns the process exit code.
func Run() int {
	cmdFactory := factory.New(version.Version)
	rootCmd := root.NewCmdRoot(cmdFactory, version.Version)
	rootCmd.PersistentPreRunE = persistentPreRun(cmdFactory)
	stderr := cmdFactory.IOStreams.ErrOut

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmdFactory.Context = ctx
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	go onInterrupt(sig, cancel, func() {
		fmt.Fprintln(stderr)
		os.Exit(exitCancel)
	}, interruptGrace)

	return execute(ctx, rootCmd, stderr)
}

// onInterrupt waits for the first signal on sig and cancels the command's
// context. If the command has not returned when grace has passed, or a
// second signal arrives first, it calls exit.
func onInterrupt(sig <-chan os.Signal, cancel context.CancelFunc, exit func(), grace time.Duration) {
	if _, ok := <-sig; !ok {
		return
	}
	cancel()
	select {
	case <-sig:
	case <-time.After(grace):
	}
	exit()
}

// persistentPreRun returns the root command's pre-run hook. It loads the
// config for every command, then requires credentials unless the command is
// exempt from the auth check.
func persistentPreRun(f *factory.Factory) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error {
		// Commands that don't need auth (version, help, completion, auth
		// config) ignore config errors, so a broken file can't stop them.
		err := initConfig(cmd)
		if err != nil && utils.IsAuthCheckEnabled(cmd) {
			return err
		}

		if err = viper.GetViper().BindPFlags(cmd.PersistentFlags()); err != nil {
			return fmt.Errorf("binding flags to viper: %w", err)
		}

		// Before the vault and the keychain are read, so --verbose shows
		// their debug lines.
		setupLogging(f.IOStreams.ErrOut, viper.GetBool("verbose"))

		// Read-only mode refuses a write command before the vault, the
		// keychain, the credentials check or any request, so it holds even
		// when those would fail. Write commands need auth, so a config error
		// has already stopped them above. read_only comes from --read-only,
		// else FALCON_READ_ONLY, else the profile or the falcon section. A
		// value that is not a bool stops every command that needs auth, like
		// other config errors, so a typo can't turn the mode off.
		readOnly, err := readOnlyMode(viper.GetViper(), viper.GetString("profile"))
		if err != nil && utils.IsAuthCheckEnabled(cmd) {
			return err
		}
		if readOnly {
			if err := cmdutil.CheckReadOnly(cmd); err != nil {
				return err
			}
		}

		// Load the config after initConfig has loaded the file and bound
		// --profile, the flags and the FALCON_* env vars, and require
		// credentials. Commands exempt from the auth check skip this, so a
		// locked OS keychain, an unreachable vault or a bad credential_store
		// can't stop them.
		if utils.IsAuthCheckEnabled(cmd) {
			if err := loadVault(vaultContext(f, cmd), cmd, viper.GetViper()); err != nil {
				return err
			}
			cfg, err := f.Config()
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			if !utils.CheckAuth(cfg) {
				return errNoCredentials
			}
		}

		return nil
	}
}

// execute runs rootCmd with ctx, writes any error to stderr and returns the
// exit code. It takes over error printing from Cobra, which would otherwise
// print the usage text after every error, including API failures.
func execute(ctx context.Context, rootCmd *cobra.Command, stderr io.Writer) int {
	markRuntimeErrors(rootCmd)

	cmd, err := rootCmd.ExecuteContextC(ctx)
	if ctx.Err() != nil {
		// Ctrl-C: whatever the command returned, the user stopped it.
		fmt.Fprintln(stderr)
		return exitCancel
	}
	if err == nil {
		return exitOK
	}

	var flagErr *cmdutil.FlagError
	var rtErr *runtimeError
	switch {
	case errors.Is(err, cmdutil.ErrCancel):
		if msg := err.Error(); msg != cmdutil.ErrCancel.Error() {
			fmt.Fprintln(stderr, msg)
		}
		return exitCancel
	case errors.Is(err, errNoCredentials), errors.Is(err, keychain.ErrNotFound), falcon.IsAuthError(err):
		fmt.Fprintln(stderr, "Error:", err)
		return exitAuth
	case errors.As(err, &flagErr), !errors.As(err, &rtErr):
		// Cobra's own flag, argument and subcommand errors carry no marker.
		fmt.Fprintf(stderr, "Error: %v\n\n%s", err, cmd.UsageString())
		return exitError
	default:
		fmt.Fprintln(stderr, "Error:", err)
		return exitError
	}
}

// markRuntimeErrors silences Cobra's error and usage output on cmd and its
// subcommands, and wraps their RunE and PersistentPreRunE so that the errors
// they return are runtimeErrors. An error without the mark came from Cobra's
// flag, argument or required-flag checks (or a PreRunE flag validator), so
// execute prints the usage after it.
func markRuntimeErrors(cmd *cobra.Command) {
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.RunE = markErrors(cmd.RunE)
	cmd.PersistentPreRunE = markErrors(cmd.PersistentPreRunE)
	for _, c := range cmd.Commands() {
		markRuntimeErrors(c)
	}
}

func markErrors(fn func(*cobra.Command, []string) error) func(*cobra.Command, []string) error {
	if fn == nil {
		return nil
	}
	return func(cmd *cobra.Command, args []string) error {
		if err := fn(cmd, args); err != nil {
			return &runtimeError{err: err}
		}
		return nil
	}
}

// setupLogging makes a text handler on w the default slog logger, at debug
// level when verbose is set and info level otherwise. The default logger also
// receives gofalcon's retry and rate-limit messages.
func setupLogging(w io.Writer, verbose bool) {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})))
	slog.Debug("debug logging enabled")
}

func initConfig(cmd *cobra.Command) error {
	v := viper.GetViper()

	// Enable FALCON_* env vars and bind the global, unprefixed keys before
	// reading any of them, so --config/FALCON_CONFIG can pick the file and
	// --verbose works on every subcommand. Cobra has already merged the
	// root's persistent flags into cmd.Flags().
	v.SetEnvPrefix("falcon")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	v.AutomaticEnv()

	for _, name := range []string{"config", "verbose"} {
		if err := v.BindPFlag(name, cmd.Flags().Lookup(name)); err != nil {
			return fmt.Errorf("binding --%s flag: %w", name, err)
		}
	}

	codecs, err := config.Codecs()
	if err != nil {
		return err
	}
	// viper.Reset in tests drops the registry, so set it on every run.
	viper.SetOptions(viper.WithCodecRegistry(codecs))

	cfgFile := v.GetString("config")
	if cfgFile == "" {
		home, err := os.UserHomeDir()
		cobra.CheckErr(err)
		cfgFile = findConfigFile(filepath.Join(home, ".falcon"))
	}

	// Set before the read, so a file that fails to parse is still known:
	// auth config then refuses to save rather than write a second file.
	config.ConfigFile = cfgFile

	if cfgFile != "" {
		// Viper infers the format from the extension, so default to YAML
		// when there is none.
		v.SetConfigFile(cfgFile)
		if filepath.Ext(cfgFile) == "" {
			v.SetConfigType("yaml")
		}
		if err := v.ReadInConfig(); err != nil {
			return fmt.Errorf("reading config file: %w", err)
		}
	}

	return bindFlags(cmd, v)
}

// configExts are the config file formats, in the order findConfigFile looks
// for them. A file named just "config" is read as YAML.
var configExts = []string{".yaml", ".yml", ".json", ".toml", ".ini", ""}

// findConfigFile returns the first config.<ext> file in dir, or "" when there
// is none.
func findConfigFile(dir string) string {
	for _, ext := range configExts {
		path := filepath.Join(dir, "config"+ext)
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}

// bindFlags selects the profile, binds the flags to the viper config, and
// makes falcon: the fallback for keys the profile doesn't set.
func bindFlags(cmd *cobra.Command, v *viper.Viper) error {
	err := v.BindPFlag("profile", cmd.Flags().Lookup("profile"))
	if err != nil {
		return err
	}

	profile, err := selectProfile(v)
	if err != nil {
		return err
	}
	// NewConfig and PageSize read the profile from here.
	v.Set("profile", profile)

	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Name == "profile" {
			err := v.BindEnv(f.Name, "FALCON_PROFILE")

			if err != nil {
				return
			}
		}

		// change the flag name to snake_case
		viperKey := strings.ReplaceAll(f.Name, "-", "_")

		// add the profile flag in front of the viper key
		viperKey = fmt.Sprintf("%s.%s", v.GetString("profile"), viperKey)

		err = v.BindPFlag(viperKey, f)
		if err != nil {
			fmt.Printf("Error binding flag %s: %v", f.Name, err)
		}

		// bind env var over the new viper key (profile.flag)
		err = v.BindEnv(viperKey, fmt.Sprintf("FALCON_%s", strings.ToUpper(f.Name)))
		if err != nil {
			fmt.Printf("Error binding env var %s: %v", f.Name, err)
		}
	})

	// credential_store has no flag on most commands, but CI needs to set it
	// without a config file, as FALCON_CREDENTIAL_STORE=vault.
	if err := v.BindEnv(profile+".credential_store", "FALCON_CREDENTIAL_STORE"); err != nil {
		return fmt.Errorf("binding FALCON_CREDENTIAL_STORE: %w", err)
	}

	inheritBase(v, profile)

	return nil
}

// selectProfile returns the profile to use: --profile or FALCON_PROFILE,
// else default_profile under falcon:, else falcon: itself. --profile "" and
// --profile falcon both select falcon:.
func selectProfile(v *viper.Viper) (string, error) {
	profile := v.GetString(config.BaseSection + ".default_profile")
	// IsSet ignores the flag's default and an empty FALCON_PROFILE, so an
	// explicit --profile "" still overrides default_profile.
	if v.IsSet("profile") {
		profile = v.GetString("profile")
	}
	// Viper lowercases the keys it reads from the file.
	profile = strings.ToLower(profile)
	if profile == "" || profile == config.BaseSection {
		return config.BaseSection, nil
	}
	if !v.InConfig(profile) {
		if v.ConfigFileUsed() == "" {
			return "", fmt.Errorf("profile %q not found: no config file was found", profile)
		}
		return "", fmt.Errorf("profile %q not found in %s", profile, v.ConfigFileUsed())
	}
	return profile, nil
}

// inheritBase makes each falcon: setting the default for the same key in
// profile, so viper resolves each key as flag > env > profile > falcon:.
// client_secret and credential_store are inherited as a pair, and only when
// the profile sets neither, so a profile's secret and its store always come
// from the same section.
func inheritBase(v *viper.Viper, profile string) {
	if profile == config.BaseSection {
		return
	}
	ownSecret := config.SecretSection(v, profile) == profile
	for key, value := range v.GetStringMap(config.BaseSection) {
		if key == "default_profile" || (ownSecret && config.IsSecretKey(key)) {
			continue
		}
		v.SetDefault(profile+"."+key, value)
	}
}

// fetchVault reads settings from a cloud vault. Tests replace it.
var fetchVault = vault.Fetch

// vaultContext returns the context for the vault request: the factory's, so
// Ctrl-C stops it, else the command's.
func vaultContext(f *factory.Factory, cmd *cobra.Command) context.Context {
	if f.Context != nil {
		return f.Context
	}
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}

// loadVault reads the settings of the active section from its cloud vault,
// and sets each one the vault holds, unless its flag or FALCON_* env var
// sets it: flag > env > vault > file. The values are viper overrides, not
// part of the config file's layer, so v.InConfig (and SecretSection, which
// uses it) still reports only what the file sets. It runs once per command,
// so the vault is read once however many clients the command builds.
//
// The vault is read only when credential_store is vault, in the section or
// from FALCON_CREDENTIAL_STORE. A vault setting such as aws_secret_name
// (in the file, or from its flag or env var) without it is an error rather
// than ignored.
func loadVault(ctx context.Context, cmd *cobra.Command, v *viper.Viper) error {
	profile := v.GetString("profile")
	section := config.SecretSection(v, profile)
	loc := vault.NewLocator(func(key string) string { return v.GetString(profile + "." + key) })

	if store := strings.ToLower(v.GetString(profile + ".credential_store")); store != config.CredentialStoreVault {
		if len(loc.Set()) == 0 {
			return nil
		}
		if store == "" {
			store = "not set"
		}
		return fmt.Errorf("a vault setting such as %s is set, but credential_store is %s in section %q: set credential_store: vault (or FALCON_CREDENTIAL_STORE=vault), or remove the vault settings",
			firstLocatorKey(loc), store, section)
	}

	values, err := fetchVault(ctx, loc, config.VaultSettings)
	if err != nil {
		return fmt.Errorf("reading settings from the vault of section %q: %w", section, err)
	}
	for key, value := range values {
		if setByFlagOrEnv(cmd, key) {
			continue
		}
		v.Set(profile+"."+key, value)
	}
	return nil
}

// setByFlagOrEnv reports whether key, such as client_id, is set by its flag
// (--client-id) or a non-empty env var (FALCON_CLIENT_ID). Those outrank the
// vault, which viper.Set would otherwise override.
func setByFlagOrEnv(cmd *cobra.Command, key string) bool {
	if f := cmd.Flags().Lookup(strings.ReplaceAll(key, "_", "-")); f != nil && f.Changed {
		return true
	}
	return os.Getenv("FALCON_"+strings.ToUpper(key)) != ""
}

// firstLocatorKey returns the first vault setting loc sets.
func firstLocatorKey(loc vault.Locator) string {
	for _, key := range config.VaultLocatorKeys {
		if loc.Get(key) != "" {
			return key
		}
	}
	return "aws_secret_name"
}
