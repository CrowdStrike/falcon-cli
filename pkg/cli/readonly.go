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
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/spf13/viper"
)

// readOnlyEnv is the env var that turns read-only mode on or off.
const readOnlyEnv = "FALCON_READ_ONLY"

// readOnlyMode reports whether read-only mode is on for profile. It reads
// read_only from --read-only, else FALCON_READ_ONLY, else the profile, else
// the falcon section. A value that is not a bool, or a string that
// strconv.ParseBool doesn't accept (true, false, 1, 0, t, f, in any case), is
// an error, so a typo such as "yes" can't turn the mode off. An empty value
// (an empty FALCON_READ_ONLY, or read_only: "" or with no value in the file)
// is the same as no value; a value of only spaces is an error.
func readOnlyMode(v *viper.Viper, profile string) (bool, error) {
	key := profile + ".read_only"
	switch raw := v.Get(key).(type) {
	case nil:
		return false, nil
	case bool:
		return raw, nil
	default:
		s := fmt.Sprint(raw)
		if s == "" {
			return false, nil
		}
		on, err := strconv.ParseBool(strings.TrimSpace(s))
		if err != nil {
			return false, fmt.Errorf("invalid read_only value %q (from %s): must be true or false", s, readOnlySource(v, profile))
		}
		return on, nil
	}
}

// readOnlySource names where the read_only value came from, for an error.
// The flag can't give a bad value: pflag rejects it while parsing.
func readOnlySource(v *viper.Viper, profile string) string {
	if os.Getenv(readOnlyEnv) != "" {
		return readOnlyEnv
	}
	section := profile
	if !v.InConfig(profile + ".read_only") {
		section = config.BaseSection
	}
	return fmt.Sprintf("read_only in the %s section of %s", section, v.ConfigFileUsed())
}
