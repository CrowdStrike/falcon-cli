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

package cmdutil

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// Choice returns the entry of allowed that matches value, ignoring case. Flags
// with a fixed set of values use it, so that users can type HIGH, High or high
// and the API gets the case it expects. flag names the flag in the error.
func Choice(flag, value string, allowed []string) (string, error) {
	for _, a := range allowed {
		if strings.EqualFold(a, value) {
			return a, nil
		}
	}
	return "", fmt.Errorf("invalid --%s %q: use one of %s (any case)", flag, value, strings.Join(shown(allowed), ", "))
}

// Choices applies Choice to every value.
func Choices(flag string, values, allowed []string) ([]string, error) {
	out := make([]string, len(values))
	for i, v := range values {
		c, err := Choice(flag, v, allowed)
		if err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

// ChoiceFlagHelp returns the help of a fixed-value flag: what, then the
// values in lower case, such as "Account type: commercial or gov".
func ChoiceFlagHelp(what string, allowed []string) string {
	lower := shown(allowed)
	switch len(lower) {
	case 0:
		return what
	case 1:
		return what + ": " + lower[0]
	}
	return what + ": " + strings.Join(lower[:len(lower)-1], ", ") + " or " + lower[len(lower)-1]
}

// StringChoiceVar adds a string flag that takes one of allowed, in any
// case. Its help lists the values, the shell completes them, and a PreRunE
// check turns a set value into the case the API expects, or returns a usage
// error before any request. An unset flag keeps its default, which must be
// one of allowed or "".
func StringChoiceVar(cmd *cobra.Command, p *string, name, value, what string, allowed []string) {
	cmd.Flags().StringVar(p, name, value, ChoiceFlagHelp(what, allowed))
	_ = cmd.RegisterFlagCompletionFunc(name, cobra.FixedCompletions(lowerAll(allowed), cobra.ShellCompDirectiveNoFileComp))
	chainPreRunE(cmd, func() error {
		if !cmd.Flags().Changed(name) {
			return nil
		}
		v, err := Choice(name, *p, allowed)
		if err != nil {
			return &FlagError{err: err}
		}
		*p = v
		return nil
	})
}

// StringSliceChoiceVar is StringChoiceVar for a list flag: it is repeatable
// and takes a comma list, and each value must be one of allowed.
func StringSliceChoiceVar(cmd *cobra.Command, p *[]string, name, what string, allowed []string) {
	cmd.Flags().StringSliceVar(p, name, nil, ChoiceFlagHelp(what, allowed))
	_ = cmd.RegisterFlagCompletionFunc(name, cobra.FixedCompletions(lowerAll(allowed), cobra.ShellCompDirectiveNoFileComp))
	chainPreRunE(cmd, func() error {
		if !cmd.Flags().Changed(name) {
			return nil
		}
		v, err := Choices(name, *p, allowed)
		if err != nil {
			return &FlagError{err: err}
		}
		*p = v
		return nil
	})
}

// shown returns allowed in lower case, with "" as `""`, for help and errors.
func shown(allowed []string) []string {
	out := lowerAll(allowed)
	for i, v := range out {
		if v == "" {
			out[i] = `""`
		}
	}
	return out
}
