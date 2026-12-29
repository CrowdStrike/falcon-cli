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
	"errors"
	"slices"
	"testing"

	"github.com/spf13/cobra"
)

func TestChoice(t *testing.T) {
	t.Parallel()
	allowed := []string{"Critical", "High"}
	for _, in := range []string{"HIGH", "High", "high", "hIgH"} {
		if got, err := Choice("severity", in, allowed); err != nil || got != "High" {
			t.Errorf("Choice(%q) = %q, %v; want High", in, got, err)
		}
	}
	if _, err := Choice("severity", "urgent", allowed); err == nil {
		t.Error("Choice(urgent) error = nil, want an error")
	}
	if got, err := Choices("severity", []string{"critical", "HIGH"}, allowed); err != nil || len(got) != 2 || got[0] != "Critical" || got[1] != "High" {
		t.Errorf("Choices = %v, %v", got, err)
	}
}

func TestChoiceFlagHelp(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		allowed []string
		want    string
	}{
		{[]string{"AWS"}, "Provider: aws"},
		{[]string{"AWS", "GCP"}, "Provider: aws or gcp"},
		{[]string{"AWS", "Azure", "GCP"}, "Provider: aws, azure or gcp"},
	} {
		if got := ChoiceFlagHelp("Provider", tt.allowed); got != tt.want {
			t.Errorf("ChoiceFlagHelp(%v) = %q, want %q", tt.allowed, got, tt.want)
		}
	}
}

// TestStringChoiceVar checks that a set value gets the API's case, a bad
// value is a usage error before RunE, an unset flag keeps its default, and
// the shell completes the values.
func TestStringChoiceVar(t *testing.T) {
	t.Parallel()
	allowed := []string{"AWS", "Azure"}
	run := func(args ...string) (string, bool, error) {
		var v string
		ran := false
		cmd := &cobra.Command{Use: "x", RunE: func(*cobra.Command, []string) error { ran = true; return nil }}
		StringChoiceVar(cmd, &v, "provider", "AWS", "Provider", allowed)
		cmd.SetArgs(args)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		err := cmd.Execute()
		return v, ran, err
	}

	if v, _, err := run("--provider", "aZURE"); err != nil || v != "Azure" {
		t.Errorf("--provider aZURE: value %q, error %v; want Azure", v, err)
	}
	if v, _, err := run(); err != nil || v != "AWS" {
		t.Errorf("unset: value %q, error %v; want the default AWS", v, err)
	}
	_, ran, err := run("--provider", "gcp")
	var flagErr *FlagError
	if !errors.As(err, &flagErr) || err.Error() != `invalid --provider "gcp": use one of aws, azure (any case)` || ran {
		t.Errorf("--provider gcp: error %v, ran %t; want a FlagError and no run", err, ran)
	}

	cmd := &cobra.Command{Use: "x", Run: func(*cobra.Command, []string) {}}
	var v string
	StringChoiceVar(cmd, &v, "provider", "", "Provider", allowed)
	complete, ok := cmd.GetFlagCompletionFunc("provider")
	if !ok {
		t.Fatal("no completion for --provider")
	}
	if got, _ := complete(cmd, nil, ""); !slices.Equal(got, []string{"aws", "azure"}) {
		t.Errorf("completion = %v, want [aws azure]", got)
	}
}
