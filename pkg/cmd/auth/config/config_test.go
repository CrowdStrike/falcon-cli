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
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/AlecAivazis/survey/v2"
	"github.com/AlecAivazis/survey/v2/terminal"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
)

func TestConfigArgs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "no profile", args: nil},
		{name: "profile argument", args: []string{"prod"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Non-TTY streams make RunE stop at the prompt check, after it has
			// read the arguments, so this guards against the args[1] panic.
			f := &factory.Factory{
				IOStreams: &iostreams.IOStreams{Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}},
				Config:    func() (config.Config, error) { return config.Config{}, nil },
			}
			cmd := NewCmdConfig(f)
			cmd.SetArgs(tt.args)
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})

			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), "Interactive mode is disabled") {
				t.Fatalf("Execute() error = %v, want the interactive-mode error", err)
			}
		})
	}
}

// fakePrompt is a survey prompt that returns err, or answer when err is nil.
type fakePrompt struct {
	answer string
	err    error
}

func (p fakePrompt) Prompt(*survey.PromptConfig) (any, error) { return p.answer, p.err }

func (fakePrompt) Cleanup(*survey.PromptConfig, any) error { return nil }

func (fakePrompt) Error(*survey.PromptConfig, error) error { return nil }

func TestAskOne(t *testing.T) {
	t.Parallel()

	var got string
	if err := askOne(fakePrompt{err: terminal.InterruptErr}, &got); !errors.Is(err, cmdutil.ErrCancel) {
		t.Errorf("askOne() after Ctrl-C = %v, want cmdutil.ErrCancel", err)
	}

	errBoom := errors.New("boom")
	if err := askOne(fakePrompt{err: errBoom}, &got); !errors.Is(err, errBoom) || errors.Is(err, cmdutil.ErrCancel) {
		t.Errorf("askOne() = %v, want the prompt's own error", err)
	}

	if err := askOne(fakePrompt{answer: "prod"}, &got); err != nil || got != "prod" {
		t.Errorf("askOne() = %q, %v, want \"prod\", nil", got, err)
	}
}
