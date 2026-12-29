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

package iostreams

import (
	"io"
	"os"

	"golang.org/x/term"
)

type IOStreams struct {
	In     io.ReadCloser
	Out    io.Writer
	ErrOut io.Writer

	stdinIsTTY  bool
	stdoutIsTTY bool
	stderrIsTTY bool

	neverPrompt bool
	// forcePrompt makes CanPrompt report true without a terminal, for tests
	// of the confirmation prompt.
	forcePrompt bool

	// agent is set when an AI agent runs the CLI; see SetAgent.
	agent bool
}

// SetAgent records whether an AI agent runs the CLI. The factory sets it
// from the AI_AGENT environment variable. The variable is unauthenticated
// and inherited by every process the agent starts, so it may only add notes
// on stderr: prompts, output formats and exit codes are the same for an
// agent.
func (s *IOStreams) SetAgent(agent bool) {
	s.agent = agent
}

// ShowHints reports whether a command should print notes for the reader on
// stderr, such as "Showing N of about M". A person at a terminal and an AI
// agent read them; a script that pipes the output gets none, so its stderr
// holds only warnings and errors.
func (s *IOStreams) ShowHints() bool {
	return s.agent || s.IsStdoutTTY()
}

func (s *IOStreams) NewIOStreams() *IOStreams {
	io := &IOStreams{
		In:     os.Stdin,
		Out:    os.Stdout,
		ErrOut: os.Stderr,
	}

	stdoutIsTTy := isTerminal(os.Stdout)
	stderrIsTTy := isTerminal(os.Stderr)

	io.SetStdoutTTY(stdoutIsTTy)
	io.SetStderrTTY(stderrIsTTy)

	return io
}

func (s *IOStreams) SetStdinTTY(tty bool) {
	s.stdinIsTTY = tty
}

func (s *IOStreams) SetStdoutTTY(tty bool) {
	s.stdoutIsTTY = tty
}

func (s *IOStreams) SetStderrTTY(tty bool) {
	s.stderrIsTTY = tty
}

func (s *IOStreams) StdinTTY() bool {
	return s.stdinIsTTY
}

func (s *IOStreams) CanPrompt() bool {
	if s.neverPrompt {
		return false
	}
	if s.forcePrompt {
		return true
	}
	return s.IsStdinTTY() && s.IsStdoutTTY()
}

// SetForcePrompt makes CanPrompt report true even without a terminal, so a
// test can drive the confirmation prompt through In. FALCON_DISABLE_PROMPT
// still wins.
func (s *IOStreams) SetForcePrompt(force bool) {
	s.forcePrompt = force
}

func (s *IOStreams) GetNeverPrompt() bool {
	return s.neverPrompt
}

func (s *IOStreams) SetNeverPrompt(neverPrompt bool) {
	s.neverPrompt = neverPrompt
}

// IsStderrTTY reports whether stderr is a terminal. SetStderrTTY(true) makes
// it report true for any writer, so tests can act as a terminal.
func (s *IOStreams) IsStderrTTY() bool {
	if s.stderrIsTTY {
		return true
	}
	if stderr, ok := s.ErrOut.(*os.File); ok {
		return isTerminal(stderr)
	}
	return false
}

// IsStdoutTTY reports whether stdout is a terminal. SetStdoutTTY(true) makes
// it report true for any writer, so tests can act as a terminal.
func (s *IOStreams) IsStdoutTTY() bool {
	if s.stdoutIsTTY {
		return true
	}
	if stdout, ok := s.Out.(*os.File); ok {
		return isTerminal(stdout)
	}
	return false
}

// IsStdinTTY reports whether stdin is a terminal. SetStdinTTY(true) makes it
// report true for any reader, so tests can act as a terminal.
func (s *IOStreams) IsStdinTTY() bool {
	if s.stdinIsTTY {
		return true
	}
	if stdin, ok := s.In.(*os.File); ok {
		return isTerminal(stdin)
	}
	return false
}

func isTerminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd())) //nolint:gosec // file descriptor always fits in int
}
