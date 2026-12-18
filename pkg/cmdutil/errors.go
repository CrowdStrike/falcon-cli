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
	"fmt"
)

// ErrCancel reports that the user cancelled the command, e.g. with Ctrl-C at
// a prompt. The CLI prints nothing for it and exits with its cancel code.
var ErrCancel = errors.New("cancelled")

// cancelError is a cancellation with a message for the user, such as which
// changes were not made.
type cancelError struct{ msg string }

// CancelErrorf returns an error that matches ErrCancel and carries a
// formatted message. Return it when the user declines a confirmation prompt.
// The CLI prints the message and exits with its cancel code.
func CancelErrorf(format string, args ...any) error {
	return &cancelError{msg: fmt.Sprintf(format, args...)}
}

func (e *cancelError) Error() string { return e.msg }

func (e *cancelError) Is(target error) bool { return target == ErrCancel }

// FlagError reports that a command was invoked wrongly: a bad flag value or
// argument that Cobra's own validation could not catch. The CLI prints the
// command's usage after the message.
type FlagError struct {
	err error
}

// FlagErrorf returns a FlagError with a formatted message.
func FlagErrorf(format string, args ...any) error {
	return &FlagError{err: fmt.Errorf(format, args...)}
}

func (e *FlagError) Error() string { return e.err.Error() }

func (e *FlagError) Unwrap() error { return e.err }
