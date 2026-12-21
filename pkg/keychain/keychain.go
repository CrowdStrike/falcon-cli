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

// Package keychain stores Falcon API client secrets in the OS secret store:
// the macOS Keychain, the Windows Credential Manager, or the Linux Secret
// Service.
//
// Secrets are filed under the service name "falcon-cli", with the config
// section (falcon or a profile name) as the account. Every call gives up
// after Timeout, because a Secret Service that waits for an unlock prompt
// can otherwise block forever. Tests can replace the store with
// keyring.MockInit or keyring.MockInitWithError.
package keychain

import (
	"errors"
	"fmt"
	"time"

	"github.com/zalando/go-keyring"
)

// Service is the name the secrets are filed under in the OS secret store.
const Service = "falcon-cli"

// Timeout is how long a call waits for the OS secret store.
var Timeout = 60 * time.Second

// ErrNotFound means the OS secret store has no secret for the account.
var ErrNotFound = errors.New("no client secret in the OS keychain")

// Get returns the client secret stored for account. It returns ErrNotFound
// when there is none.
func Get(account string) (string, error) {
	var secret string
	err := withTimeout(func() error {
		var err error
		secret, err = keyring.Get(Service, account)
		return err
	})
	switch {
	case err == nil:
		return secret, nil
	case errors.Is(err, keyring.ErrNotFound):
		return "", fmt.Errorf("%w for %q", ErrNotFound, account)
	default:
		return "", fmt.Errorf("reading the client secret for %q from the OS keychain: %w", account, err)
	}
}

// Set stores the client secret for account, and replaces any secret it
// already has.
func Set(account, secret string) error {
	err := withTimeout(func() error { return keyring.Set(Service, account, secret) })
	if err != nil {
		return fmt.Errorf("saving the client secret for %q to the OS keychain: %w", account, err)
	}
	return nil
}

// Delete removes the client secret stored for account. Deleting a secret
// that isn't there is not an error.
func Delete(account string) error {
	err := withTimeout(func() error { return keyring.Delete(Service, account) })
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("deleting the client secret for %q from the OS keychain: %w", account, err)
	}
	return nil
}

// withTimeout runs fn, and returns an error if it hasn't returned within
// Timeout. fn keeps running in the background after a timeout, and go-keyring
// doesn't expose its child process, so on macOS a /usr/bin/security that is
// waiting for a dialog can outlive the CLI.
func withTimeout(fn func() error) error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(Timeout):
		return fmt.Errorf("the OS keychain did not answer within %s", Timeout)
	}
}
