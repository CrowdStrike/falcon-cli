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

package vault

import (
	"context"
	"errors"
	"fmt"
	"path"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// gcpSource reads the latest version of the falcon-* and falcon_* secrets of
// a GCP project's Secret Manager. Credentials come from Application Default
// Credentials: GOOGLE_APPLICATION_CREDENTIALS, gcloud auth
// application-default login, or the metadata server.
func gcpSource(l Locator) source {
	describe := fmt.Sprintf("GCP Secret Manager in project %q", l.GCPProjectID)
	return source{
		describe: describe,
		fetch: func(ctx context.Context, want []string) (map[string]string, error) {
			client, err := secretmanager.NewClient(ctx)
			if err != nil {
				return nil, fmt.Errorf("creating the GCP Secret Manager client: %w", err)
			}
			defer func() { _ = client.Close() }()

			parent := "projects/" + l.GCPProjectID
			var names []string
			// The filter is a server-side, case-insensitive substring match on
			// the name, so a large project isn't paged through on every
			// command; pick still requires the falcon prefix.
			it := client.ListSecrets(ctx, &secretmanagerpb.ListSecretsRequest{Parent: parent, Filter: `name:"falcon"`})
			for {
				s, err := it.Next()
				if errors.Is(err, iterator.Done) {
					break
				}
				if err != nil {
					return nil, gcpError(err, describe, "secretmanager.secrets.list")
				}
				names = append(names, path.Base(s.GetName()))
			}
			return collect(ctx, names, want, func(ctx context.Context, name string) (string, error) {
				resp, err := client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
					Name: parent + "/secrets/" + name + "/versions/latest",
				})
				if err != nil {
					return "", gcpError(err, fmt.Sprintf("secret %q in %s", name, describe), "secretmanager.versions.access")
				}
				return string(resp.GetPayload().GetData()), nil
			})
		},
	}
}

// gcpError turns the common Secret Manager errors into short messages. perm
// is the IAM permission the request needs.
func gcpError(err error, describe, perm string) error {
	switch status.Code(err) {
	case codes.NotFound:
		return fmt.Errorf("%s not found: %w", describe, err)
	case codes.PermissionDenied:
		return fmt.Errorf("access to %s denied: the identity needs %s: %w", describe, perm, err)
	case codes.Unauthenticated:
		return fmt.Errorf("authenticating to %s failed: %w", describe, err)
	default:
		return fmt.Errorf("reading %s: %w", describe, err)
	}
}
