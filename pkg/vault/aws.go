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
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"
)

// awsSource reads one AWS Secrets Manager secret whose value is a JSON object
// of settings. Credentials come from the AWS SDK's default chain: env vars,
// the shared config and SSO, or an instance or task role.
func awsSource(l Locator) source {
	describe := fmt.Sprintf("AWS Secrets Manager secret %q", l.AWSSecretName)
	return source{
		describe: describe,
		fetch: func(ctx context.Context, want []string) (map[string]string, error) {
			var opts []func(*awsconfig.LoadOptions) error
			if l.AWSSecretRegion != "" {
				opts = append(opts, awsconfig.WithRegion(l.AWSSecretRegion))
			}
			cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
			if err != nil {
				return nil, fmt.Errorf("loading the AWS configuration: %w", err)
			}
			if cfg.Region == "" {
				return nil, fmt.Errorf("%s: no AWS region: set aws_secret_region or AWS_REGION", describe)
			}
			out, err := secretsmanager.NewFromConfig(cfg).GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
				SecretId: aws.String(l.AWSSecretName),
			})
			if err != nil {
				return nil, awsError(err, describe)
			}
			if out.SecretString == nil {
				return nil, fmt.Errorf("%s has no string value", describe)
			}
			return parseJSONSettings(*out.SecretString, want, describe)
		},
	}
}

// parseJSONSettings returns the settings in want from a JSON object. Keys
// match as Normalize says, and numbers and booleans become strings, so
// {"FALCON_PAGE_SIZE": 50} sets page_size. A null value is unset; a blank
// string is an error that names its key, since it would otherwise override a
// good value in the config file.
func parseJSONSettings(data string, want []string, describe string) (map[string]string, error) {
	raw := map[string]any{}
	if err := json.Unmarshal([]byte(data), &raw); err != nil {
		// The error can quote the value, which may be a secret.
		return nil, fmt.Errorf("%s is not a JSON object of settings", describe)
	}
	names := make([]string, 0, len(raw))
	for name := range raw {
		names = append(names, name)
	}
	picked, err := pick(names, want, false)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", describe, err)
	}
	values := make(map[string]string, len(picked))
	for key, name := range picked {
		switch v := raw[name].(type) {
		case string:
			if strings.TrimSpace(v) == "" {
				return nil, fmt.Errorf("%s: %q is empty: give it a value, or remove it", describe, name)
			}
			values[key] = strings.TrimSpace(v)
		case float64, bool:
			values[key] = fmt.Sprint(v)
		case nil:
		default:
			return nil, fmt.Errorf("%s: %q must be a string, number or boolean", describe, name)
		}
	}
	return values, nil
}

// awsError turns the common Secrets Manager errors into short messages.
func awsError(err error, describe string) error {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return fmt.Errorf("reading %s: %w", describe, err)
	}
	switch apiErr.ErrorCode() {
	case "ResourceNotFoundException":
		return fmt.Errorf("%s not found: %w", describe, err)
	case "AccessDeniedException", "UnauthorizedOperation":
		return fmt.Errorf("access to %s denied: the AWS identity needs secretsmanager:GetSecretValue: %w", describe, err)
	case "DecryptionFailure":
		return fmt.Errorf("decrypting %s failed: the AWS identity needs kms:Decrypt on its key: %w", describe, err)
	default:
		return fmt.Errorf("reading %s: %w", describe, err)
	}
}
