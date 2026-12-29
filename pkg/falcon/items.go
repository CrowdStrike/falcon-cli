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

package falcon

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// ItemErrors is the error of a call on many IDs that failed for some of them
// only. The API named each ID that failed; the other IDs succeeded.
type ItemErrors struct {
	// Operation is the gofalcon operation, such as "DeleteRuleOverride".
	Operation string
	// Failed is the error of each ID that failed, by ID.
	Failed map[string]string
}

func (e *ItemErrors) Error() string {
	ids := make([]string, 0, len(e.Failed))
	for id := range e.Failed {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return fmt.Sprintf("%s: failed for %s", e.Operation, strings.Join(ids, ", "))
}

// apiError is an entry of the errors array of an API response.
type apiError struct {
	Code    any    `json:"code"`
	ID      string `json:"id"`
	Message string `json:"message"`
}

// ItemsResult returns the error of a call on ids, from the gofalcon response
// and error. Some APIs report the IDs that failed in the errors of the body,
// and the HTTP status is then 200, 207 or 404 for the whole call. So:
//
//   - When the body has no errors and err is nil, it returns nil.
//   - When each error names one of ids, it returns an *ItemErrors with those
//     IDs. The other IDs succeeded.
//   - Otherwise the call failed as a whole: it returns the API error, or for
//     a success status the messages of the body.
//
// resp is the response of a success status, or nil.
func ItemsResult(operation string, ids []string, resp any, err error) error {
	errs, ok := payloadErrors(resp)
	if !ok && err != nil {
		errs, _ = payloadErrors(err)
	}
	if err == nil && len(errs) == 0 {
		return nil
	}
	failed := map[string]string{}
	for _, e := range errs {
		id, ok := findID(ids, e.ID)
		if !ok {
			failed = nil
			break
		}
		failed[id] = itemMessage(operation, e)
	}
	if len(failed) > 0 {
		return &ItemErrors{Operation: operation, Failed: failed}
	}
	if err != nil {
		return HandleAPIError(err, operation)
	}
	msgs := make([]string, 0, len(errs))
	for _, e := range errs {
		msgs = append(msgs, e.Message)
	}
	return fmt.Errorf("%s: %s", operation, strings.Join(msgs, "; "))
}

func itemMessage(operation string, e apiError) string {
	if code := fmt.Sprint(e.Code); e.Code != nil && code != "" && code != "0" {
		return fmt.Sprintf("%s: %s (HTTP %s)", operation, e.Message, code)
	}
	return fmt.Sprintf("%s: %s", operation, e.Message)
}

// findID returns the ID of ids that id names, in any case.
func findID(ids []string, id string) (string, bool) {
	if id == "" {
		return "", false
	}
	for _, want := range ids {
		if strings.EqualFold(want, id) {
			return want, true
		}
	}
	return "", false
}

// payloadErrors returns the errors array of a gofalcon response or typed
// error: the value has a GetPayload method that returns the body. ok is
// false when v has no body.
func payloadErrors(v any) ([]apiError, bool) {
	if v == nil {
		return nil, false
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer && rv.IsNil() {
		return nil, false
	}
	m := rv.MethodByName("GetPayload")
	if !m.IsValid() || m.Type().NumIn() != 0 || m.Type().NumOut() != 1 {
		return nil, false
	}
	payload := m.Call(nil)[0]
	if payload.Kind() == reflect.Pointer && payload.IsNil() {
		return nil, false
	}
	b, err := json.Marshal(payload.Interface())
	if err != nil {
		return nil, false
	}
	var body struct {
		Errors []apiError `json:"errors"`
	}
	if json.Unmarshal(b, &body) != nil {
		return nil, false
	}
	return body.Errors, true
}
