// Copyright 2026 Red Hat, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package resource

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/ignition/v2/internal/log"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/stretchr/testify/assert"
)

func TestShouldRetryHttp(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		retryCodes []int
		out        bool
	}{
		{"nil", 429, nil, false},
		{"empty", 429, []int{}, false},
		{"one", 429, []int{429}, true},
		{"first", 408, []int{408, 429}, true},
		{"last", 429, []int{408, 429}, true},
		{"missing", 404, []int{408, 429}, false},
		{"below server error", 499, nil, false},
		{"server error", 500, nil, true},
		{"higher server error", 503, []int{}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			opts := FetchOptions{RetryCodes: test.retryCodes}
			if got := shouldRetryHttp(test.statusCode, opts); got != test.out {
				t.Errorf("shouldRetryHttp(%d, %+v) = %t, want %t", test.statusCode, opts, got, test.out)
			}
		})
	}
}

type redirectTransport func(*http.Request) (*http.Response, error)

func (f redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestRestrictedAzureBlobUsesHTTPHeaders(t *testing.T) {
	logger := log.New(true)
	requests := 0
	f := Fetcher{
		Logger: &logger,
		// An SDK credential must not override the explicit dynamic header.
		AzSession: &azidentity.DefaultAzureCredential{},
		client: &HttpClient{
			logger: &logger, timeout: time.Second,
			client: &http.Client{Transport: redirectTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				assert.Equal(t, "Bearer dynamic", req.Header.Get("Authorization"))
				return &http.Response{
					StatusCode: http.StatusOK, Header: make(http.Header),
					Body: io.NopCloser(strings.NewReader("config")), Request: req,
				}, nil
			})},
		},
	}
	u, err := url.Parse("https://account.blob.core.windows.net/container/config")
	if err != nil {
		t.Fatal(err)
	}
	body, err := f.FetchToBuffer(*u, FetchOptions{
		Headers: http.Header{"Authorization": {"Bearer dynamic"}}, SameOriginRedirects: true,
	})
	assert.NoError(t, err)
	assert.Equal(t, "config", string(body))
	assert.Equal(t, 1, requests)
}

func TestSameOriginRedirects(t *testing.T) {
	tests := []struct {
		target  string
		allowed bool
	}{
		{"https://config.example/next", true},
		{"https://CONFIG.example/next", true},
		{"https://other.example/next", false},
		{"https://config.example:8443/next", false},
		{"http://config.example/next", false},
		{"https://user:password@config.example/next", false},
	}
	for _, test := range tests {
		t.Run(test.target, func(t *testing.T) {
			requests := 0
			client := &http.Client{Transport: redirectTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				assert.Equal(t, "secret", req.Header.Get("X-API-Key"))
				response := &http.Response{
					StatusCode: http.StatusOK, Header: make(http.Header),
					Body: io.NopCloser(strings.NewReader("")), Request: req,
				}
				if requests == 1 {
					response.StatusCode = http.StatusFound
					response.Header.Set("Location", test.target)
				}
				return response, nil
			})}
			logger := log.New(true)
			c := HttpClient{client: client, logger: &logger, timeout: time.Second}
			body, status, cancel, err := c.httpReaderWithHeader(FetchOptions{
				Headers: http.Header{"X-Api-Key": {"secret"}}, SameOriginRedirects: true,
			}, "https://config.example/start")
			if cancel != nil {
				defer cancel()
			}
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer body.Close()
			if test.allowed {
				assert.Equal(t, 2, requests)
				assert.Equal(t, http.StatusOK, status)
			} else {
				assert.Equal(t, 1, requests)
				assert.Equal(t, http.StatusFound, status)
			}
			assert.Nil(t, client.CheckRedirect, "do not modify the shared client")
		})
	}
}
