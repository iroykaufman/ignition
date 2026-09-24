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

package exec

import (
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/coreos/ignition/v2/config/util"
	latest "github.com/coreos/ignition/v2/config/v3_7_experimental"
	"github.com/coreos/ignition/v2/config/v3_7_experimental/types"
	"github.com/coreos/ignition/v2/internal/log"
	"github.com/coreos/ignition/v2/internal/resource"
	"github.com/coreos/ignition/v2/internal/state"

	"github.com/stretchr/testify/assert"
	"github.com/vincent-petithory/dataurl"
)

func configFetcherForServer(t *testing.T, server *httptest.Server) *ConfigFetcher {
	t.Helper()
	logger := log.New(true)
	f := &ConfigFetcher{Logger: &logger, Fetcher: &resource.Fetcher{Logger: &logger}, State: &state.State{}}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	err := f.Fetcher.UpdateHttpTimeoutsAndCAs(types.Timeouts{HTTPTotal: util.IntToPtr(3)}, []types.Resource{
		{Source: util.StrToPtr(dataurl.EncodeBytes(ca))},
	}, types.Proxy{})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRenderConfigKeyProvider(t *testing.T) {
	for _, mode := range []string{"merge", "replace"} {
		for _, kind := range []string{"inline", "path"} {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				dir := t.TempDir()
				counter := filepath.Join(dir, "count")
				// The key is assembled at execution time, so it cannot already
				// occur in the input or rendered config.
				script := fmt.Sprintf("printf x >> '%s'\nprintf 'Bearer %%s%%s\\n' dynamic -secret\n", counter)
				provider := types.KeyProvider{Inline: &script}
				if kind == "path" {
					path := filepath.Join(dir, "provider")
					if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0700); err != nil {
						t.Fatal(err)
					}
					provider = types.KeyProvider{Path: &path, Header: util.StrToPtr("X-API-Key")}
				}
				var requests atomic.Int32
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					assert.Equal(t, "Bearer dynamic-secret", r.Header.Get(provider.HeaderName()))
					assert.Equal(t, "preserved", r.Header.Get("X-Other"))
					if requests.Add(1) == 1 {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					_, _ = fmt.Fprint(w, `{"ignition":{"version":"3.7.0-experimental"},"storage":{"files":[{"path":"/child"}]}}`)
				}))
				defer server.Close()
				f := configFetcherForServer(t, server)
				cfg := types.Config{
					Ignition: types.Ignition{Version: types.MaxVersion.String()},
					Storage:  types.Storage{Files: []types.File{{Node: types.Node{Path: "/parent"}}}},
				}
				ref := types.Resource{
					Source: &server.URL, KeyProvider: provider,
					HTTPHeaders: types.HTTPHeaders{{Name: "X-Other", Value: util.StrToPtr("preserved")}},
				}
				if mode == "merge" {
					cfg.Ignition.Config.Merge = []types.Resource{ref}
				} else {
					cfg.Ignition.Config.Replace = ref
				}
				// Exercise JSON parsing/validation as well as runtime fetching.
				raw, err := json.Marshal(cfg)
				if !assert.NoError(t, err) {
					t.FailNow()
				}
				cfg, report, err := latest.Parse(raw)
				if !assert.NoError(t, err, report.String()) {
					t.FailNow()
				}
				rendered, err := f.RenderConfig(cfg)
				if !assert.NoError(t, err) {
					t.FailNow()
				}
				var paths []string
				for _, file := range rendered.Storage.Files {
					paths = append(paths, file.Path)
				}
				if mode == "merge" {
					assert.Equal(t, []string{"/parent", "/child"}, paths)
				} else {
					assert.Equal(t, []string{"/child"}, paths)
				}
				assert.EqualValues(t, 2, requests.Load())
				count, err := os.ReadFile(counter)
				assert.NoError(t, err)
				assert.Equal(t, "x", string(count), "HTTP retries must not reexecute the provider")
				raw, err = json.Marshal(rendered)
				assert.NoError(t, err)
				assert.NotContains(t, string(raw), "dynamic-secret")
				assert.Equal(t, "X-Other", ref.HTTPHeaders[0].Name, "do not modify input headers")
			})
		}
	}
}

func TestKeyProviderDeferredOffline(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	logger := log.New(true)
	f := ConfigFetcher{Logger: &logger, Fetcher: &resource.Fetcher{Logger: &logger, Offline: true}, State: &state.State{}}
	_, err := f.fetchReferencedConfig(types.Resource{
		Source:      util.StrToPtr("https://example.com/config"),
		KeyProvider: types.KeyProvider{Inline: util.StrToPtr(fmt.Sprintf("touch '%s'; printf token", marker))},
	})
	assert.ErrorIs(t, err, resource.ErrNeedNet)
	_, err = os.Stat(marker)
	assert.True(t, os.IsNotExist(err), "provider must not run offline")
}

func TestKeyProviderFailurePreventsFetch(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()
	f := configFetcherForServer(t, server)
	_, err := f.fetchReferencedConfig(types.Resource{
		Source:      &server.URL,
		KeyProvider: types.KeyProvider{Inline: util.StrToPtr("printf secret >&2; exit 1")},
	})
	assert.ErrorContains(t, err, "keyProvider execution failed")
	assert.Zero(t, requests.Load())
}

func TestKeyProviderRedirects(t *testing.T) {
	for _, destination := range []string{"same origin", "other origin", "http downgrade"} {
		t.Run(destination, func(t *testing.T) {
			var reached atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached.Add(1)
				assert.Equal(t, "secret", r.Header.Get("X-API-Key"))
				_, _ = fmt.Fprint(w, `{"ignition":{"version":"3.7.0-experimental"}}`)
			})
			other := httptest.NewTLSServer(handler)
			defer other.Close()
			plain := httptest.NewServer(handler)
			defer plain.Close()
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/config" {
					handler.ServeHTTP(w, r)
					return
				}
				target := server.URL + "/config"
				if destination == "other origin" {
					target = other.URL + "/config"
				} else if destination == "http downgrade" {
					target = plain.URL + "/config"
				}
				http.Redirect(w, r, target, http.StatusFound)
			}))
			defer server.Close()
			f := configFetcherForServer(t, server)
			_, err := f.fetchReferencedConfig(types.Resource{
				Source:      &server.URL,
				KeyProvider: types.KeyProvider{Inline: util.StrToPtr("printf secret"), Header: util.StrToPtr("X-API-Key")},
			})
			if destination == "same origin" {
				assert.NoError(t, err)
				assert.EqualValues(t, 1, reached.Load())
			} else {
				assert.Error(t, err)
				assert.Zero(t, reached.Load())
			}
		})
	}
}

func TestNestedKeyProviderCompressionAndVerification(t *testing.T) {
	body := []byte(`{"ignition":{"version":"3.7.0-experimental"},"storage":{"files":[{"path":"/nested"}]}}`)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, validHash := range []bool{true, false} {
		t.Run(fmt.Sprintf("valid hash %v", validHash), func(t *testing.T) {
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/nested" {
					assert.Equal(t, "nested-key", r.Header.Get("Authorization"))
					assert.Empty(t, r.Header.Get("X-API-Key"))
					_, _ = w.Write(compressed.Bytes())
					return
				}
				assert.Equal(t, "outer-key", r.Header.Get("X-API-Key"))
				hash := sha512.Sum512(body)
				if !validHash {
					hash[0] ^= 1
				}
				_, _ = fmt.Fprintf(w, `{"ignition":{"version":"3.7.0-experimental","config":{"replace":{"source":%q,"compression":"gzip","verification":{"hash":"sha512-%x"},"keyProvider":{"inline":"printf nested-key"}}}}}`, server.URL+"/nested", hash)
			}))
			defer server.Close()
			f := configFetcherForServer(t, server)
			cfg := types.Config{Ignition: types.Ignition{
				Version: types.MaxVersion.String(),
				Config: types.IgnitionConfig{Merge: []types.Resource{{
					Source:      &server.URL,
					KeyProvider: types.KeyProvider{Inline: util.StrToPtr("printf outer-key"), Header: util.StrToPtr("X-API-Key")},
				}}},
			}}
			rendered, err := f.RenderConfig(cfg)
			if validHash {
				if !assert.NoError(t, err) || !assert.Len(t, rendered.Storage.Files, 1) {
					t.FailNow()
				}
				assert.Equal(t, "/nested", rendered.Storage.Files[0].Path)
			} else {
				assert.Error(t, err)
			}
		})
	}
}
