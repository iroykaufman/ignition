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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coreos/ignition/v2/config/util"
	"github.com/coreos/ignition/v2/config/v3_7_experimental/types"

	"github.com/stretchr/testify/assert"
)

func TestRunKeyProvider(t *testing.T) {
	tests := []struct {
		name   string
		script string
		value  string
		err    string
	}{
		{"token", "printf 'Bearer secret'", "Bearer secret", ""},
		{"newline", "printf 'secret\\n'", "secret", ""},
		{"crlf", "printf 'secret\\r\\n'", "secret", ""},
		{"bare carriage return", "printf 'secret\\r'", "", "invalid header value"},
		{"stderr", "printf secret; printf diagnostic >&2", "secret", ""},
		{"empty", "true", "", "empty header value"},
		{"whitespace", "printf ' \\n'", "", "empty header value"},
		{"header injection", "printf 'secret\\r\\nX-Injected: yes'", "", "invalid header value"},
		{"extra newline", "printf 'secret\\n\\n'", "", "invalid header value"},
		{"nul", "printf 'secret\\000'", "", "invalid header value"},
		{"tab", "printf 'secret\\t'", "", "invalid header value"},
		{"failure", "printf secret; printf secret >&2; exit 1", "", "execution failed"},
		{"too large", "printf '%016385d' 0", "", "exceeds 16 KiB"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value, err := runKeyProvider(types.KeyProvider{Inline: &test.script})
			assert.Equal(t, test.value, value)
			if test.err == "" {
				assert.NoError(t, err)
			} else {
				if !assert.ErrorContains(t, err, test.err) {
					t.FailNow()
				}
				assert.NotContains(t, err.Error(), "secret")
			}
		})
	}
}

func TestKeyProviderPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helper with spaces")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf 'Bearer secret\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	provider := types.KeyProvider{Path: &path}
	value, err := runKeyProvider(provider)
	assert.NoError(t, err)
	assert.Equal(t, "Bearer secret", value)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = runKeyProvider(provider)
	assert.ErrorContains(t, err, "execution failed")
	provider.Path = util.StrToPtr(filepath.Join(t.TempDir(), "missing"))
	_, err = runKeyProvider(provider)
	assert.ErrorContains(t, err, "execution failed")
}

func TestKeyProviderTimeout(t *testing.T) {
	start := time.Now()
	_, err := runKeyProvider(types.KeyProvider{
		Inline:  util.StrToPtr("sleep 10 & wait"),
		Timeout: util.IntToPtr(1),
	})
	assert.ErrorContains(t, err, "timed out")
	assert.Less(t, time.Since(start), 4*time.Second, "timeout must also stop shell children")
}
