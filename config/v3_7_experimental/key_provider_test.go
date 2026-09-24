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

package v3_7_experimental

import (
	"fmt"
	"testing"

	"github.com/coreos/ignition/v2/config/util"
	"github.com/coreos/ignition/v2/config/v3_7_experimental/types"
	"github.com/coreos/ignition/v2/config/validate"

	"github.com/stretchr/testify/assert"
)

func TestParseKeyProvider(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		source   string
		headers  string
		valid    bool
		warning  bool
	}{
		{name: "inline", provider: `{"inline":"printf token"}`, valid: true},
		{name: "path", provider: `{"path":"/usr/bin/token"}`, valid: true},
		{name: "custom header", provider: `{"path":"/usr/bin/token","header":"X-API-Key","timeout":1}`, valid: true},
		{name: "unrelated header", provider: `{"inline":"printf token"}`, headers: `,"httpHeaders":[{"name":"X-Other","value":"value"}]`, valid: true},
		{name: "null", provider: `null`, valid: true, warning: true},
		{name: "empty", provider: `{}`, valid: true},
		{name: "header without script", provider: `{"header":"Authorization"}`},
		{name: "both", provider: `{"inline":"printf token","path":"/usr/bin/token"}`},
		{name: "blank script", provider: `{"inline":" \n "}`},
		{name: "nul script", provider: `{"inline":"printf\u0000token"}`},
		{name: "relative path", provider: `{"path":"bin/token"}`},
		{name: "empty path", provider: `{"path":""}`},
		{name: "nul path", provider: `{"path":"/bin/token\u0000"}`},
		{name: "empty header", provider: `{"inline":"printf token","header":""}`},
		{name: "invalid header", provider: `{"inline":"printf token","header":"X-Key\r\nInjected"}`},
		{name: "zero timeout", provider: `{"inline":"printf token","timeout":0}`},
		{name: "negative timeout", provider: `{"inline":"printf token","timeout":-1}`},
		{name: "excessive timeout", provider: `{"inline":"printf token","timeout":3601}`},
		{name: "conflicting header", provider: `{"inline":"printf token"}`, headers: `,"httpHeaders":[{"name":"authorization","value":"static"}]`},
		{name: "conflicting custom header", provider: `{"inline":"printf token","header":"X-API-Key"}`, headers: `,"httpHeaders":[{"name":"x-api-key","value":"static"}]`},
		{name: "http", provider: `{"inline":"printf token"}`, source: "http://example.com/config"},
		{name: "data", provider: `{"inline":"printf token"}`, source: "data:,config"},
		{name: "url credentials", provider: `{"inline":"printf token"}`, source: "https://user:password@example.com/config"},
	}
	for _, mode := range []string{"merge", "replace"} {
		for _, test := range tests {
			t.Run(mode+"/"+test.name, func(t *testing.T) {
				source := test.source
				if source == "" {
					source = "https://example.com/config"
				}
				ref := fmt.Sprintf(`{"source":%q,"keyProvider":%s%s}`, source, test.provider, test.headers)
				if mode == "merge" {
					ref = "[" + ref + "]"
				}
				raw := fmt.Sprintf(`{"ignition":{"version":"3.7.0-experimental","config":{%q:%s}}}`, mode, ref)
				_, r, err := Parse([]byte(raw))
				if test.valid {
					assert.NoError(t, err, r.String())
					if test.warning {
						assert.Len(t, r.Entries, 1)
					} else {
						assert.Empty(t, r.Entries)
					}
				} else {
					assert.Error(t, err)
					assert.True(t, r.IsFatal(), r.String())
				}
			})
		}
	}
}

func TestKeyProviderScope(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"missing source", `{"ignition":{"version":"3.7.0-experimental","config":{"replace":{"keyProvider":{"inline":"printf token"}}}}}`},
		{"file", `{"ignition":{"version":"3.7.0-experimental"},"storage":{"files":[{"path":"/file","contents":{"source":"https://example.com/file","keyProvider":{"inline":"printf token"}}}]}}`},
		{"append", `{"ignition":{"version":"3.7.0-experimental"},"storage":{"files":[{"path":"/file","append":[{"source":"https://example.com/file","keyProvider":{"inline":"printf token"}}]}]}}`},
		{"CA", `{"ignition":{"version":"3.7.0-experimental","security":{"tls":{"certificateAuthorities":[{"source":"https://example.com/ca","keyProvider":{"inline":"printf token"}}]}}}}`},
		{"LUKS key", `{"ignition":{"version":"3.7.0-experimental"},"storage":{"luks":[{"name":"luks","keyFile":{"source":"https://example.com/key","keyProvider":{"inline":"printf token"}}}]}}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, r, err := Parse([]byte(test.raw))
			assert.Error(t, err)
			assert.Contains(t, r.String(), "keyProvider")
		})
	}
}

func TestKeyProviderMergeAndTranslation(t *testing.T) {
	parent, r, err := Parse([]byte(`{"ignition":{"version":"3.7.0-experimental","config":{"replace":{"source":"https://example.com/config","keyProvider":{"inline":"printf parent"}}}}}`))
	if !assert.NoError(t, err, r.String()) {
		t.FailNow()
	}
	child := types.Config{Ignition: types.Ignition{Config: types.IgnitionConfig{Replace: types.Resource{
		KeyProvider: types.KeyProvider{Inline: util.StrToPtr("printf child")},
	}}}}
	merged := Merge(parent, child)
	assert.Equal(t, child.Ignition.Config.Replace.KeyProvider, merged.Ignition.Config.Replace.KeyProvider)
	assert.Nil(t, merged.Ignition.Config.Replace.KeyProvider.Path)
	// Providers follow the normal recursive object merge rules. Combining
	// incompatible script forms is invalid and must never silently pick one.
	child.Ignition.Config.Replace.KeyProvider = types.KeyProvider{Path: util.StrToPtr("/usr/bin/token")}
	merged = Merge(parent, child)
	assert.True(t, validate.ValidateWithContext(merged, nil).IsFatal())

	translated, r, err := ParseCompatibleVersion([]byte(`{"ignition":{"version":"3.6.0","config":{"replace":{"source":"https://example.com/config","httpHeaders":[{"name":"Authorization","value":"static"}]}}}}`))
	if !assert.NoError(t, err, r.String()) {
		t.FailNow()
	}
	assert.False(t, translated.Ignition.Config.Replace.KeyProvider.IsDefined())
	assert.Equal(t, "static", *translated.Ignition.Config.Replace.HTTPHeaders[0].Value)
}
