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

package types

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/coreos/vcontext/path"
	"github.com/coreos/vcontext/report"
	"golang.org/x/net/http/httpguts"
)

func (p KeyProvider) Validate(c path.ContextPath) (r report.Report) {
	if !p.IsDefined() {
		return
	}
	if (p.Inline == nil) == (p.Path == nil) {
		r.AddOnError(c, errors.New("keyProvider requires exactly one of inline and path"))
	}
	if p.Inline != nil && (strings.TrimSpace(*p.Inline) == "" || strings.ContainsRune(*p.Inline, '\x00')) {
		r.AddOnError(c.Append("inline"), errors.New("keyProvider inline script must be nonempty and contain no NUL bytes"))
	}
	if p.Path != nil && (!filepath.IsAbs(*p.Path) || strings.ContainsRune(*p.Path, '\x00')) {
		r.AddOnError(c.Append("path"), errors.New("keyProvider path must be absolute and contain no NUL bytes"))
	}
	if !httpguts.ValidHeaderFieldName(p.HeaderName()) {
		r.AddOnError(c.Append("header"), errors.New("keyProvider header must be a valid HTTP header name"))
	}
	if p.Timeout != nil && (*p.Timeout < 1 || *p.Timeout > 3600) {
		r.AddOnError(c.Append("timeout"), errors.New("keyProvider timeout must be between 1 and 3600 seconds"))
	}
	return
}

// IsDefined reports whether a dynamic header provider has been configured.
func (p KeyProvider) IsDefined() bool {
	return p != (KeyProvider{})
}

// HeaderName returns the configured authentication header or its default.
func (p KeyProvider) HeaderName() string {
	if p.Header == nil {
		return "Authorization"
	}
	return *p.Header
}
