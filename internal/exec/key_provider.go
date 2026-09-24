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
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/coreos/ignition/v2/config/v3_7_experimental/types"

	"github.com/coreos/vcontext/path"
)

const maxKeyProviderOutput = 16 * 1024

// keyOutput bounds memory use and stops the provider if it exceeds the limit.
type keyOutput struct {
	buffer   bytes.Buffer
	cancel   context.CancelFunc
	overflow bool
}

func (b *keyOutput) Write(p []byte) (int, error) {
	if len(p) > maxKeyProviderOutput-b.buffer.Len() {
		b.overflow = true
		b.cancel()
		return 0, errors.New("keyProvider output exceeds 16 KiB")
	}
	return b.buffer.Write(p)
}

// runKeyProvider deliberately avoids LogCmd: scripts and their output can
// contain credentials. Never include stdout, stderr, or command arguments in
// returned errors, either.
func runKeyProvider(provider types.KeyProvider) (string, error) {
	if r := provider.Validate(path.New("json")); !provider.IsDefined() || r.IsFatal() {
		return "", errors.New("invalid keyProvider")
	}
	timeout := 30 * time.Second
	if provider.Timeout != nil {
		timeout = time.Duration(*provider.Timeout) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var cmd *exec.Cmd
	if provider.Inline != nil {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-s")
		cmd.Stdin = strings.NewReader(*provider.Inline)
	} else {
		cmd = exec.CommandContext(ctx, *provider.Path)
	}
	// Kill the process group on timeout, including helpers spawned by a shell.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	output := &keyOutput{cancel: cancel}
	cmd.Stdout = output
	cmd.Stderr = io.Discard
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		// The provider exited but descendants kept its pipes open. Stop
		// those descendants as well as rejecting the incomplete result.
		_ = cmd.Cancel()
	}
	if output.overflow {
		return "", errors.New("keyProvider output exceeds 16 KiB")
	}
	if ctx.Err() != nil {
		return "", errors.New("keyProvider timed out")
	}
	if err != nil {
		return "", errors.New("keyProvider execution failed")
	}
	value := output.buffer.String()
	if strings.HasSuffix(value, "\n") {
		value = strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r")
	}
	if strings.TrimSpace(value) == "" {
		return "", errors.New("keyProvider returned an empty header value")
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return "", errors.New("keyProvider returned an invalid header value")
		}
	}
	return value, nil
}
