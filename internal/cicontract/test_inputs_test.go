// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package cicontract

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestInputTestPackages(t *testing.T) {
	makefile, err := filepath.Abs("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	f := mergeMainFixture{t: t, env: scratchGitEnv(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")}
	// Capture the invocation instead of recursively testing this package.
	bin := t.TempDir()
	f.write(bin, "go", `#!/bin/sh
if [ "$1" = test ]; then echo "$*"; else exec "$REAL_GO" "$@"; fi
`)
	t.Setenv("REAL_GO", filepath.Join(runtime.GOROOT(), "bin", "go"))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GO_TEST_FLAGS", "-short")
	t.Setenv("GO_TEST_TIMEOUT", "42s")
	t.Setenv("TEST_INPUTS_BASE", "")
	const prefix = "test -timeout 42s -short -count=1 -p=1 "
	out, err := makeTarget(t, makefile, "../..", "test-inputs")
	if err != nil || !strings.HasPrefix(out, prefix) || strings.Count(out, "\n") != 1 {
		t.Fatalf("test-inputs: %v\n%s", err, out)
	}
	for _, pkg := range []string{"lifecycle", "buildgraph", "catalog", "qualification"} {
		if !slices.Contains(strings.Fields(out), "./pkg/nvkr/"+pkg) {
			t.Errorf("missing %s: %s", pkg, out)
		}
	}

	repo := t.TempDir()
	f.must(repo, "git", "init", "-q")
	f.must(repo, "git", "config", "user.name", "Fixture")
	f.must(repo, "git", "config", "user.email", "test@example.invalid")
	f.write(repo, "go.mod", "module example.org/check\n")
	f.write(repo, "read_test.go", `filepath.Join("docs", "examples", "catalog")`)
	f.write(repo, "opt/tool_test.go", "//go:build integration\n\npackage opt\n// toolchains/tool\n")
	f.commit(repo, "base")
	t.Setenv("TEST_INPUTS_BASE", "HEAD^")
	for _, tc := range []struct {
		path, want string
	}{
		{"docs/examples/guide.md", ""},
		{"inputs/catalogs/test.yaml", prefix + ".\n"},
		{"toolchains/tool/Dockerfile", prefix + ".\n"},
		{"testdata/pins.lock.yaml", prefix + ".\n"},
	} {
		f.write(repo, tc.path, "changed\n")
		f.commit(repo, tc.path)
		out, err := makeTarget(t, makefile, repo, "test-inputs")
		if err != nil || out != tc.want {
			t.Errorf("%s: want %q, got %q (%v)", tc.path, tc.want, out, err)
		}
	}
}
