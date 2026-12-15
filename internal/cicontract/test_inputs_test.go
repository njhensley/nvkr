// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package cicontract

import (
	"os"
	"os/exec"
	"path/filepath"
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
	realGo, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	f.write(bin, "go", `#!/bin/sh
if [ "$1" != test ]; then exec "$REAL_GO" "$@"; fi
test -f "$GOWORK" || exit 1
if [ -f nested/go.mod ]; then "$REAL_GO" list -find . ./nested >/dev/null || exit 1; fi
echo "$*"
`)
	t.Setenv("REAL_GO", realGo)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GOFLAGS", "-mod=mod")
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
	f.write(repo, "go.mod", "module example.org/check\n")
	f.write(repo, "mixed/read_test.go", "package mixed\n")
	if out, err := makeTarget(t, makefile, repo, "test-inputs"); err != nil || out != "" {
		t.Fatalf("no matches: %v\n%s", err, out)
	}
	f.write(repo, "opt/tool_test.go", "//go:build integration && linux\n\npackage opt\n// toolchains/tool\n")
	f.write(repo, "mixed/mock_test.go", "//go:build nvkrbootmock\n\npackage mixed\n// inputs/tool\n")
	f.write(repo, "mixed/tool_windows_test.go", "package mixed\n// toolchains/tool\n")
	if out, err := makeTarget(t, makefile, repo, "test-inputs"); err != nil || out != "" {
		t.Fatalf("inactive tests: %v\n%s", err, out)
	}
	f.write(repo, "read_test.go", "package check\n// filepath.Join(\"docs\", \"examples\", \"catalog\")\n")
	f.write(repo, "docs/read_test.go", "package docs\n// docs/examples/catalog\n")
	f.write(repo, "join/read_test.go", "package join\n// filepath.Join(root, \"inputs\", \"catalog\")\n")
	f.write(repo, "nested/go.mod", "module example.org/nested\n")
	f.write(repo, "nested/read_test.go", "package nested_test\n// inputs/catalog\n")
	f.write(repo, "tools/read_test.go", "package tools\n// toolchains/tool\n")
	const want = prefix + ". ./docs ./join ./nested ./tools\n"
	if out, err := makeTarget(t, makefile, repo, "test-inputs"); err != nil || out != want {
		t.Fatalf("source tree without Git: want %q, got %q (%v)", want, out, err)
	}
	f.must(repo, "git", "init", "-q")
	f.must(repo, "git", "config", "user.name", "Fixture")
	f.must(repo, "git", "config", "user.email", "test@example.invalid")
	f.commit(repo, "active tests")
	f.must(repo, "git", "checkout", "-qb", "upstream")
	f.write(repo, "inputs/upstream.yaml", "upstream\n")
	f.commit(repo, "upstream only")
	f.must(repo, "git", "checkout", "-qb", "feature", "HEAD^")
	for _, tc := range []struct {
		base, path, want string
	}{
		{"upstream", "docs/examples/guide.md", ""},
		{"HEAD^", "inputs/catalogs/test.yaml", want},
		{"HEAD^", "toolchains/tool/Dockerfile", want},
		{"HEAD^", "testdata/pins.lock.yaml", want},
		{"HEAD^", "Cargo.lock", want},
		{"HEAD^", "ui/package-lock.json", want},
		{"HEAD^", "ui/pnpm-lock.yaml", want},
		{"HEAD^", "go.sum", want},
		{"HEAD^", "nested/go.sum", want},
		{"HEAD^", "nested/go.work.sum", want},
	} {
		t.Setenv("TEST_INPUTS_BASE", tc.base)
		f.write(repo, tc.path, "")
		f.commit(repo, tc.path)
		out, err := makeTarget(t, makefile, repo, "test-inputs")
		if err != nil || out != tc.want {
			t.Errorf("%s: want %q, got %q (%v)", tc.path, tc.want, out, err)
		}
	}
}
