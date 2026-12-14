// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package boundedzip

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	e "github.com/dsx-ai-factory/nvkr/pkg/nvkr/errors"
)

func TestCanceledDirectoryReadPreservesBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := readerAt{ctx: ctx, src: bytes.NewReader([]byte("a")), remaining: 1}
	n, err := r.ReadAt(make([]byte, 1), 0)
	if n != 0 || !errors.Is(err, context.Canceled) || r.remaining != 1 {
		t.Fatalf("canceled read: n=%d, err=%v, remaining=%d", n, err, r.remaining)
	}
}

func TestRepeatedDirectoryReadsConsumeBudget(t *testing.T) {
	r := readerAt{ctx: t.Context(), src: bytes.NewReader([]byte("ab")), remaining: 4}
	var buf [2]byte
	for range 2 {
		if _, err := r.ReadAt(buf[:], 0); err != nil {
			t.Fatal(err)
		}
	}
	n, err := r.ReadAt(buf[:1], 0)
	var coded *e.Error
	if n != 0 || !errors.As(err, &coded) || coded.Code != e.CodeVerifyFailed {
		t.Fatalf("overlapping read beyond budget: n=%d, err=%v", n, err)
	}
}

func TestShortDirectoryReadChargesRequestedBytes(t *testing.T) {
	r := readerAt{ctx: t.Context(), src: bytes.NewReader([]byte("a")), remaining: 4}
	n, err := r.ReadAt(make([]byte, 2), 0)
	if n != 1 || !errors.Is(err, io.EOF) || r.remaining != 2 {
		t.Fatalf("short read: n=%d, err=%v, remaining=%d", n, err, r.remaining)
	}
}

func TestPayloadReadPolicyStartsAfterDirectory(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	member, err := w.CreateHeader(&zip.FileHeader{Name: "control", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("x"), 100)
	if _, err := member.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		limit      int64
		memberOnly bool
		refuseAt   string
	}{
		{name: "member limits", memberOnly: true},
		{name: "archive limit", limit: int64(buf.Len())},
		{name: "negative limit", limit: -1, refuseAt: "directory"},
		{name: "no payload reads", limit: 0, refuseAt: "open"},
		// The payload alone fits, but opening already spent part of the budget.
		{name: "header plus payload over budget", limit: int64(len(payload)), refuseAt: "read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := bytes.NewReader(buf.Bytes())
			var archive *zip.Reader
			var err error
			if tc.memberOnly {
				archive, err = NewMemberLimitedReader(t.Context(), src, src.Size())
			} else {
				archive, err = NewReader(t.Context(), src, src.Size(), tc.limit)
			}
			check := func(phase string, err error) {
				t.Helper()
				if tc.refuseAt != phase {
					if err != nil {
						t.Fatalf("unexpected %s error: %v", phase, err)
					}
					return
				}
				var coded *e.Error
				if !errors.As(err, &coded) || coded.Code != e.CodeVerifyFailed {
					t.Fatalf("expected verification failure at %s, got %v", phase, err)
				}
			}
			check("directory", err)
			if err != nil {
				return
			}
			file, err := archive.File[0].Open()
			check("open", err)
			if err != nil {
				return
			}
			got, err := io.ReadAll(file)
			if closeErr := file.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			check("read", err)
			if err == nil && !bytes.Equal(got, payload) {
				t.Fatal("stored payload changed")
			}
		})
	}
}
