// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Package boundedzip limits directory parsing of already size-bounded CI archives.
package boundedzip

import (
	"archive/zip"
	"context"
	"io"

	e "github.com/dsx-ai-factory/nvkr/pkg/nvkr/errors"
)

// MaxDirectoryReadBytes counts requested bytes, including repeated footer reads.
const MaxDirectoryReadBytes = 1 << 20

// NewReader budgets directory reads independently of subsequent reads of local
// headers and compressed data. One synchronous extractor owns the returned ZIP.
// Callers must still check membership and bound uncompressed bytes.
func NewReader(ctx context.Context, src io.ReaderAt, size, payloadReadLimit int64) (*zip.Reader, error) {
	if payloadReadLimit < 0 {
		return nil, e.New(e.CodeVerifyFailed, "ZIP payload read limit cannot be negative")
	}
	return newReader(ctx, src, size, &payloadReadLimit)
}

// NewMemberLimitedReader applies the directory budget but leaves payload
// accounting to the caller's per-member limits.
func NewMemberLimitedReader(ctx context.Context, src io.ReaderAt, size int64) (*zip.Reader, error) {
	return newReader(ctx, src, size, nil)
}

func newReader(ctx context.Context, src io.ReaderAt, size int64, payloadReadLimit *int64) (*zip.Reader, error) {
	r := &readerAt{ctx: ctx, src: src, remaining: MaxDirectoryReadBytes}
	archive, err := zip.NewReader(r, size)
	if err != nil {
		return nil, err
	}
	r.payload = true
	if payloadReadLimit != nil {
		r.remaining = *payloadReadLimit
	} else {
		r.memberLimitsOnly = true
	}
	return archive, nil
}

type readerAt struct {
	ctx              context.Context
	src              io.ReaderAt
	remaining        int64
	payload          bool
	memberLimitsOnly bool
}

func (r *readerAt) ReadAt(p []byte, off int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if !r.memberLimitsOnly {
		if int64(len(p)) > r.remaining {
			if r.payload {
				return 0, e.New(e.CodeVerifyFailed, "ZIP payload exceeds its read bound")
			}
			return 0, e.New(e.CodeVerifyFailed, "ZIP metadata exceeds its read bound")
		}
		r.remaining -= int64(len(p))
	}
	n, err := r.src.ReadAt(p, off)
	if cause := r.ctx.Err(); cause != nil {
		return n, cause
	}
	return n, err
}
