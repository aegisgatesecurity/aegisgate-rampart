// SPDX-License-Identifier: Apache-2.0
//go:build cgo

// CGO-only floor tests for the retained-but-withdrawn ONNX helpers. The ML
// withdrawal (docs/ML-WITHDRAWN.md) keeps this code for the future retrain;
// these tests exercise its error/edge paths without loading any model.

package ml

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverONNXRuntimeLib(t *testing.T) {
	// An explicit existing path is returned verbatim.
	existing := filepath.Join(t.TempDir(), "libonnx.so")
	if err := os.WriteFile(existing, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := discoverONNXRuntimeLib(existing); got != existing {
		t.Fatalf("existing config path must win, got %q", got)
	}
	// A non-existent explicit path falls through to the other search stages.
	if got := discoverONNXRuntimeLib(filepath.Join(t.TempDir(), "missing.so")); got == filepath.Join(t.TempDir(), "missing.so") {
		t.Fatal("non-existent config path must not be returned")
	}
}

func TestComputeFileHash(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := computeFileHash(p)
	if err != nil || h == "" || h[:7] != "sha256:" {
		t.Fatalf("computeFileHash must return a sha256-prefixed hash, got %q err %v", h, err)
	}
	if _, err := computeFileHash(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("computeFileHash must fail on unreadable files")
	}
}

func TestLoadModelONNX_MissingModelFails(t *testing.T) {
	td := newLiveDetector(enabledConfig())
	defer td.Close()
	if err := td.loadModelONNX(filepath.Join(t.TempDir(), "no-model.onnx")); err == nil {
		t.Fatal("loadModelONNX must fail for a missing model file")
	}
	if td.loaded {
		t.Fatal("detector must remain unloaded after a failed load")
	}
}
