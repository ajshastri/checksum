package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewHash(t *testing.T) {
	tests := []struct {
		algorithm string
		wantErr   bool
	}{
		{"md4", false},
		{"md5", false},
		{"sha1", false},
		{"sha224", false},
		{"sha2-224", false},
		{"sha256", false},
		{"sha2-256", false},
		{"SHA256", false},
		{"sha384", false},
		{"sha2-384", false},
		{"sha512", false},
		{"sha2-512", false},
		{"sha512_224", false},
		{"sha2-512_224", false},
		{"sha512_256", false},
		{"sha2-512_256", false},
		{"sha3-224", false},
		{"sha3-256", false},
		{"sha3-384", false},
		{"sha3-512", false},
		{"blake2b-256", false},
		{"blake2b-384", false},
		{"blake2b-512", false},
		{"blake2b", false},
		{"blake2s-256", false},
		{"blake2s", false},
		{"unknown", true},
		{"", true},
	}

	for _, tc := range tests {
		t.Run(tc.algorithm, func(t *testing.T) {
			h, err := newHash(tc.algorithm)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("newHash(%q) expected error, got nil", tc.algorithm)
				}
				if !errors.Is(err, errUnknownAlgorithm) {
					t.Fatalf("newHash(%q) error = %v, want errUnknownAlgorithm", tc.algorithm, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("newHash(%q) unexpected error: %v", tc.algorithm, err)
			}
			if h == nil {
				t.Fatalf("newHash(%q) returned nil hash", tc.algorithm)
			}
		})
	}
}

func TestComputeReaderHash(t *testing.T) {
	const input = "hello checksum\n"

	tests := []struct {
		algorithm string
		want      string
	}{
		{"md4", "4d4090f1689591c0eeb5ee7f641c64cb"},
		{"md5", "80317437f4b5cabf233cb6f139d29c1b"},
		{"sha1", "c98cd2493c3f31ea0cfc1b1cf9df6184c64fb89d"},
		{"sha224", "37673bddeb37ff6c852f534f0df0dce6b056d88194237bf010cbaa37"},
		{"sha2-224", "37673bddeb37ff6c852f534f0df0dce6b056d88194237bf010cbaa37"},
		{"sha256", "4d810e9e8017aaccc2573e3925be756cf8dae6edc80f5faaa6abc7e537c433a5"},
		{"sha2-256", "4d810e9e8017aaccc2573e3925be756cf8dae6edc80f5faaa6abc7e537c433a5"},
		{"sha384", "3489ceaea550e19500e1d76c5416bcaa7f2d2107f6ff0e68fada566c7efc927ae2359d4bad43ffd30e84c4232a9224da"},
		{"sha2-384", "3489ceaea550e19500e1d76c5416bcaa7f2d2107f6ff0e68fada566c7efc927ae2359d4bad43ffd30e84c4232a9224da"},
		{"sha512", "fbbf25e741eb305a2676ba85894b4b916d6bdfb65f74c28d7168f29adb720eea82cca19baaa93e45e0af676f0cf82a7d4eed1f866346304ffef4f379a60ef4fb"},
		{"sha2-512", "fbbf25e741eb305a2676ba85894b4b916d6bdfb65f74c28d7168f29adb720eea82cca19baaa93e45e0af676f0cf82a7d4eed1f866346304ffef4f379a60ef4fb"},
		{"sha512_224", "06a06c564f4e23de74eb8b43abbbdee010dc843d2ddea9811c1d3608"},
		{"sha2-512_224", "06a06c564f4e23de74eb8b43abbbdee010dc843d2ddea9811c1d3608"},
		{"sha512_256", "753d2a36d406d5ad850c47ea8d7a634763685f1c974d1dfe0b374285e242b5c2"},
		{"sha2-512_256", "753d2a36d406d5ad850c47ea8d7a634763685f1c974d1dfe0b374285e242b5c2"},
		{"sha3-224", "405a57879c8b66e6305997e0a452c577944ba81927328f68951c87bf"},
		{"sha3-256", "34b5bc9070f1f295075ad68d876380ce372153a0bb255ef8d9f5958c4f1d1da4"},
		{"sha3-384", "c3db0fec7c7a84251aebde850f39842db45b28c5adfa9a314427a4a668f07f6eb7cbcf4b34f9215d6a2c6eb576eeb1dd"},
		{"sha3-512", "27e5ec34b007c6ac400fa2e1462274e76bf1f9a1dd56540cafd8fc3369aefede08cc9ec7938cc312b2bdd11fb19fe78a2dbe40e6afb93ec679fa064aa76e0fcb"},
		{"blake2b-256", "894fe79328240e0dceff5bedab61deadeab41105f8df5be29e2cc1b006c4e1af"},
		{"blake2b-384", "7efd278a74610a8c0809992a998346d0befe056bb7a69034fef658218af19bdfe2062087ac9740ae9b9da31a61619445"},
		{"blake2b-512", "161c6640a64bc885926d5b0ca8ca2aadded65c443ba894332a54121c96f72f159e43c98142c84fccff74ac3230887943641cf68fd75b3fa531bdf8151bb404cb"},
		{"blake2b", "161c6640a64bc885926d5b0ca8ca2aadded65c443ba894332a54121c96f72f159e43c98142c84fccff74ac3230887943641cf68fd75b3fa531bdf8151bb404cb"},
		{"blake2s-256", "056ea71170eefd014ee4a93d9bea1e7ac4a51d3b89158eeaa2ac4b8fb05acc98"},
		{"blake2s", "056ea71170eefd014ee4a93d9bea1e7ac4a51d3b89158eeaa2ac4b8fb05acc98"},
	}

	for _, tc := range tests {
		t.Run(tc.algorithm, func(t *testing.T) {
			got, err := computeReaderHash(strings.NewReader(input), tc.algorithm)
			if err != nil {
				t.Fatalf("computeReaderHash(%q) unexpected error: %v", tc.algorithm, err)
			}
			if got != tc.want {
				t.Fatalf("computeReaderHash(%q) = %s, want %s", tc.algorithm, got, tc.want)
			}
		})
	}
}

func TestComputeFileChecksumErrors(t *testing.T) {
	dir := t.TempDir()

	if _, err := computeFileChecksum("sha256", filepath.Join(dir, "missing.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}

	if _, err := computeFileChecksum("sha256", dir); err == nil {
		t.Fatal("expected error when hashing a directory, got nil")
	}

	if _, err := computeFileChecksum("invalid", filepath.Join(dir, "missing.txt")); !errors.Is(err, errUnknownAlgorithm) {
		t.Fatalf("expected errUnknownAlgorithm, got %v", err)
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(filePath, []byte("hello checksum\n"), 0o600); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	secondPath := filepath.Join(dir, "second.txt")
	if err := os.WriteFile(secondPath, []byte("second\n"), 0o600); err != nil {
		t.Fatalf("failed to write second temp file: %v", err)
	}

	const sampleSHA256 = "4d810e9e8017aaccc2573e3925be756cf8dae6edc80f5faaa6abc7e537c433a5"

	t.Run("version flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-V"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if !strings.Contains(stdout.String(), checksumVersion) {
			t.Fatalf("stdout = %q, expected version %s", stdout.String(), checksumVersion)
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("help flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-h"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if !strings.Contains(stderr.String(), "Available checksums:") {
			t.Fatalf("expected help output, got %q", stderr.String())
		}
	})

	t.Run("default sha256", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-f", filePath}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		want := sampleSHA256 + "  " + filePath + "\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("stdin via -f -", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-f", "-"}, strings.NewReader("hello checksum\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		want := sampleSHA256 + "  -\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("stdin via positional -", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-s", "blake2b-256", "-"}, strings.NewReader("hello checksum\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		want := "894fe79328240e0dceff5bedab61deadeab41105f8df5be29e2cc1b006c4e1af  -\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("multiple positional files with partial error", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		missing := filepath.Join(dir, "missing.txt")
		code := run([]string{filePath, missing, secondPath}, nil, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout.String(), sampleSHA256+"  "+filePath) {
			t.Fatalf("expected first file digest in stdout: %q", stdout.String())
		}
		if !strings.Contains(stdout.String(), secondPath) {
			t.Fatalf("expected second file digest in stdout: %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "missing.txt") {
			t.Fatalf("expected missing file error in stderr: %q", stderr.String())
		}
	})

	t.Run("check mode valid", func(t *testing.T) {
		sumFile := filepath.Join(dir, "sums.sha256")
		content := "# comment\n\n" + sampleSHA256 + "  " + filePath + "\n" + strings.ToUpper(sampleSHA256) + " *" + filePath + "\n"
		if err := os.WriteFile(sumFile, []byte(content), 0o600); err != nil {
			t.Fatalf("failed to write sums file: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"-c", sumFile}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr.String())
		}
		want := filePath + ": OK\n" + filePath + ": OK\n"
		if stdout.String() != want {
			t.Fatalf("stdout = %q, want %q", stdout.String(), want)
		}
	})

	t.Run("check mode mismatch and malformed", func(t *testing.T) {
		badSums := strings.Join([]string{
			strings.Repeat("0", 64) + "  " + filePath,
			"malformed-line",
		}, "\n")
		var stdout, stderr bytes.Buffer
		code := run([]string{"-c", "-"}, strings.NewReader(badSums), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stdout.String(), filePath+": FAILED") {
			t.Fatalf("expected FAILED output, got %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "improperly formatted checksum line") {
			t.Fatalf("expected malformed line error, got %q", stderr.String())
		}
	})

	t.Run("missing file flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(nil, nil, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "file path is required") {
			t.Fatalf("stderr = %q, expected missing file error", stderr.String())
		}
	})

	t.Run("nonexistent file", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-f", filepath.Join(dir, "nope.txt")}, nil, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if stderr.Len() == 0 {
			t.Fatal("expected error message on stderr")
		}
	})

	t.Run("unknown algorithm", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-s", "bogus", "-f", filePath}, nil, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if !strings.Contains(stderr.String(), "unknown checksum algorithm") {
			t.Fatalf("stderr = %q, expected unknown algorithm error", stderr.String())
		}
	})
}

func TestHelpCoversAllAlgorithms(t *testing.T) {
	var buf bytes.Buffer
	printHelp(&buf)
	helpText := buf.String()

	for _, alg := range algorithms {
		if !strings.Contains(helpText, alg.name) {
			t.Errorf("help output missing algorithm %q", alg.name)
		}
		for _, alias := range alg.aliases {
			if !strings.Contains(helpText, alias) {
				t.Errorf("help output missing alias %q", alias)
			}
		}
	}
}

func BenchmarkComputeReaderHash(b *testing.B) {
	payload := bytes.Repeat([]byte("checksum-benchmark-data-"), 4096) // ~96 KiB
	for _, alg := range []string{"sha256", "sha512", "sha3-256", "blake2b-256", "blake2b-512"} {
		b.Run(alg, func(b *testing.B) {
			b.SetBytes(int64(len(payload)))
			for i := 0; i < b.N; i++ {
				if _, err := computeReaderHash(bytes.NewReader(payload), alg); err != nil {
					b.Fatalf("computeReaderHash(%q) failed: %v", alg, err)
				}
			}
		})
	}
}
