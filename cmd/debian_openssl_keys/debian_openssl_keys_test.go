package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadHashes(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		lookup   string
		expected string
		wantErr  error
		anyErr   bool
	}{
		{
			name: "sorted, without duplicates, and of the Debian keys alone",
			lookup: strings.Join([]string{
				"4343434343434343;rsa2048/ssh/be32/29491.key",
				"4141414141414141;rsa1024/ssl/le32/4923-nornd-new.key",
				"4141414141414141;rsa1024/ssl/le32/4923-rnd.key",
				"4242424242424242;rsa4096/ssl/le64/1-rnd.key",
				"4444444444444444;hub/example/rsa1024/ssl/le32/id_rsa.key",
				"not a line of the format",
			}, "\n"),
			expected: "AAAAAAAACCCCCCCC",
		},
		{name: "no Debian keys", lookup: "4444444444444444;other.key", wantErr: errNoKeys},
		{name: "a hash cut short", lookup: "4141;rsa1024/ssl/le32/1-rnd.key", wantErr: errHashSize},
		{name: "a hash that is not hexadecimal", lookup: "zz;rsa1024/ssl/le32/1-rnd.key", anyErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			hashes, err := readHashes(strings.NewReader(testCase.lookup))
			if testCase.anyErr {
				if err == nil {
					t.Fatal("readHashes() = nil error, want an error")
				}
				return
			}
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("readHashes() = %v, want %v", err, testCase.wantErr)
			}

			var got strings.Builder
			for _, hash := range hashes {
				got.Write(hash)
			}
			if got.String() != testCase.expected {
				t.Errorf("readHashes() = %q, want %q", got.String(), testCase.expected)
			}
		})
	}
}

func TestRun(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	lookupPath := filepath.Join(directory, "lookup.txt")
	outputPath := filepath.Join(directory, "keys.bin")

	if err := os.WriteFile(lookupPath, []byte("4141414141414141;rsa1024/ssl/le32/1-rnd.key\n"), 0o600); err != nil {
		t.Fatalf("os write file: %v", err)
	}

	count, err := run(lookupPath, outputPath)
	if err != nil {
		t.Fatalf("run() = %v, want nil", err)
	}
	if count != 1 {
		t.Errorf("run() = %d, want 1", count)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("os read file: %v", err)
	}
	if string(data) != "AAAAAAAA" {
		t.Errorf("the file holds %q, want %q", data, "AAAAAAAA")
	}

	if _, err := run(filepath.Join(directory, "absent"), outputPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("run() of an absent file = %v, want %v", err, os.ErrNotExist)
	}
}
