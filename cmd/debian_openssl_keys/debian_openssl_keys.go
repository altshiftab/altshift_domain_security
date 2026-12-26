// Command debian_openssl_keys writes the list of weak Debian OpenSSL keys that
// pkg/compromised_key embeds, from the lookup.txt of the badkeys blocklist.
//
// The set of keys is closed, so this has no reason to run again unless the list
// is to cover more key sizes.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/altshiftab/utils_go/pkg/cli/argument_parser"
	"github.com/altshiftab/utils_go/pkg/cli/argument_parser/option"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	altshiftErrorLogger "github.com/altshiftab/utils_go/pkg/log/error_logger"
	"github.com/altshiftab/utils_go/pkg/log/http_logger"
	"github.com/altshiftab/utils_go/pkg/log/http_logger/http_logger_config"
)

// hashSize is how much of each hash lookup.txt holds.
const hashSize = 8

var (
	errNoKeys   = errors.New("no Debian OpenSSL keys in the lookup file")
	errHashSize = errors.New("unexpected hash size")
)

// keyPath matches the RSA keys of the sizes DKIM is signed with, as they are laid out in
// badkeys/debianopenssl. The other collections in the file name their keys differently.
var keyPath = regexp.MustCompile(`^rsa(1024|2048)/ss[hl]/(be32|le32|le64)/[^/]+\.key$`)

// readHashes picks the hashes of the Debian keys out of a lookup.txt, whose lines are a hash in
// hexadecimal, a semicolon and the path of the key. They are returned sorted, without duplicates.
func readHashes(reader io.Reader) ([][]byte, error) {
	var hashes [][]byte

	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()

		hashString, path, ok := strings.Cut(line, ";")
		if !ok || !keyPath.MatchString(path) {
			continue
		}

		hash, err := hex.DecodeString(hashString)
		if err != nil {
			return nil, altshiftErrors.NewWithTrace(fmt.Errorf("hex decode string: %w", err), line)
		}
		if len(hash) != hashSize {
			return nil, altshiftErrors.NewWithTrace(errHashSize, line)
		}

		hashes = append(hashes, hash)
	}
	if err := scanner.Err(); err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("scanner: %w", err))
	}

	if len(hashes) == 0 {
		return nil, altshiftErrors.NewWithTrace(errNoKeys)
	}

	slices.SortFunc(hashes, bytes.Compare)

	return slices.CompactFunc(hashes, bytes.Equal), nil
}

// run writes the list to outputPath and returns how many keys it holds.
func run(lookupPath string, outputPath string) (int, error) {
	lookupFile, err := os.Open(lookupPath)
	if err != nil {
		return 0, altshiftErrors.NewWithTrace(fmt.Errorf("os open: %w", err), lookupPath)
	}
	defer func() { _ = lookupFile.Close() }()

	hashes, err := readHashes(lookupFile)
	if err != nil {
		return 0, altshiftErrors.New(fmt.Errorf("read hashes: %w", err), lookupPath)
	}

	if err := os.WriteFile(outputPath, bytes.Join(hashes, nil), 0o600); err != nil {
		return 0, altshiftErrors.NewWithTrace(fmt.Errorf("os write file: %w", err), outputPath)
	}

	return len(hashes), nil
}

func newLogger() *altshiftErrorLogger.Logger {
	return http_logger.New(http_logger_config.WithWriter(os.Stderr))
}

func main() {
	logger := newLogger()

	var lookupPath string
	var outputPath string

	parser := &argument_parser.Parser{
		Description: "Write the list of weak Debian OpenSSL keys embedded by pkg/compromised_key.",
		Positionals: []option.Option{
			option.WithMetavar(
				option.NewStringOption(
					0, "",
					"The decompressed lookup.txt of the badkeys blocklist, as badkeys --update-bl-and-urls fetches it.",
					true, &lookupPath,
				),
				"LOOKUP",
			),
			option.WithMetavar(
				option.NewStringOption(0, "", "The file to write.", true, &outputPath),
				"OUTPUT",
			),
		},
	}
	if err := parser.Validate(); err != nil {
		logger.FatalWithExitingMessage(
			"The argument parser is not valid.",
			fmt.Errorf("argument parser validate: %w", err),
		)
	}
	parser.ParseOrExit()

	count, err := run(lookupPath, outputPath)
	if err != nil {
		logger.FatalWithExitingMessage(
			"An error occurred when writing the list.",
			fmt.Errorf("run: %w", err),
		)
	}

	fmt.Printf("%d keys\n", count)
}
