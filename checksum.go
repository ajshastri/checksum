package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/sha3"
)

const checksumVersion = "0.4.0"

var errUnknownAlgorithm = errors.New("unknown checksum algorithm")

func printHelp(w io.Writer) {
	fmt.Fprintln(w, "Usage: checksum [OPTIONS] -f <FILE>")
	fmt.Fprintln(w, "  Prints checksum of the file based on Go's crypto library and golang.org/x/crypto.")
	fmt.Fprintln(w, "  Defaults to SHA2-256 (256-bit) checksums.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  -h, --help          Displays this help command")
	fmt.Fprintln(w, "  -V, --version       Displays the current version")
	fmt.Fprintln(w, "  -s, --checksum      Checksum algorithm. Defaults to SHA2 256-bit checksum.")
	fmt.Fprintln(w, "  -f, --file          Does a checksum on the file defined. Defaults to SHA2 256-bit checksum.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Available checksums:")
	fmt.Fprintln(w, "  md4 - Performs MD4 hash algorithm as defined in RFC 1320.")
	fmt.Fprintln(w, "  md5 - Performs MD5 hash algorithm as defined in RFC 1321.")
	fmt.Fprintln(w, "  sha1 - Performs SHA-1 hash algorithm as defined in RFC 3174.")
	fmt.Fprintln(w, "  sha224 / sha2-224 - Performs SHA2-224 hash algorithm as defined in FIPS 180-4.")
	fmt.Fprintln(w, "  sha256 / sha2-256 - Performs SHA2-256 hash algorithm as defined in FIPS 180-4.")
	fmt.Fprintln(w, "  sha384 / sha2-384 - Performs SHA2-384 hash algorithm as defined in FIPS 180-4.")
	fmt.Fprintln(w, "  sha512 / sha2-512 - Performs SHA2-512 hash algorithm as defined in FIPS 180-4.")
	fmt.Fprintln(w, "  sha512_224 / sha2-512_224 - Performs SHA-512/224 hash algorithm as defined in FIPS 180-4.")
	fmt.Fprintln(w, "  sha512_256 / sha2-512_256 - Performs SHA-512/256 hash algorithm as defined in FIPS 180-4.")
	fmt.Fprintln(w, "  sha3-224 - Performs SHA3-224 hash algorithm as defined in FIPS 202.")
	fmt.Fprintln(w, "  sha3-256 - Performs SHA3-256 hash algorithm as defined in FIPS 202.")
	fmt.Fprintln(w, "  sha3-384 - Performs SHA3-384 hash algorithm as defined in FIPS 202.")
	fmt.Fprintln(w, "  sha3-512 - Performs SHA3-512 hash algorithm as defined in FIPS 202.")
}

func newHash(algorithm string) (hash.Hash, error) {
	switch strings.ToLower(algorithm) {
	case "md4":
		return md4.New(), nil
	case "md5":
		return md5.New(), nil
	case "sha1":
		return sha1.New(), nil
	case "sha2-224", "sha224":
		return sha256.New224(), nil
	case "sha256", "sha2-256":
		return sha256.New(), nil
	case "sha384", "sha2-384":
		return sha512.New384(), nil
	case "sha512", "sha2-512":
		return sha512.New(), nil
	case "sha2-512_224", "sha512_224":
		return sha512.New512_224(), nil
	case "sha2-512_256", "sha512_256":
		return sha512.New512_256(), nil
	case "sha3-224":
		return sha3.New224(), nil
	case "sha3-256":
		return sha3.New256(), nil
	case "sha3-384":
		return sha3.New384(), nil
	case "sha3-512":
		return sha3.New512(), nil
	default:
		return nil, fmt.Errorf("%w: %q", errUnknownAlgorithm, algorithm)
	}
}

func computeReaderHash(r io.Reader, algorithm string) (string, error) {
	h, err := newHash(algorithm)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func computeFileChecksum(algorithm, fileName string) (digest string, err error) {
	if _, err := newHash(algorithm); err != nil {
		return "", err
	}
	f, err := os.Open(fileName)
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return computeReaderHash(f, algorithm)
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("checksum", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		printHelp(stderr)
	}

	var showVersion bool
	var showVersionLong bool
	var algorithm string
	var fileName string

	fs.BoolVar(&showVersion, "V", false, "Displays the current version")
	fs.BoolVar(&showVersionLong, "version", false, "Displays the current version")
	fs.StringVar(&algorithm, "checksum", "sha2-256", "Checksum algorithm")
	fs.StringVar(&algorithm, "s", "sha2-256", "Checksum algorithm")
	fs.StringVar(&fileName, "f", "", "File to checksum")
	fs.StringVar(&fileName, "file", "", "File to checksum")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if showVersion || showVersionLong {
		fmt.Fprintln(stdout, "Checksum version:", checksumVersion)
		return 0
	}

	if fileName == "" {
		fmt.Fprintln(stderr, "Error: file path is required (-f or --file)")
		printHelp(stderr)
		return 2
	}

	digest, err := computeFileChecksum(algorithm, fileName)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		if errors.Is(err, errUnknownAlgorithm) {
			printHelp(stderr)
			return 2
		}
		return 1
	}

	fmt.Fprintf(stdout, "%s  %s\n", digest, fileName)
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
