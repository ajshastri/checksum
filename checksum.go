package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/md4"
)

const checksumVersion = "0.4.0"

var errUnknownAlgorithm = errors.New("unknown checksum algorithm")

type algorithmSpec struct {
	name        string
	aliases     []string
	description string
	newHash     func() (hash.Hash, error)
}

func wrapHash(fn func() hash.Hash) func() (hash.Hash, error) {
	return func() (hash.Hash, error) {
		return fn(), nil
	}
}

var algorithms = []algorithmSpec{
	{
		name:        "md4",
		description: "Performs MD4 hash algorithm as defined in RFC 1320 (legacy; not collision-resistant).",
		newHash:     wrapHash(md4.New),
	},
	{
		name:        "md5",
		description: "Performs MD5 hash algorithm as defined in RFC 1321 (legacy; not collision-resistant).",
		newHash:     wrapHash(md5.New),
	},
	{
		name:        "sha1",
		description: "Performs SHA-1 hash algorithm as defined in RFC 3174 (legacy; not collision-resistant).",
		newHash:     wrapHash(sha1.New),
	},
	{
		name:        "sha224",
		aliases:     []string{"sha2-224"},
		description: "Performs SHA2-224 hash algorithm as defined in FIPS 180-4.",
		newHash:     wrapHash(sha256.New224),
	},
	{
		name:        "sha256",
		aliases:     []string{"sha2-256"},
		description: "Performs SHA2-256 hash algorithm as defined in FIPS 180-4.",
		newHash:     wrapHash(sha256.New),
	},
	{
		name:        "sha384",
		aliases:     []string{"sha2-384"},
		description: "Performs SHA2-384 hash algorithm as defined in FIPS 180-4.",
		newHash:     wrapHash(sha512.New384),
	},
	{
		name:        "sha512",
		aliases:     []string{"sha2-512"},
		description: "Performs SHA2-512 hash algorithm as defined in FIPS 180-4.",
		newHash:     wrapHash(sha512.New),
	},
	{
		name:        "sha512_224",
		aliases:     []string{"sha2-512_224"},
		description: "Performs SHA-512/224 hash algorithm as defined in FIPS 180-4.",
		newHash:     wrapHash(sha512.New512_224),
	},
	{
		name:        "sha512_256",
		aliases:     []string{"sha2-512_256"},
		description: "Performs SHA-512/256 hash algorithm as defined in FIPS 180-4.",
		newHash:     wrapHash(sha512.New512_256),
	},
	{
		name:        "sha3-224",
		description: "Performs SHA3-224 hash algorithm as defined in FIPS 202.",
		newHash:     wrapHash(func() hash.Hash { return sha3.New224() }),
	},
	{
		name:        "sha3-256",
		description: "Performs SHA3-256 hash algorithm as defined in FIPS 202.",
		newHash:     wrapHash(func() hash.Hash { return sha3.New256() }),
	},
	{
		name:        "sha3-384",
		description: "Performs SHA3-384 hash algorithm as defined in FIPS 202.",
		newHash:     wrapHash(func() hash.Hash { return sha3.New384() }),
	},
	{
		name:        "sha3-512",
		description: "Performs SHA3-512 hash algorithm as defined in FIPS 202.",
		newHash:     wrapHash(func() hash.Hash { return sha3.New512() }),
	},
	{
		name:        "blake2b-256",
		description: "Performs BLAKE2b-256 hash algorithm as defined in RFC 7693.",
		newHash:     func() (hash.Hash, error) { return blake2b.New256(nil) },
	},
	{
		name:        "blake2b-384",
		description: "Performs BLAKE2b-384 hash algorithm as defined in RFC 7693.",
		newHash:     func() (hash.Hash, error) { return blake2b.New384(nil) },
	},
	{
		name:        "blake2b-512",
		aliases:     []string{"blake2b"},
		description: "Performs BLAKE2b-512 hash algorithm as defined in RFC 7693.",
		newHash:     func() (hash.Hash, error) { return blake2b.New512(nil) },
	},
	{
		name:        "blake2s-256",
		aliases:     []string{"blake2s"},
		description: "Performs BLAKE2s-256 hash algorithm as defined in RFC 7693.",
		newHash:     func() (hash.Hash, error) { return blake2s.New256(nil) },
	},
}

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
	for _, alg := range algorithms {
		names := append([]string{alg.name}, alg.aliases...)
		fmt.Fprintf(w, "  %s - %s\n", strings.Join(names, " / "), alg.description)
	}
}

func newHash(algorithm string) (hash.Hash, error) {
	target := strings.ToLower(algorithm)
	for _, alg := range algorithms {
		if target == alg.name {
			return alg.newHash()
		}
		for _, alias := range alg.aliases {
			if target == alias {
				return alg.newHash()
			}
		}
	}
	return nil, fmt.Errorf("%w: %q", errUnknownAlgorithm, algorithm)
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
