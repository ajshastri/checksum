package main

import (
	"bufio"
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
	fmt.Fprintln(w, "Usage: checksum [OPTIONS] [-f <FILE> | FILE...]")
	fmt.Fprintln(w, "  Prints or verifies file checksums using Go's crypto library and golang.org/x/crypto.")
	fmt.Fprintln(w, "  Defaults to SHA2-256 (256-bit) checksums. Use '-' to read from standard input.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  -h, --help          Displays this help command")
	fmt.Fprintln(w, "  -V, --version       Displays the current version")
	fmt.Fprintln(w, "  -s, --checksum      Checksum algorithm. Defaults to SHA2 256-bit checksum.")
	fmt.Fprintln(w, "  -f, --file          File to checksum (or '-' for stdin).")
	fmt.Fprintln(w, "  -c, --check         Read checksums from FILE and verify them.")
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
	f, err := os.Open(fileName) // #nosec G304 -- CLI intentionally opens user-specified file paths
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

func parseChecksumLine(line string) (digest, fileName string, ok bool) {
	idx := strings.IndexAny(line, " \t")
	if idx <= 0 {
		return "", "", false
	}
	digest = strings.ToLower(line[:idx])
	rest := strings.TrimLeft(line[idx:], " \t")
	rest = strings.TrimPrefix(rest, "*")
	if rest == "" {
		return "", "", false
	}
	return digest, rest, true
}

func verifyChecksums(r io.Reader, algorithm string, stdout, stderr io.Writer) bool {
	scanner := bufio.NewScanner(r)
	allOK := true
	for lineNum := 1; scanner.Scan(); lineNum++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		expected, targetFile, ok := parseChecksumLine(line)
		if !ok {
			fmt.Fprintf(stderr, "Error: line %d: improperly formatted checksum line\n", lineNum)
			allOK = false
			continue
		}
		actual, err := computeFileChecksum(algorithm, targetFile)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %s: %v\n", targetFile, err)
			allOK = false
			continue
		}
		if actual == expected {
			fmt.Fprintf(stdout, "%s: OK\n", targetFile)
		} else {
			fmt.Fprintf(stdout, "%s: FAILED\n", targetFile)
			allOK = false
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(stderr, "Error: reading checksum input: %v\n", err)
		return false
	}
	return allOK
}

func verifyChecksumTarget(target, algorithm string, stdin io.Reader, stdout, stderr io.Writer) (ok bool, err error) {
	if target == "-" {
		return verifyChecksums(stdin, algorithm, stdout, stderr), nil
	}
	f, err := os.Open(target) // #nosec G304 -- CLI intentionally opens user-specified file paths
	if err != nil {
		return false, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return verifyChecksums(f, algorithm, stdout, stderr), nil
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("checksum", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		printHelp(stderr)
	}

	var showVersion bool
	var showVersionLong bool
	var checkMode bool
	var checkModeLong bool
	var algorithm string
	var fileName string

	fs.BoolVar(&showVersion, "V", false, "Displays the current version")
	fs.BoolVar(&showVersionLong, "version", false, "Displays the current version")
	fs.BoolVar(&checkMode, "c", false, "Read checksums from file and verify them")
	fs.BoolVar(&checkModeLong, "check", false, "Read checksums from file and verify them")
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

	if _, err := newHash(algorithm); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		printHelp(stderr)
		return 2
	}

	var targets []string
	if fileName != "" {
		targets = append(targets, fileName)
	}
	targets = append(targets, fs.Args()...)

	if len(targets) == 0 {
		fmt.Fprintln(stderr, "Error: file path is required (-f, --file, or positional FILE; use '-' for stdin)")
		printHelp(stderr)
		return 2
	}

	if checkMode || checkModeLong {
		exitCode := 0
		for _, target := range targets {
			ok, err := verifyChecksumTarget(target, algorithm, stdin, stdout, stderr)
			if err != nil {
				fmt.Fprintf(stderr, "Error: %v\n", err)
				exitCode = 1
				continue
			}
			if !ok {
				exitCode = 1
			}
		}
		return exitCode
	}

	exitCode := 0
	for _, target := range targets {
		var digest string
		var err error
		if target == "-" {
			digest, err = computeReaderHash(stdin, algorithm)
		} else {
			digest, err = computeFileChecksum(algorithm, target)
		}
		if err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			exitCode = 1
			continue
		}
		fmt.Fprintf(stdout, "%s  %s\n", digest, target)
	}
	return exitCode
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
