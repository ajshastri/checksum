# Checksum

A lightweight command-line tool for computing file checksums using Go's standard `crypto` library and `golang.org/x/crypto`.

## Installation

### Prebuilt Binaries

Download the latest release archive for your platform from the **Releases** page:

- **Linux**: `checksum-linux.tar.gz` (with `checksum-linux.tar.gz.sha256`)
- **Windows**: `checksum-win.zip` (with `checksum-win.zip.sha256`)

### Build from Source

Requires Go 1.25 or later:

```sh
git clone https://github.com/ajshastri/checksum.git
cd checksum
go build checksum.go
```

## Usage

```text
checksum [OPTIONS] [-f <FILE> | FILE...]
```

Computes or verifies file checksums in `<digest>  <filename>` format. Defaults to SHA2-256 (`sha2-256`) when `-s` / `--checksum` is not specified. Use `-` to read from standard input.

### Options

| Flag | Description |
| :--- | :--- |
| `-f`, `--file` | Path to the file to checksum (or `-` for stdin) |
| `-s`, `--checksum` | Hash algorithm to use (case-insensitive; defaults to `sha2-256`) |
| `-c`, `--check` | Read checksums from `FILE` (or `-` for stdin) and verify them |
| `-V`, `--version` | Display the current version |
| `-h`, `--help` | Display the help message |

### Examples

Compute the default SHA-256 checksum:

```sh
checksum -f example.txt
checksum file1.txt file2.txt
```

Read from standard input:

```sh
echo "hello" | checksum -
```

Compute a specific checksum algorithm (e.g., SHA-512, SHA3-256, or BLAKE2b):

```sh
checksum -s sha512 -f example.txt
checksum --checksum blake2b --file example.txt
```

Verify checksums from a file:

```sh
checksum -s sha256 -f example.txt > checksums.sha256
checksum -c checksums.sha256
```

Check the version:

```sh
checksum -V
```

## Supported Algorithms

| Algorithm | Aliases | Standard |
| :--- | :--- | :--- |
| MD4 *(legacy)* | `md4` | RFC 1320 |
| MD5 *(legacy)* | `md5` | RFC 1321 |
| SHA-1 *(legacy)* | `sha1` | RFC 3174 |
| SHA-224 | `sha224`, `sha2-224` | FIPS 180-4 |
| SHA-256 *(default)* | `sha256`, `sha2-256` | FIPS 180-4 |
| SHA-384 | `sha384`, `sha2-384` | FIPS 180-4 |
| SHA-512 | `sha512`, `sha2-512` | FIPS 180-4 |
| SHA-512/224 | `sha512_224`, `sha2-512_224` | FIPS 180-4 |
| SHA-512/256 | `sha512_256`, `sha2-512_256` | FIPS 180-4 |
| SHA3-224 | `sha3-224` | FIPS 202 |
| SHA3-256 | `sha3-256` | FIPS 202 |
| SHA3-384 | `sha3-384` | FIPS 202 |
| SHA3-512 | `sha3-512` | FIPS 202 |
| BLAKE2b-256 | `blake2b-256` | RFC 7693 |
| BLAKE2b-384 | `blake2b-384` | RFC 7693 |
| BLAKE2b-512 | `blake2b-512`, `blake2b` | RFC 7693 |
| BLAKE2s-256 | `blake2s-256`, `blake2s` | RFC 7693 |

> **Note:** MD4, MD5, and SHA-1 are not collision-resistant and are included only for legacy compatibility.

## License

Licensed under the [Apache License 2.0](LICENSE).
