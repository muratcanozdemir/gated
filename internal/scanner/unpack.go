package scanner

import (
	"archive/tar"
	"archive/zip"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Limits for unpacking an untrusted artifact before scanning it. A package
// that exceeds them is not unpacked; it is scanned as a file and the reason
// is recorded as a scan error. Variables so tests can lower them.
var (
	maxUnpackEntries int64 = 50_000
	maxUnpackBytes   int64 = 1 << 30 // 1 GiB uncompressed
)

var errUnpackLimit = errors.New("archive exceeds unpack limits")

// unpack extracts an artifact that the scanners cannot read as a file into a
// new temporary directory, and returns that directory. syft (and grype, which
// builds on it) catalog nothing in a wheel, sdist, npm tarball or crate given
// as a file; unpacked, they find the package metadata inside. Jars are read
// natively, so they and unknown types return "" (scan the file as is).
//
// The artifact is untrusted: entries that would land outside the directory
// (absolute paths, "..") are refused, links and special files are skipped,
// and the entry count and total size are capped.
func unpack(path string) (dir string, cleanup func(), err error) {
	var extract func(src, dst string) error
	switch name := strings.ToLower(filepath.Base(path)); {
	case strings.HasSuffix(name, ".whl"), strings.HasSuffix(name, ".egg"), strings.HasSuffix(name, ".zip"):
		extract = unzip
	case strings.HasSuffix(name, ".tar.gz"), strings.HasSuffix(name, ".tgz"), strings.HasSuffix(name, ".crate"):
		extract = untarGz
	case hasAnySuffix(name, ".tar.bz2", ".tbz"):
		extract = untarBz2
	case hasAnySuffix(name, ".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma"):
		// pip reads all of these as xz or lzma, and so does xz.
		extract = untarXz
	case strings.HasSuffix(name, ".tar"):
		extract = untarPlain
	default:
		return "", func() {}, nil
	}

	dir, err = os.MkdirTemp("", "gated-scan-*")
	if err != nil {
		return "", func() {}, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	if err := extract(path, dir); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("unpack %s: %w", filepath.Base(path), err)
	}
	return dir, cleanup, nil
}

func hasAnySuffix(name string, suffixes ...string) bool {
	return slices.ContainsFunc(suffixes, func(s string) bool { return strings.HasSuffix(name, s) })
}

// budget tracks what an extraction may still write.
type budget struct{ entries, bytes int64 }

func newBudget() *budget { return &budget{entries: maxUnpackEntries, bytes: maxUnpackBytes} }

// target maps an archive entry name to a path under dst, refusing names
// that would escape it.
func target(dst, name string) (string, error) {
	clean := filepath.FromSlash(strings.TrimPrefix(name, "./"))
	if clean == "" || clean == "." {
		return "", nil
	}
	if !filepath.IsLocal(clean) {
		return "", fmt.Errorf("entry %q escapes the archive", name)
	}
	return filepath.Join(dst, clean), nil
}

// write copies one regular file into place within the budget.
func (b *budget) write(path string, r io.Reader) error {
	b.entries--
	if b.entries < 0 {
		return errUnpackLimit
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// Copy one byte past the budget to tell "exactly full" from "too big".
	n, err := io.CopyN(f, r, b.bytes+1)
	if cerr := f.Close(); err == nil || errors.Is(err, io.EOF) {
		err = cerr
	}
	b.bytes -= n
	if b.bytes < 0 {
		return errUnpackLimit
	}
	return err
}

func (b *budget) mkdir(path string) error {
	b.entries--
	if b.entries < 0 {
		return errUnpackLimit
	}
	return os.MkdirAll(path, 0o700)
}

func unzip(src, dst string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer zr.Close()

	b := newBudget()
	for _, f := range zr.File {
		path, err := target(dst, f.Name)
		if err != nil || path == "" {
			if err != nil {
				return err
			}
			continue
		}
		mode := f.Mode()
		switch {
		case mode.IsDir():
			err = b.mkdir(path)
		case mode.IsRegular():
			var rc io.ReadCloser
			if rc, err = f.Open(); err == nil {
				err = b.write(path, rc)
				_ = rc.Close()
			}
		default:
			continue // symlinks and special files: not needed to find package metadata
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func untarGz(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	return untar(gz, dst)
}

func untarBz2(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	return untar(bzip2.NewReader(f), dst)
}

func untarPlain(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	return untar(f, dst)
}

// untarXz decompresses with the system's xz: the standard library has no xz
// reader. Without xz the unpack fails, and the scan records that as an error.
func untarXz(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "xz", "--decompress", "--stdout")
	cmd.Stdin = f
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("xz: %w", err)
	}
	err = untar(out, dst)
	if err == nil {
		// Read what follows the tar end marker, within the same cap, so
		// that xz can finish and report a corrupt stream.
		if _, err = io.CopyN(io.Discard, out, maxUnpackBytes); errors.Is(err, io.EOF) {
			err = nil
		} else if err == nil {
			err = errUnpackLimit
		}
	}
	if err != nil {
		cancel()
		_ = cmd.Wait()
		return err
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("xz: %w", err)
	}
	return nil
}

func untar(r io.Reader, dst string) error {
	b := newBudget()
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		path, err := target(dst, h.Name)
		if err != nil {
			return err
		}
		if path == "" {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			err = b.mkdir(path)
		case tar.TypeReg:
			err = b.write(path, tr)
		default:
			continue // links, devices, PAX/global headers: skipped
		}
		if err != nil {
			return err
		}
	}
}
