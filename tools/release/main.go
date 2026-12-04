// Command release builds the files that are attached to a release: one
// archive of the program for each system it is published for, and a list of
// their SHA-256 checksums.
//
//	go run ./tools/release                  every target, into dist/
//	go run ./tools/release -version 0.1.0   the same, refusing unless the source says 0.1.0
//	go run ./tools/release -only windows-amd64,macos-arm64
//
// Run it from the top of the repository.
//
// The archives are meant to be reproducible. The program is built with
// -trimpath and no build id or version-control stamp, so it carries no path
// from the machine that built it. Every file in an archive is given the same
// modification time: SOURCE_DATE_EPOCH when that is set, as it is in the
// release workflow, and the first second of 2026 otherwise. Two runs on the
// same source with the same Go toolchain and the same time give the same
// bytes, so anyone can rebuild a release and compare checksums.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const program = "kemspotter"

// A target is one system the program is published for. Name is how the system
// is called in the file name, which is what a person downloading it reads:
// macos where the Go toolchain says darwin.
type target struct {
	GOOS, GOARCH, Name string
}

var targets = []target{
	{"windows", "amd64", "windows-amd64"},
	{"windows", "arm64", "windows-arm64"},
	{"darwin", "arm64", "macos-arm64"},
	{"darwin", "amd64", "macos-amd64"},
	{"linux", "amd64", "linux-amd64"},
	{"linux", "arm64", "linux-arm64"},
}

// Files that travel with the program in every archive. The licence has to:
// the MIT licence asks that its text goes with every copy of the program.
var extras = []string{"LICENSE", "README.md"}

// An entry is one file going into an archive.
type entry struct {
	Name string
	Mode os.FileMode
	Data []byte
}

func (t target) binary() string {
	if t.GOOS == "windows" {
		return program + ".exe"
	}
	return program
}

// archive is the file name a target is published under. It carries no version
// number, so that a link to the latest release's copy of it never changes.
func (t target) archive() string {
	if t.GOOS == "windows" {
		return program + "-" + t.Name + ".zip"
	}
	return program + "-" + t.Name + ".tar.gz"
}

func main() {
	var (
		want = flag.String("version", "", "refuse to build unless "+versionFile+" carries this version")
		out  = flag.String("out", "dist", "directory to write the archives to")
		only = flag.String("only", "", "comma-separated target names to build, instead of all of them")
	)
	flag.Parse()
	if err := run(*want, *out, *only); err != nil {
		fmt.Fprintf(os.Stderr, "release: %v\n", err)
		os.Exit(1)
	}
}

// versionFile is where the source says which version it is.
const versionFile = "internal/version/version.go"

func run(want, out, only string) error {
	version, err := sourceVersion(versionFile)
	if err != nil {
		return err
	}
	if want != "" && strings.TrimPrefix(want, "v") != version {
		return fmt.Errorf("asked to release %s, and %s says %s: change one of them", want, versionFile, version)
	}
	chosen, err := choose(only)
	if err != nil {
		return err
	}
	when, err := buildTime(os.Getenv("SOURCE_DATE_EPOCH"))
	if err != nil {
		return err
	}

	var docs []entry
	for _, name := range extras {
		data, err := os.ReadFile(name)
		if err != nil {
			return fmt.Errorf("%v (run this from the top of the repository)", err)
		}
		docs = append(docs, entry{Name: name, Mode: 0o644, Data: data})
	}

	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", program+"-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	fmt.Printf("%s %s, files dated %s\n\n", program, version, when.Format(time.RFC3339))
	sums := map[string]string{}
	for _, t := range chosen {
		exe, err := build(t, filepath.Join(work, t.Name))
		if err != nil {
			return err
		}
		if found := localPaths(exe); found != "" {
			return fmt.Errorf("the %s build carries a path from this machine (%q)", t.Name, found)
		}
		files := append([]entry{{Name: t.binary(), Mode: 0o755, Data: exe}}, docs...)

		var packed []byte
		if t.GOOS == "windows" {
			packed, err = zipped(files, when)
		} else {
			packed, err = tarred(program+"-"+t.Name, files, when)
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, t.archive()), packed, 0o644); err != nil {
			return err
		}
		sum := sha256.Sum256(packed)
		sums[t.archive()] = hex.EncodeToString(sum[:])
		fmt.Printf("  %-34s %6.1f MB  %s\n", t.archive(), float64(len(packed))/(1<<20), sums[t.archive()][:16])
	}

	if err := os.WriteFile(filepath.Join(out, "SHA256SUMS"), checksums(sums), 0o644); err != nil {
		return err
	}
	fmt.Printf("\n  %d archives and SHA256SUMS written to %s\n", len(chosen), out)
	return nil
}

var versionLine = regexp.MustCompile(`(?m)^const Version = "([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)"$`)

// sourceVersion reads the version the source calls itself.
func sourceVersion(path string) (string, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%v (run this from the top of the repository)", err)
	}
	m := versionLine.FindSubmatch(src)
	if m == nil {
		return "", fmt.Errorf("%s has no line of the form: const Version = \"1.2.3\"", path)
	}
	return string(m[1]), nil
}

func choose(only string) ([]target, error) {
	if only == "" {
		return targets, nil
	}
	var chosen []target
	for _, name := range strings.Split(only, ",") {
		name = strings.TrimSpace(name)
		found := false
		for _, t := range targets {
			if t.Name == name {
				chosen, found = append(chosen, t), true
			}
		}
		if !found {
			var known []string
			for _, t := range targets {
				known = append(known, t.Name)
			}
			return nil, fmt.Errorf("no target called %q; there are %s", name, strings.Join(known, ", "))
		}
	}
	return chosen, nil
}

// buildTime is the modification time given to every file in every archive.
func buildTime(epoch string) (time.Time, error) {
	if epoch == "" {
		return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), nil
	}
	secs, err := strconv.ParseInt(epoch, 10, 64)
	// The zip format cannot hold a date before 1980.
	if err != nil || secs < 315532800 {
		return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH=%q is not a time in seconds since 1970, after 1980", epoch)
	}
	return time.Unix(secs, 0).UTC(), nil
}

// build compiles the program for one target and returns the executable.
func build(t target, dir string) ([]byte, error) {
	path := filepath.Join(dir, t.binary())
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", path, "./cmd/kemspotter")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.GOOS, "GOARCH="+t.GOARCH, "GOFLAGS=")
	if msg, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("building for %s: %v\n%s", t.Name, err, msg)
	}
	return os.ReadFile(path)
}

// localPaths looks in a built program for the directories that would say
// where, and under whose account, it was built. It returns the first it
// finds, and the empty string when the program is clean.
func localPaths(exe []byte) string {
	var places []string
	if wd, err := os.Getwd(); err == nil {
		places = append(places, wd)
	}
	if home, err := os.UserHomeDir(); err == nil {
		places = append(places, home)
	}
	for _, p := range places {
		if len(p) < 4 { // a bare root says nothing, and would match anything
			continue
		}
		for _, form := range []string{p, filepath.ToSlash(p), strings.ReplaceAll(p, "/", `\`)} {
			if bytes.Contains(exe, []byte(form)) {
				return form
			}
		}
	}
	return ""
}

// tarred packs the files into a gzipped tar, all inside one directory, so that
// unpacking it never scatters files over wherever the reader happens to be.
func tarred(dir string, files []entry, when time.Time) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)
	headers := []*tar.Header{{Typeflag: tar.TypeDir, Name: dir + "/", Mode: 0o755}}
	for _, f := range files {
		headers = append(headers, &tar.Header{Typeflag: tar.TypeReg, Name: dir + "/" + f.Name, Mode: int64(f.Mode.Perm()), Size: int64(len(f.Data))})
	}
	for i, h := range headers {
		h.ModTime = when
		h.Format = tar.FormatUSTAR // no owner names, no sub-second times: nothing of the builder's
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if i > 0 {
			if _, err := tw.Write(files[i-1].Data); err != nil {
				return nil, err
			}
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// zipped packs the files into a zip with nothing above them. Windows makes a
// folder named after the archive when it extracts one, and a second folder
// inside that would only be in the way.
func zipped(files []entry, when time.Time) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.Name, Method: zip.Deflate, Modified: when}
		h.SetMode(f.Mode.Perm())
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.Data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// checksums writes the list in the form sha256sum and shasum both read.
func checksums(sums map[string]string) []byte {
	names := make([]string, 0, len(sums))
	for name := range sums {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		fmt.Fprintf(&b, "%s  %s\n", sums[name], name)
	}
	return []byte(b.String())
}
