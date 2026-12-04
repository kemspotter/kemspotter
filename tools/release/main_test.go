package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var (
	someFiles = []entry{
		{Name: "kemspotter", Mode: 0o755, Data: bytes.Repeat([]byte("program "), 4000)},
		{Name: "LICENSE", Mode: 0o644, Data: []byte("the licence\n")},
		{Name: "README.md", Mode: 0o644, Data: []byte("# read me\n")},
	}
	someTime = time.Date(2026, 12, 4, 9, 30, 0, 0, time.UTC)
)

// A release that cannot be rebuilt to the same bytes cannot be checked by
// anyone but its publisher.
func TestArchivesAreReproducible(t *testing.T) {
	a, err := tarred("kemspotter-linux-amd64", someFiles, someTime)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := tarred("kemspotter-linux-amd64", someFiles, someTime)
	if !bytes.Equal(a, b) {
		t.Error("the same files packed twice gave two different tar archives")
	}
	later, _ := tarred("kemspotter-linux-amd64", someFiles, someTime.Add(time.Hour))
	if bytes.Equal(a, later) {
		t.Error("the tar archive does not carry the time it was given")
	}

	z1, err := zipped(someFiles, someTime)
	if err != nil {
		t.Fatal(err)
	}
	z2, _ := zipped(someFiles, someTime)
	if !bytes.Equal(z1, z2) {
		t.Error("the same files packed twice gave two different zip archives")
	}
}

func TestTarKeepsEverythingInOneDirectoryAndNamesNoOwner(t *testing.T) {
	packed, err := tarred("kemspotter-macos-arm64", someFiles, someTime)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	if !zr.ModTime.IsZero() || zr.Name != "" {
		t.Errorf("the gzip wrapper carries a time (%v) or a name (%q) of its own", zr.ModTime, zr.Name)
	}
	tr := tar.NewReader(zr)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if !strings.HasPrefix(h.Name, "kemspotter-macos-arm64/") {
			t.Errorf("%s would unpack outside the archive's own directory", h.Name)
		}
		if !h.ModTime.Equal(someTime) {
			t.Errorf("%s is dated %v, not the time given", h.Name, h.ModTime)
		}
		if h.Uname != "" || h.Gname != "" || h.Uid != 0 || h.Gid != 0 {
			t.Errorf("%s names an owner: %q %q %d %d", h.Name, h.Uname, h.Gname, h.Uid, h.Gid)
		}
		if h.Typeflag == tar.TypeReg {
			body, _ := io.ReadAll(tr)
			want := someFiles[len(names)-2]
			if !bytes.Equal(body, want.Data) || h.Mode != int64(want.Mode) {
				t.Errorf("%s came back changed, or with mode %o instead of %o", h.Name, h.Mode, want.Mode)
			}
		}
	}
	want := "kemspotter-macos-arm64/ kemspotter-macos-arm64/kemspotter kemspotter-macos-arm64/LICENSE kemspotter-macos-arm64/README.md"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("the tar holds %q, want %q", got, want)
	}
}

func TestZipHoldsTheFilesWithNothingAboveThem(t *testing.T) {
	win := append([]entry{{Name: "kemspotter.exe", Mode: 0o755, Data: []byte("MZ program")}}, someFiles[1:]...)
	packed, err := zipped(win, someTime)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != len(win) {
		t.Fatalf("the zip holds %d files, want %d", len(zr.File), len(win))
	}
	for i, f := range zr.File {
		if f.Name != win[i].Name || strings.ContainsAny(f.Name, `/\`) {
			t.Errorf("file %d is %q, want %q at the top of the archive", i, f.Name, win[i].Name)
		}
		if !f.Modified.Equal(someTime) {
			t.Errorf("%s is dated %v, not the time given", f.Name, f.Modified)
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(r)
		r.Close()
		if !bytes.Equal(body, win[i].Data) {
			t.Errorf("%s came back changed", f.Name)
		}
	}
}

// A link to a download points at one of these names under
// releases/latest/download/, which only works while a name stays the same from
// one release to the next.
func TestArchiveNamesCarryNoVersion(t *testing.T) {
	plain := regexp.MustCompile(`^kemspotter-(windows|macos|linux)-(amd64|arm64)\.(zip|tar\.gz)$`)
	seen := map[string]bool{}
	for _, tg := range targets {
		name := tg.archive()
		if !plain.MatchString(name) {
			t.Errorf("%s is not a name of the form kemspotter-<system>-<processor>", name)
		}
		if seen[name] {
			t.Errorf("%s is built twice", name)
		}
		seen[name] = true
		if (tg.GOOS == "windows") != strings.HasSuffix(name, ".zip") || (tg.GOOS == "windows") != strings.HasSuffix(tg.binary(), ".exe") {
			t.Errorf("%s: Windows gets a zip holding an .exe, and nothing else does", name)
		}
	}
}

func TestTheVersionComesFromTheSource(t *testing.T) {
	v, err := sourceVersion("../../" + versionFile)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^\d+\.\d+\.\d+`).MatchString(v) {
		t.Errorf("%s gives %q", versionFile, v)
	}
	if _, err := sourceVersion("main.go"); err == nil {
		t.Error("a file with no version line was read as having one")
	}
}

func TestChoosingTargets(t *testing.T) {
	all, err := choose("")
	if err != nil || len(all) != len(targets) {
		t.Errorf("no choice gave %d targets and %v, want all %d", len(all), err, len(targets))
	}
	two, err := choose("macos-arm64, windows-amd64")
	if err != nil || len(two) != 2 || two[0].GOOS != "darwin" || two[1].GOOS != "windows" {
		t.Errorf("choosing two gave %+v and %v", two, err)
	}
	if _, err := choose("plan9-386"); err == nil || !strings.Contains(err.Error(), "linux-amd64") {
		t.Errorf("an unknown target was accepted, or the error does not list the known ones: %v", err)
	}
}

func TestBuildTime(t *testing.T) {
	if when, err := buildTime(""); err != nil || when.Year() != 2026 || when.Location() != time.UTC {
		t.Errorf("with nothing set the time is %v, %v", when, err)
	}
	if when, err := buildTime("1796376600"); err != nil || !when.Equal(someTime) {
		t.Errorf("SOURCE_DATE_EPOCH=1796376600 read as %v, %v; want %v", when, err, someTime)
	}
	for _, bad := range []string{"yesterday", "-5", "0", "12.5"} {
		if _, err := buildTime(bad); err == nil {
			t.Errorf("SOURCE_DATE_EPOCH=%q was accepted", bad)
		}
	}
}

func TestChecksumsAreSortedAndInTheUsualForm(t *testing.T) {
	got := string(checksums(map[string]string{"b.zip": "22", "a.tar.gz": "11"}))
	if got != "11  a.tar.gz\n22  b.zip\n" {
		t.Errorf("got %q", got)
	}
}

// A program that names the directory it was built in tells whoever downloads
// it the builder's account name. The check that guards against that has to be
// able to see such a path when one is there.
func TestLocalPathsAreFound(t *testing.T) {
	if found := localPaths([]byte("nothing of the builder's in here")); found != "" {
		t.Errorf("a clean program was said to carry %q", found)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Skip(err)
	}
	for _, form := range []string{wd, filepath.ToSlash(wd)} {
		dirty := append([]byte("\x00\x01 symbols "), []byte(form+"/main.go")...)
		if localPaths(dirty) == "" {
			t.Errorf("a program holding %q was passed as clean", form)
		}
	}
}
