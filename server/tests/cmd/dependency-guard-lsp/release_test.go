package dependencyguardlsp_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReleaseArchives(t *testing.T) {
	dist := releaseDist(t)
	sums := readChecksums(t, filepath.Join(dist, checksumsFile))
	if len(sums) != len(releaseArchives) {
		t.Errorf("%s lists %d files, want %d", checksumsFile, len(sums), len(releaseArchives))
	}

	for _, archive := range releaseArchives {
		t.Run(archive.name, func(t *testing.T) {
			data := readFile(t, filepath.Join(dist, archive.name))
			if got, listed := sha256Hex(data), sums[archive.name]; got != listed {
				t.Errorf("sha256 = %s, %s lists %q", got, checksumsFile, listed)
			}

			files := archiveFiles(t, archive.name, data)
			if len(files) != 2 {
				t.Errorf("archive holds %d files, want the binary and %s", len(files), licenseFile)
			}
			if _, ok := files[licenseFile]; !ok {
				t.Errorf("archive has no %s", licenseFile)
			}
			binary, ok := files[archive.binary]
			if !ok {
				t.Fatalf("archive has no %s at its root", archive.binary)
			}
			if binary.mode&0o111 == 0 {
				t.Errorf("%s mode = %v, want executable", archive.binary, binary.mode)
			}
			goos, goarch := binaryPlatform(t, binary.content)
			if goos != archive.goos || goarch != archive.goarch {
				t.Errorf("%s is built for %s/%s, want %s/%s", archive.binary, goos, goarch, archive.goos, archive.goarch)
			}
		})
	}
}

func TestReleaseBinaryVersion(t *testing.T) {
	dist := releaseDist(t)
	archive, ok := hostArchive()
	if !ok {
		t.Skipf("no release archive for %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	files := archiveFiles(t, archive.name, readFile(t, filepath.Join(dist, archive.name)))
	packed, ok := files[archive.binary]
	if !ok {
		t.Fatalf("%s has no %s at its root", archive.name, archive.binary)
	}
	binary := filepath.Join(t.TempDir(), archive.binary)
	if err := os.WriteFile(binary, packed.content, 0o755); err != nil {
		t.Fatalf("write %s: %v", binary, err)
	}

	var metadata releaseMetadata
	if err := json.Unmarshal(readFile(t, filepath.Join(dist, metadataFile)), &metadata); err != nil {
		t.Fatalf("decode %s: %v", metadataFile, err)
	}
	if metadata.Version == "" {
		t.Fatalf("%s has no version", metadataFile)
	}
	if got := printedVersion(t, binary); got != metadata.Version {
		t.Errorf("--version = %q, want the release version %q", got, metadata.Version)
	}
}

func releaseDist(t *testing.T) string {
	t.Helper()
	dist := os.Getenv(distEnv)
	if dist == "" {
		t.Skipf("%s is not set: make snapshot builds the release and runs this test", distEnv)
	}
	return dist
}

func hostArchive() (releaseArchive, bool) {
	for _, archive := range releaseArchives {
		if archive.goos == runtime.GOOS && archive.goarch == runtime.GOARCH {
			return archive, true
		}
	}
	return releaseArchive{}, false
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func readChecksums(t *testing.T, path string) map[string]string {
	t.Helper()
	sums := map[string]string{}
	for line := range strings.Lines(string(readFile(t, path))) {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("%s: malformed line %q", path, line)
		}
		sums[fields[1]] = fields[0]
	}
	return sums
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func archiveFiles(t *testing.T, name string, data []byte) map[string]archiveFile {
	t.Helper()
	if strings.HasSuffix(name, zipSuffix) {
		return zipFiles(t, name, data)
	}
	return tarGzipFiles(t, name, data)
}

func zipFiles(t *testing.T, name string, data []byte) map[string]archiveFile {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	files := map[string]archiveFile{}
	for _, f := range reader.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s in %s: %v", f.Name, name, err)
		}
		content, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s in %s: %v", f.Name, name, err)
		}
		files[f.Name] = archiveFile{mode: f.Mode(), content: content}
	}
	return files
}

func tarGzipFiles(t *testing.T, name string, data []byte) map[string]archiveFile {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	reader := tar.NewReader(gz)
	files := map[string]archiveFile{}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return files
		}
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		content, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("read %s in %s: %v", header.Name, name, err)
		}
		files[header.Name] = archiveFile{mode: header.FileInfo().Mode(), content: content}
	}
}

func binaryPlatform(t *testing.T, content []byte) (goos, goarch string) {
	t.Helper()
	if f, err := macho.NewFile(bytes.NewReader(content)); err == nil {
		return "darwin", machoArch[f.Cpu]
	}
	if f, err := elf.NewFile(bytes.NewReader(content)); err == nil {
		return "linux", elfArch[f.Machine]
	}
	if f, err := pe.NewFile(bytes.NewReader(content)); err == nil {
		return "windows", peArch[f.Machine]
	}
	t.Fatal("binary is neither Mach-O, ELF nor PE")
	return "", ""
}
