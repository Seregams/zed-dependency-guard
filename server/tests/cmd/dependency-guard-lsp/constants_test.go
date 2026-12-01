package dependencyguardlsp_test

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"time"
)

const (
	binaryPackage = "github.com/Seregams/zed-dependency-guard/server/cmd/dependency-guard-lsp"
	testTimeout   = 30 * time.Second

	versionVariable = "main.version"
	devVersion      = "dev"
	releaseVersion  = "1.2.3-test"

	distEnv       = "DEPENDENCY_GUARD_DIST"
	checksumsFile = "checksums.txt"
	metadataFile  = "metadata.json"
	licenseFile   = "LICENSE"
	zipSuffix     = ".zip"
)

var releaseArchives = []releaseArchive{
	{goos: "darwin", goarch: "amd64", name: "dependency-guard-lsp_darwin_amd64.tar.gz", binary: "dependency-guard-lsp"},
	{goos: "darwin", goarch: "arm64", name: "dependency-guard-lsp_darwin_arm64.tar.gz", binary: "dependency-guard-lsp"},
	{goos: "linux", goarch: "amd64", name: "dependency-guard-lsp_linux_amd64.tar.gz", binary: "dependency-guard-lsp"},
	{goos: "linux", goarch: "arm64", name: "dependency-guard-lsp_linux_arm64.tar.gz", binary: "dependency-guard-lsp"},
	{goos: "windows", goarch: "amd64", name: "dependency-guard-lsp_windows_amd64.zip", binary: "dependency-guard-lsp.exe"},
	{goos: "windows", goarch: "arm64", name: "dependency-guard-lsp_windows_arm64.zip", binary: "dependency-guard-lsp.exe"},
}

var machoArch = map[macho.Cpu]string{
	macho.CpuAmd64: "amd64",
	macho.CpuArm64: "arm64",
}

var elfArch = map[elf.Machine]string{
	elf.EM_X86_64:  "amd64",
	elf.EM_AARCH64: "arm64",
}

var peArch = map[uint16]string{
	pe.IMAGE_FILE_MACHINE_AMD64: "amd64",
	pe.IMAGE_FILE_MACHINE_ARM64: "arm64",
}
