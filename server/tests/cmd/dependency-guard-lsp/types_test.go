package dependencyguardlsp_test

import "io/fs"

type releaseArchive struct {
	goos   string
	goarch string
	name   string
	binary string
}

type archiveFile struct {
	mode    fs.FileMode
	content []byte
}

type releaseMetadata struct {
	Version string `json:"version"`
}
