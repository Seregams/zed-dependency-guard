package lockfile_test

import "sync"

type countingParse struct {
	mu    sync.Mutex
	calls int
}
