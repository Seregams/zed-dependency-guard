package lsp

import "time"

func (SystemClock) Now() time.Time {
	return time.Now()
}
