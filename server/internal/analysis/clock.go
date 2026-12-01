package analysis

import (
	"context"
	"fmt"
	"time"
)

func (systemClock) Sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("sleep %v: %w", d, ctx.Err())
	}
}

func (systemClock) Now() time.Time {
	return time.Now()
}
