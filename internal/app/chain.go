package app

import (
	"context"
	"fmt"
)

// RunStep executes one registered job in a chain. A failed transfer must prevent
// the next step (in particular, changing the destination of a resource).
func (q *Jobs) RunStep(ctx context.Context, kind string, args map[string]any) error {
	k := q.kinds[kind]
	if k.Run == nil {
		return fmt.Errorf("job %s is not registered", kind)
	}
	ctx, cancel := context.WithTimeout(ctx, k.Timeout)
	defer cancel()
	return k.Run(Job{Context: ctx, Args: args, Attempt: 1})
}
