// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package netconfig

import (
	"errors"
	"fmt"
)

// undoLog records how to reverse each change Apply has made, so a failed
// Apply can leave the interface as it found it.
type undoLog []undoStep

type undoStep struct {
	what string // the change undo reverses, such as "add route 2001:db8::/32"
	undo func() error
}

func (l *undoLog) add(what string, undo func() error) {
	*l = append(*l, undoStep{what, undo})
}

// rollback runs every undo step in reverse order, continuing past steps
// that fail, and returns cause joined with the errors of those that failed.
func (l undoLog) rollback(cause error) error {
	errs := []error{cause}
	for i := len(l) - 1; i >= 0; i-- {
		if err := l[i].undo(); err != nil {
			errs = append(errs, fmt.Errorf("netconfig: undo %s: %w", l[i].what, err))
		}
	}
	return errors.Join(errs...)
}
