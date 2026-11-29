//go:build windows

package cli

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// lockStoreReceipts serializes read-modify-write updates of the receipts file
// across concurrent croc processes. The kernel releases the lock when the
// process exits, so a crashed CLI never leaves a stale lock behind.
func lockStoreReceipts(path string) (func(), error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open stored-transfer receipts lock: %w", err)
	}
	var overlapped windows.Overlapped
	if err = windows.LockFileEx(
		windows.Handle(file.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK,
		0,
		1,
		0,
		&overlapped,
	); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("lock stored-transfer receipts: %w", err)
	}
	return func() {
		_ = windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlapped)
		_ = file.Close()
	}, nil
}
