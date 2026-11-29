package croc

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"

	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/models"
	"github.com/schollz/croc/v11/src/receivefs"
	"github.com/schollz/croc/v11/src/utils"
)

// Receive landing writes to a private spool outside the receive directory and
// publishes the destination only after every chunk arrived. The spool keeps
// interrupted transfers resumable without leaving partial files next to the
// destination, and the destination is replaced atomically at commit time.

// receiveSpoolDir is the per-user directory holding receive spools. It lives
// under the system temporary directory so abandoned spools are reclaimed with
// the rest of the temporary files.
func receiveSpoolDir() (string, error) {
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("croc-receive-%d", os.Getuid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// Tighten permissions in case the directory pre-existed with looser ones.
	if err := os.Chmod(dir, 0o700); err != nil {
		log.Tracef("chmod receive spool dir: %v", err)
	}
	return dir, nil
}

// receiveSpoolPath returns the deterministic spool location for a receive
// destination. The key binds the receive root, destination, size, and content
// hash so a later transfer of the same file resumes the same spool while a
// different file never inherits stale partial data.
func (c *Client) receiveSpoolPath(file FileInfo) (string, error) {
	root, err := c.receiveFilesystem()
	if err != nil {
		return "", err
	}
	dir, err := receiveSpoolDir()
	if err != nil {
		return "", err
	}
	key := sha256.New()
	io.WriteString(key, root.Name())
	key.Write([]byte{0})
	io.WriteString(key, path.Join(file.FolderRemote, file.Name))
	key.Write([]byte{0})
	var size [8]byte
	binary.LittleEndian.PutUint64(size[:], uint64(file.Size))
	key.Write(size[:])
	key.Write(file.Hash)
	return filepath.Join(dir, "croc-partial-"+hex.EncodeToString(key.Sum(nil))), nil
}

// openReceiveSpool returns a resumable spool for file, creating and
// preallocating it when no usable spool exists. An existing destination of the
// declared size seeds a fresh spool so partial receives written before spools
// existed still resume instead of restarting.
func (c *Client) openReceiveSpool(root *receivefs.Root, destination string, file FileInfo) (spool *os.File, spoolPath string, err error) {
	spoolPath, err = c.receiveSpoolPath(file)
	if err != nil {
		return nil, "", err
	}
	if existing, openErr := os.OpenFile(spoolPath, os.O_RDWR, 0o600); openErr == nil {
		stat, statErr := existing.Stat()
		if statErr == nil && stat.Mode().IsRegular() && stat.Size() == file.Size {
			return existing, spoolPath, nil
		}
		existing.Close()
		if removeErr := os.Remove(spoolPath); removeErr != nil {
			return nil, "", fmt.Errorf("could not replace stale receive spool: %w", removeErr)
		}
	}
	spool, err = os.OpenFile(spoolPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, "", fmt.Errorf("could not create receive spool: %w", err)
	}
	if source, openErr := root.Open(destination); openErr == nil {
		stat, statErr := source.Stat()
		if statErr == nil && stat.Mode().IsRegular() && stat.Size() == file.Size {
			if _, err = io.Copy(spool, source); err != nil {
				source.Close()
				spool.Close()
				return nil, "", fmt.Errorf("could not seed receive spool from %s: %w", destination, err)
			}
		}
		source.Close()
	}
	if err = spool.Truncate(file.Size); err != nil {
		spool.Close()
		return nil, "", fmt.Errorf("could not allocate receive spool: %w", err)
	}
	return spool, spoolPath, nil
}

// receiveSpoolMissingChunks reports the missing chunk ranges of an existing
// spool for file, and whether a usable spool was found.
func (c *Client) receiveSpoolMissingChunks(file FileInfo) (chunkRanges []int64, found bool) {
	spoolPath, err := c.receiveSpoolPath(file)
	if err != nil {
		return nil, false
	}
	spool, err := os.Open(spoolPath)
	if err != nil {
		return nil, false
	}
	defer spool.Close()
	if stat, statErr := spool.Stat(); statErr != nil || stat.Size() != file.Size {
		return nil, false
	}
	return utils.MissingChunksFile(spool, file.Size, models.TCP_BUFFER_SIZE/2), true
}

// commitReceivedFile publishes the completed spool over the destination. The
// payload is copied to a private staging file next to the destination and
// atomically renamed over it, so the destination is never partially written.
// The spool stays on disk for resume when the commit fails.
func (c *Client) commitReceivedFile() (err error) {
	file := c.FilesToTransfer[c.FilesToTransferCurrentNum]
	destination := path.Join(file.FolderRemote, file.Name)
	spoolPath := c.currentFileSpoolPath
	root, err := c.receiveFilesystem()
	if err != nil {
		return err
	}
	staged, stagedName, err := root.CreateTemp(path.Dir(destination), ".croc-receive-", 0o600)
	if err != nil {
		return fmt.Errorf("could not stage received file: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			if removeErr := root.Remove(stagedName); removeErr != nil {
				log.Tracef("removing uncommitted staged receive: %v", removeErr)
			}
		}
	}()
	spool, err := os.Open(spoolPath)
	if err != nil {
		staged.Close()
		return fmt.Errorf("could not open receive spool: %w", err)
	}
	_, copyErr := io.Copy(staged, spool)
	spoolCloseErr := spool.Close()
	if copyErr != nil {
		staged.Close()
		return fmt.Errorf("could not stage received file: %w", copyErr)
	}
	if spoolCloseErr != nil {
		staged.Close()
		return fmt.Errorf("could not close receive spool: %w", spoolCloseErr)
	}
	if chmodErr := staged.Chmod(file.Mode.Perm()); chmodErr != nil {
		log.Warnf("chmod received file: %v", chmodErr)
	}
	if syncErr := staged.Sync(); syncErr != nil {
		staged.Close()
		return fmt.Errorf("could not sync received file: %w", syncErr)
	}
	if closeErr := staged.Close(); closeErr != nil {
		return fmt.Errorf("could not close staged received file: %w", closeErr)
	}
	if err = root.Rename(stagedName, destination); err != nil {
		return fmt.Errorf("could not publish received file %s: %w", destination, err)
	}
	committed = true
	if err = os.Remove(spoolPath); err != nil {
		log.Warnf("removing committed receive spool: %v", err)
	}
	c.currentFileSpoolPath = ""
	c.markFileWrittenByReceiver(c.FilesToTransferCurrentNum)
	return nil
}
