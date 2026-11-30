package croc

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"path"
	"sync"

	"github.com/cespare/xxhash/v2"
	"github.com/minio/highwayhash"
	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/models"
)

// receiveVerifier accumulates the receiver-side file digest while chunks are
// being written. Data connections deliver chunks out of order in parallel, so
// each chunk is parked until every preceding chunk has arrived and then fed to
// the digest in strict file order. The resulting digest is identical to the
// sequential whole-file hash the sender advertised, while no post-write read
// of the destination is needed.
type receiveVerifier struct {
	mu        sync.Mutex
	index     int
	digest    hash.Hash
	chunkSize int64
	fileSize  int64
	// fullTransfer is false when the destination already holds chunks from a
	// previous attempt (resume). Those bytes never cross the data path again,
	// so a streaming digest cannot cover them and verification falls back to a
	// single post-write read of the destination.
	fullTransfer bool
	pending      map[uint64][]byte
	received     map[uint64]bool
	next         uint64
	hashed       int64
}

// highwayHashKey must match the key used by utils.HighwayHashReader and
// utils.HighwayHashFile when the sender computes its advertised digest.
var highwayHashKey = func() []byte {
	key, err := hex.DecodeString("1553c5383fb0b86578c3310da665b4f6e0521acf22eb58a99532ffed02a6b115")
	if err != nil {
		panic(err)
	}
	return key
}()

// newReceiveVerifier builds a streaming verifier for one of croc's exact
// (whole-file) hash algorithms. Sampling algorithms such as imohash cannot be
// reconstructed from arbitrary chunk offsets, so transfers using them return
// nil and verify through a single bounded post-write read instead.
func newReceiveVerifier(index int, algorithm string, fileSize int64, fullTransfer bool) (*receiveVerifier, error) {
	var digest hash.Hash
	switch algorithm {
	case defaultHashAlgorithm:
		digest = xxhash.New()
	case "md5":
		digest = md5.New()
	case "highway":
		var err error
		digest, err = highwayhash.New(highwayHashKey)
		if err != nil {
			return nil, fmt.Errorf("could not create highwayhash: %w", err)
		}
	default:
		// Sampling algorithms (imohash) cannot be rebuilt from chunk offsets;
		// the post-write read path handles them.
		return nil, nil
	}
	chunkSize := int64(models.TCP_BUFFER_SIZE / 2)
	return &receiveVerifier{
		index:        index,
		digest:       digest,
		chunkSize:    chunkSize,
		fileSize:     fileSize,
		fullTransfer: fullTransfer,
		pending:      make(map[uint64][]byte),
		received:     make(map[uint64]bool),
	}, nil
}

// streaming reports whether the in-memory digest covers the whole file. A
// resumed transfer or a sampling algorithm verifies by reading the
// destination once after the last chunk lands instead.
func (v *receiveVerifier) streaming() bool {
	return v != nil && v.fullTransfer
}

// accept records a chunk written at position. Chunks are released to the
// digest in file order as gaps fill in. A duplicate position is ignored.
func (v *receiveVerifier) accept(position uint64, payload []byte) error {
	if v == nil || !v.fullTransfer {
		return nil
	}
	chunk := position / uint64(v.chunkSize)
	if position%uint64(v.chunkSize) != 0 {
		return fmt.Errorf("chunk at unaligned position %d", position)
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.received[chunk] {
		return nil
	}
	v.received[chunk] = true
	// The receive buffer backing payload is reused on the next read, so a
	// chunk that cannot be digested immediately must own a copy. A chunk that
	// fills the next gap is consumed in place before the buffer is touched
	// again.
	if chunk != v.next {
		payload = append([]byte(nil), payload...)
	}
	v.pending[chunk] = payload

	for {
		data, ok := v.pending[v.next]
		if !ok {
			return nil
		}
		delete(v.pending, v.next)
		if _, err := v.digest.Write(data); err != nil {
			return fmt.Errorf("hash received chunk %d: %w", v.next, err)
		}
		v.hashed += int64(len(data))
		v.next++
	}
}

func (v *receiveVerifier) complete() ([]byte, error) {
	if v == nil {
		return nil, errors.New("missing receive verifier")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.pending) != 0 || v.hashed != v.fileSize {
		return nil, fmt.Errorf("hashed %d of %d bytes with %d out-of-order chunks pending", v.hashed, v.fileSize, len(v.pending))
	}
	return v.digest.Sum(nil), nil
}

// receivedHashMismatchError marks a freshly written file whose digest does not
// match the sender's advertisement. It is a terminal, non-reconnectable error.
type receivedHashMismatchError struct {
	name string
}

func (e *receivedHashMismatchError) Error() string {
	return fmt.Sprintf("received file %q failed hash verification", e.name)
}

// verifyReceivedFile runs after the last chunk lands on disk. The streaming
// verifier covers the exact hash algorithms without re-reading the file;
// sampling algorithms fall back to one bounded post-write read through the
// receive root. Any mismatch or verification error removes the bad file and
// returns a terminal error, so a corrupt payload is never marked finished or
// left in the receive folder.
func (c *Client) verifyReceivedFile(index int) error {
	file := c.FilesToTransfer[index]
	destination := path.Join(file.FolderRemote, file.Name)

	var got []byte
	if c.receiveVerifier != nil && c.receiveVerifier.index == index && c.receiveVerifier.streaming() {
		digest, err := c.receiveVerifier.complete()
		if err != nil {
			return c.removeCorruptReceive(destination, err)
		}
		got = digest
	} else {
		digest, err := c.hashReceiveFile(c.clientContext(), destination, c.Options.HashAlgorithm, receiveFileHash)
		if err != nil {
			return c.removeCorruptReceive(destination, err)
		}
		got = digest
	}

	if !bytes.Equal(got, file.Hash) {
		return c.removeCorruptReceive(destination, &receivedHashMismatchError{name: destination})
	}
	return nil
}

func (c *Client) removeCorruptReceive(destination string, cause error) error {
	c.resetReceiveVerifier()
	root, err := c.receiveFilesystem()
	if err != nil {
		return errors.Join(cause, err)
	}
	if removeErr := root.Remove(destination); removeErr != nil && !os.IsNotExist(removeErr) {
		return errors.Join(cause, fmt.Errorf("remove corrupt received file %q: %w", destination, removeErr))
	}
	log.Debugf("removed corrupt received file %s: %v", destination, cause)
	return cause
}

func (c *Client) resetReceiveVerifier() {
	if c.receiveMutex == nil {
		c.receiveVerifier = nil
		return
	}
	c.receiveMutex.Lock()
	defer c.receiveMutex.Unlock()
	c.receiveVerifier = nil
}
