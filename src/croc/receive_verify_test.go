package croc

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/models"
	"github.com/schollz/croc/v11/src/utils"
)

func TestReceiveVerifierMatchesWholeFileHashOutOfOrder(t *testing.T) {
	chunkSize := int64(models.TCP_BUFFER_SIZE / 2)
	// Two full chunks plus a short final chunk, delivered in reverse order over
	// parallel connections.
	content := bytes.Repeat([]byte("croc-verifier-"), int(chunkSize)*2/14+7)
	for _, algorithm := range []string{defaultHashAlgorithm, "md5", "highway"} {
		t.Run(algorithm, func(t *testing.T) {
			verifier, err := newReceiveVerifier(0, algorithm, int64(len(content)), true)
			if err != nil {
				t.Fatal(err)
			}
			if verifier == nil {
				t.Fatalf("algorithm %q has no streaming verifier", algorithm)
			}
			var positions []uint64
			for pos := int64(0); pos < int64(len(content)); pos += chunkSize {
				positions = append(positions, uint64(pos))
			}
			for i := len(positions) - 1; i >= 0; i-- {
				pos := positions[i]
				end := min(int64(pos)+chunkSize, int64(len(content)))
				if err := verifier.accept(pos, content[pos:end]); err != nil {
					t.Fatal(err)
				}
			}
			got, err := verifier.complete()
			if err != nil {
				t.Fatal(err)
			}
			want := mustHashBytes(t, algorithm, content)
			if !bytes.Equal(got, want) {
				t.Fatalf("%s digest %x != whole-file hash %x", algorithm, got, want)
			}
		})
	}
}

func TestReceiveVerifierRejectsDuplicateAndUnalignedChunk(t *testing.T) {
	chunkSize := int64(models.TCP_BUFFER_SIZE / 2)
	content := bytes.Repeat([]byte("a"), int(chunkSize)+10)
	verifier, err := newReceiveVerifier(0, defaultHashAlgorithm, int64(len(content)), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.accept(0, content[:chunkSize]); err != nil {
		t.Fatal(err)
	}
	if err := verifier.accept(0, content[:chunkSize]); err != nil {
		t.Fatalf("duplicate chunk errored: %v", err)
	}
	if err := verifier.accept(7, content[7:min(7+chunkSize, int64(len(content)))]); err == nil {
		t.Fatal("unaligned chunk position was accepted")
	}
}

func TestReceiveVerifierIncompleteFileFailsCompletion(t *testing.T) {
	chunkSize := int64(models.TCP_BUFFER_SIZE / 2)
	content := bytes.Repeat([]byte("b"), int(chunkSize)*2)
	verifier, err := newReceiveVerifier(0, defaultHashAlgorithm, int64(len(content)), true)
	if err != nil {
		t.Fatal(err)
	}
	// Only the second chunk arrived: completion must fail instead of matching.
	if err := verifier.accept(uint64(chunkSize), content[chunkSize:]); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.complete(); err == nil {
		t.Fatal("complete() accepted a file with a missing leading chunk")
	}
}

func TestReceiveVerifierSamplingAlgorithmFallsBackToRead(t *testing.T) {
	verifier, err := newReceiveVerifier(0, "imohash", 1024, true)
	if err != nil {
		t.Fatal(err)
	}
	if verifier != nil {
		t.Fatal("sampling algorithm must not use a streaming verifier")
	}
}

func TestReceiveVerifierResumeIsNotStreamed(t *testing.T) {
	verifier, err := newReceiveVerifier(0, defaultHashAlgorithm, 4096, false)
	if err != nil {
		t.Fatal(err)
	}
	if verifier == nil || verifier.streaming() {
		t.Fatal("resumed transfer must fall back to post-write read verification")
	}
	if err := verifier.accept(0, []byte("ignored")); err != nil {
		t.Fatal(err)
	}
	if verifier.hashed != 0 {
		t.Fatalf("resume verifier accumulated %d hashed bytes", verifier.hashed)
	}
}

func TestVerifyReceivedFileMismatchRemovesDestination(t *testing.T) {
	t.Chdir(t.TempDir())
	content := []byte("freshly written payload")
	if err := os.WriteFile("payload.bin", content, 0o644); err != nil {
		t.Fatal(err)
	}
	client := &Client{
		Options:         Options{HashAlgorithm: defaultHashAlgorithm},
		FilesToTransfer: []FileInfo{{Name: "payload.bin", FolderRemote: ".", Size: int64(len(content)), Hash: []byte("wrong-digest")}},
	}
	defer client.closeReceiveFilesystem()

	err := client.verifyReceivedFile(0)
	var mismatch *receivedHashMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("verifyReceivedFile() error = %v, want hash mismatch", err)
	}
	if _, statErr := os.Stat("payload.bin"); !os.IsNotExist(statErr) {
		t.Fatalf("corrupt file left behind: %v", statErr)
	}
}

func TestVerifyReceivedFileStreamingMismatchRemovesDestination(t *testing.T) {
	t.Chdir(t.TempDir())
	content := bytes.Repeat([]byte("streaming-"), 1000)
	if err := os.WriteFile("payload.bin", content, 0o644); err != nil {
		t.Fatal(err)
	}
	verifier, err := newReceiveVerifier(0, defaultHashAlgorithm, int64(len(content)), true)
	if err != nil {
		t.Fatal(err)
	}
	chunkSize := int64(models.TCP_BUFFER_SIZE / 2)
	for pos := int64(0); pos < int64(len(content)); pos += chunkSize {
		end := min(pos+chunkSize, int64(len(content)))
		if err := verifier.accept(uint64(pos), content[pos:end]); err != nil {
			t.Fatal(err)
		}
	}
	client := &Client{
		Options:         Options{HashAlgorithm: defaultHashAlgorithm},
		FilesToTransfer: []FileInfo{{Name: "payload.bin", FolderRemote: ".", Size: int64(len(content)), Hash: []byte("wrong-digest")}},
		receiveVerifier: verifier,
	}
	defer client.closeReceiveFilesystem()

	if err := client.verifyReceivedFile(0); err == nil {
		t.Fatal("streaming verification accepted a mismatched hash")
	}
	if _, statErr := os.Stat("payload.bin"); !os.IsNotExist(statErr) {
		t.Fatalf("corrupt file left behind: %v", statErr)
	}
}

// A resumed transfer cannot reconstruct the whole-file digest from the chunks
// that cross the data path, so verification reads the completed destination
// once instead and still deletes it on mismatch.
func TestVerifyReceivedFileResumeFallbackRemovesOnMismatch(t *testing.T) {
	t.Chdir(t.TempDir())
	content := []byte("resumed payload already on disk")
	if err := os.WriteFile("payload.bin", content, 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-streaming verifier, as installed when chunk ranges are non-empty.
	verifier, err := newReceiveVerifier(0, defaultHashAlgorithm, int64(len(content)), false)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		Options:         Options{HashAlgorithm: defaultHashAlgorithm},
		FilesToTransfer: []FileInfo{{Name: "payload.bin", FolderRemote: ".", Size: int64(len(content)), Hash: []byte("stale-digest")}},
		receiveVerifier: verifier,
	}
	defer client.closeReceiveFilesystem()

	if err := client.verifyReceivedFile(0); err == nil {
		t.Fatal("resume fallback accepted a mismatched hash")
	}
	if _, statErr := os.Stat("payload.bin"); !os.IsNotExist(statErr) {
		t.Fatalf("corrupt resumed file left behind: %v", statErr)
	}
}

// Sampling algorithms (imohash) always verify through the post-write read.
func TestVerifyReceivedFileSamplingAlgorithmRemovesOnMismatch(t *testing.T) {
	t.Chdir(t.TempDir())
	content := []byte("sampled payload")
	if err := os.WriteFile("payload.bin", content, 0o644); err != nil {
		t.Fatal(err)
	}
	client := &Client{
		Options:         Options{HashAlgorithm: "imohash"},
		FilesToTransfer: []FileInfo{{Name: "payload.bin", FolderRemote: ".", Size: int64(len(content)), Hash: []byte("stale-digest")}},
	}
	defer client.closeReceiveFilesystem()

	if err := client.verifyReceivedFile(0); err == nil {
		t.Fatal("imohash verification accepted a mismatched hash")
	}
	if _, statErr := os.Stat("payload.bin"); !os.IsNotExist(statErr) {
		t.Fatalf("corrupt sampled file left behind: %v", statErr)
	}
}

func TestVerifyReceivedFileMatchingHashKeepsDestination(t *testing.T) {
	t.Chdir(t.TempDir())
	content := []byte("freshly written payload")
	if err := os.WriteFile("payload.bin", content, 0o644); err != nil {
		t.Fatal(err)
	}
	want := mustHashBytes(t, defaultHashAlgorithm, content)
	client := &Client{
		Options:         Options{HashAlgorithm: defaultHashAlgorithm},
		FilesToTransfer: []FileInfo{{Name: "payload.bin", FolderRemote: ".", Size: int64(len(content)), Hash: want}},
	}
	defer client.closeReceiveFilesystem()

	if err := client.verifyReceivedFile(0); err != nil {
		t.Fatalf("verifyReceivedFile() error = %v", err)
	}
	if _, err := os.Stat("payload.bin"); err != nil {
		t.Fatalf("verified file removed: %v", err)
	}
}

// TestEndToEndReceiveHashMismatchDeletesFile drives a real transfer through
// the local relay but corrupts the advertised hash, proving the receiver
// verifies the on-disk payload, deletes it, and reports failure instead of
// finishing.
func TestEndToEndReceiveHashMismatchDeletesFile(t *testing.T) {
	relay := startTestRelay(t, 4)
	source := t.TempDir()
	receiveDir := t.TempDir()
	t.Chdir(receiveDir)
	content := bytes.Repeat([]byte("corrupt-me-"), 4096)
	if err := os.WriteFile(filepath.Join(source, "payload.bin"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	filesInfo, folders, totalFolders, err := GetFilesInfo([]string{filepath.Join(source, "payload.bin")}, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	secret := "verify-mismatch-e2e"
	sender, err := newTestClient(Options{
		IsSender: true, SharedSecret: secret, RelayAddress: relay.address,
		RelayPorts: append([]string(nil), relay.allPorts...), RelayPassword: "pass123",
		NoPrompt: true, DisableLocal: true, DisableClipboard: true, Curve: "siec",
		Overwrite: true, Transport: TransportRelay, HashAlgorithm: "md5",
	})
	if err != nil {
		t.Fatal(err)
	}
	// GetFilesInfo does not hash content; the sender computes it during
	// preparation. Corrupt the advertised digest at that seam so the bytes
	// arrive intact but no longer match the file-info hash.
	realHash := sender.stop.hash
	sender.stop.hash = func(fname string, algorithm string, showProgress ...bool) ([]byte, error) {
		digest, err := realHash(fname, algorithm, showProgress...)
		if err != nil {
			return nil, err
		}
		return append(append([]byte(nil), digest...), 0xFF), nil
	}
	receiver, err := newTestClient(Options{
		IsSender: false, SharedSecret: secret, RelayAddress: relay.address, RelayPassword: "pass123",
		NoPrompt: true, DisableLocal: true, DisableClipboard: true, Curve: "siec", Overwrite: true, HashAlgorithm: "md5",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancelClients(sender, receiver) })

	sendErr := make(chan error, 1)
	receiveErr := make(chan error, 1)
	go func() { sendErr <- sender.Send(filesInfo, folders, totalFolders) }()
	go func() { receiveErr <- receiver.Receive() }()

	var sawMismatch bool
	for range 2 {
		select {
		case err := <-sendErr:
			_ = err
		case err := <-receiveErr:
			var mismatch *receivedHashMismatchError
			sawMismatch = errors.As(err, &mismatch)
			if err == nil {
				t.Fatal("receiver reported success despite mismatched hash")
			}
		case <-time.After(20 * time.Second):
			t.Fatal("mismatch transfer timed out")
		}
	}
	if !sawMismatch {
		t.Fatal("receiver never reported a hash verification mismatch")
	}
	if entries, err := os.ReadDir(receiveDir); err != nil || len(entries) != 0 {
		t.Fatalf("receive folder = %v, %v; want corrupt file removed", entries, err)
	}
}

// TestEndToEndMultiFileVerificationKeepsGoodFiles transfers several files of
// differing sizes (including a short final chunk) and requires every one to
// pass its own post-write verification before the receiver finishes.
func TestEndToEndMultiFileVerificationKeepsGoodFiles(t *testing.T) {
	files := map[string]string{
		"first.bin":  string(bytes.Repeat([]byte("first-"), 7000)),
		"second.bin": string(bytes.Repeat([]byte("second"), 1)),
		"third.bin":  string(bytes.Repeat([]byte("tri"), 20000)),
	}
	dir, sendErr, receiveErr := promptTransfer(t, files, nil,
		Options{NoPrompt: true, HashAlgorithm: "md5"},
		Options{NoPrompt: true, HashAlgorithm: "md5", Overwrite: true})
	if sendErr != nil || receiveErr != nil {
		t.Fatalf("send error %v, receive error %v", sendErr, receiveErr)
	}
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if string(got) != want {
			t.Fatalf("%s contents mismatch", name)
		}
	}
}

func mustHashBytes(t *testing.T, algorithm string, content []byte) []byte {
	t.Helper()
	name := filepath.Join(t.TempDir(), "hash-input")
	if err := os.WriteFile(name, content, 0o644); err != nil {
		t.Fatal(err)
	}
	hash, err := utils.HashFile(name, algorithm)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}
