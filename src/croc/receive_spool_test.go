package croc

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/schollz/croc/v11/src/models"
)

// An interrupted receive leaves the destination untouched and keeps the
// partial data in a spool outside the receive directory; the next receive of
// the same file resumes that spool and publishes the destination atomically.
func TestReceiveSpoolResumeAndCommit(t *testing.T) {
	t.Chdir(t.TempDir())
	const chunk = models.TCP_BUFFER_SIZE / 2
	size := int64(4 * chunk)
	original := []byte("the local copy that must survive an interrupted transfer")
	if err := os.WriteFile("big.bin", original, 0o644); err != nil {
		t.Fatal(err)
	}
	file := FileInfo{Name: "big.bin", FolderRemote: ".", Size: size, Mode: 0o640}

	first := overwriteTestClient(t, file, Options{HashAlgorithm: defaultHashAlgorithm, Overwrite: true})
	if err := first.recipientInitializeFile(); err != nil {
		t.Fatal(err)
	}
	spoolPath := first.currentFileSpoolPath
	if spoolPath == "" {
		t.Fatal("receive has no spool")
	}
	if filepath.Dir(spoolPath) == "." {
		t.Fatal("spool lives in the receive directory")
	}
	// The first half arrives, then the transfer dies before completion.
	front := bytes.Repeat([]byte{7}, 2*chunk)
	if _, err := first.CurrentFile.WriteAt(front, 0); err != nil {
		t.Fatal(err)
	}
	if err := first.CurrentFile.Close(); err != nil {
		t.Fatal(err)
	}
	first.CurrentFileIsClosed = true
	if got, _ := os.ReadFile("big.bin"); !bytes.Equal(got, original) {
		t.Fatalf("destination changed before completion: %q", got)
	}

	// A later receive of the same file resumes the spool instead of
	// restarting, and still does not touch the destination.
	second := overwriteTestClient(t, file, Options{HashAlgorithm: defaultHashAlgorithm, Overwrite: true})
	if err := second.recipientInitializeFile(); err != nil {
		t.Fatal(err)
	}
	if second.currentFileSpoolPath != spoolPath {
		t.Fatalf("resume spool = %q, want %q", second.currentFileSpoolPath, spoolPath)
	}
	if want := []int64{chunk, 2 * chunk, 2}; !slices.Equal(second.CurrentFileChunkRanges, want) {
		t.Fatalf("missing chunks = %v, want %v", second.CurrentFileChunkRanges, want)
	}
	back := bytes.Repeat([]byte{9}, 2*chunk)
	if _, err := second.CurrentFile.WriteAt(back, 2*chunk); err != nil {
		t.Fatal(err)
	}
	if err := second.CurrentFile.Close(); err != nil {
		t.Fatal(err)
	}
	second.CurrentFileIsClosed = true
	if err := second.commitReceivedFile(); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if want := append(front, back...); !bytes.Equal(got, want) {
		t.Fatal("committed destination does not match the transferred payload")
	}
	if info, err := os.Stat("big.bin"); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("committed destination mode = %v, %v, want 0640", info.Mode(), err)
	}
	if _, err := os.Stat(spoolPath); !os.IsNotExist(err) {
		t.Fatalf("committed spool was not removed: %v", err)
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "big.bin" {
		t.Fatalf("receive directory holds stray files: %v", entries)
	}
}

// A mid-transfer disconnect must not truncate or partially rewrite an
// existing same-name destination, must not leave partial files in the receive
// directory, and a later transfer must resume from the spool.
func TestReceiveDisconnectKeepsOriginalAndResumes(t *testing.T) {
	receiveDir := t.TempDir()
	t.Chdir(receiveDir)

	const size = 2 * 1024 * 1024
	sourceData := make([]byte, size)
	for i := range sourceData {
		sourceData[i] = byte(i*7 + 1)
	}
	sourcePath := filepath.Join(t.TempDir(), "video.bin")
	if err := os.WriteFile(sourcePath, sourceData, 0o644); err != nil {
		t.Fatal(err)
	}
	original := bytes.Repeat([]byte("local-copy"), 10_000)
	if err := os.WriteFile("video.bin", original, 0o644); err != nil {
		t.Fatal(err)
	}

	controlPort, stopRelay := startReconnectRelay(t)
	defer stopRelay()
	relayAddress := "127.0.0.1:" + controlPort

	newClients := func(secret string) (sender, receiver *Client) {
		sender, err := newTestClient(Options{
			IsSender:       true,
			SharedSecret:   secret,
			Debug:          true,
			RelayAddress:   relayAddress,
			RelayPassword:  "pass123",
			NoPrompt:       true,
			DisableLocal:   true,
			Curve:          "siec",
			Overwrite:      true,
			NoCompress:     true,
			NoMultiplexing: true,
			ThrottleUpload: "512K",
		})
		if err != nil {
			t.Fatalf("create sender: %v", err)
		}
		receiver, err = newTestClient(Options{
			IsSender:       false,
			SharedSecret:   secret,
			Debug:          true,
			RelayAddress:   relayAddress,
			RelayPassword:  "pass123",
			NoPrompt:       true,
			DisableLocal:   true,
			Curve:          "siec",
			Overwrite:      true,
			NoCompress:     true,
			NoMultiplexing: true,
		})
		if err != nil {
			t.Fatalf("create receiver: %v", err)
		}
		return sender, receiver
	}
	filesInfo, emptyFolders, totalNumberFolders, err := GetFilesInfo([]string{sourcePath}, false, false, []string{})
	if err != nil {
		t.Fatalf("get file info: %v", err)
	}

	// Phase 1: the data connection drops mid-transfer and the receiver cannot
	// reconnect, so the transfer fails.
	secret := fmt.Sprintf("spool-disconnect-%d-%d", time.Now().UnixNano(), rand.Intn(10000))
	sender, receiver := newClients(secret)
	receiver.reconnectVersion = 0

	errc := make(chan error, 2)
	go func() {
		errc <- sender.Send(filesInfo, emptyFolders, totalNumberFolders)
	}()
	go func() {
		if err := waitHashed(sender); err != nil {
			errc <- err
			return
		}
		errc <- receiver.Receive()
	}()
	dropped := make(chan struct{})
	go func() {
		defer close(dropped)
		ok := waitForReconnectCondition(10*time.Second, func() bool {
			receiver.receiveMutex.Lock()
			received := receiver.TotalSent
			receiver.receiveMutex.Unlock()
			return received > 0 && sender.connection(1) != nil
		})
		if !ok {
			return
		}
		sender.connection(1).Close()
	}()
	var firstErr error
	for range 2 {
		select {
		case err := <-errc:
			if err != nil && firstErr == nil {
				firstErr = err
			}
		case <-time.After(20 * time.Second):
			cancelClients(sender, receiver)
			t.Fatal("disconnected transfer did not stop")
		}
	}
	<-dropped
	if firstErr == nil {
		t.Fatal("disconnected transfer reported success")
	}

	// The original destination is byte-identical and nothing partial or
	// staged is left in the receive directory.
	got, err := os.ReadFile("video.bin")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatal("disconnect rewrote the existing destination")
	}
	entries, err := os.ReadDir(receiveDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "video.bin" {
		names := make([]string, len(entries))
		for i, entry := range entries {
			names[i] = entry.Name()
		}
		t.Fatalf("receive directory holds stray files: %v", names)
	}
	// The partial payload survives in a spool outside the receive directory.
	spoolPath := receiver.currentFileSpoolPath
	if spoolPath == "" {
		t.Fatal("interrupted transfer has no resume spool")
	}
	if filepath.Dir(spoolPath) == receiveDir {
		t.Fatal("resume spool lives in the receive directory")
	}
	spoolInfo, err := os.Stat(spoolPath)
	if err != nil || spoolInfo.Size() != size {
		t.Fatalf("resume spool info = %+v, %v, want size %d", spoolInfo, err, size)
	}
	t.Cleanup(func() { os.Remove(spoolPath) })

	// Phase 2: a fresh sender and receiver pair transfers the same file; the
	// receiver resumes the spool instead of restarting from scratch.
	secret = fmt.Sprintf("spool-resume-%d-%d", time.Now().UnixNano(), rand.Intn(10000))
	sender2, receiver2 := newClients(secret)
	resultsc := make(chan error, 2)
	go func() {
		resultsc <- sender2.Send(filesInfo, emptyFolders, totalNumberFolders)
	}()
	go func() {
		if err := waitHashed(sender2); err != nil {
			resultsc <- err
			return
		}
		resultsc <- receiver2.Receive()
	}()
	waitForTransferResults(t, resultsc, 2, 30*time.Second, sender2, receiver2)

	got, err = os.ReadFile("video.bin")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sourceData) {
		t.Fatal("resumed transfer output differs from the source")
	}
	totalChunks := (size + models.TCP_BUFFER_SIZE/2 - 1) / (models.TCP_BUFFER_SIZE / 2)
	if receiver2.CurrentFileChunkCount == 0 || receiver2.CurrentFileChunkCount >= totalChunks {
		t.Fatalf("resumed transfer requested %d chunks, want between 1 and %d", receiver2.CurrentFileChunkCount, totalChunks-1)
	}
	if _, err := os.Stat(spoolPath); !os.IsNotExist(err) {
		t.Fatalf("committed spool was not removed: %v", err)
	}
	entries, err = os.ReadDir(receiveDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "video.bin" {
		names := make([]string, len(entries))
		for i, entry := range entries {
			names[i] = entry.Name()
		}
		t.Fatalf("receive directory holds stray files: %v", names)
	}
}
