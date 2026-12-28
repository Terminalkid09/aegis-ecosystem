// Package spool implements Guard's at-rest encrypted event spool.
//
// The format is intentionally simple: every record is a 4-byte big-endian
// ciphertext length followed by AES-256-GCM nonce+ciphertext. The key is
// derived from the device secret, so copying the spool to another host does
// not reveal queued telemetry. A truncated/corrupt record is treated as a
// hard error; the caller quarantines the file instead of silently losing
// events.
package spool

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	DefaultMaxBytes int64 = 50 * 1024 * 1024
	recordHeader          = 4
	// AES-GCM uses a 12-byte nonce and a 16-byte authentication tag.
	minSealedRecord = 12 + 16
)

var (
	ErrDisabled = errors.New("spool disabilitato")
	ErrFull     = errors.New("spool pieno")
	ErrCorrupt  = errors.New("spool corrotto")
)

type Spool struct {
	path     string
	key      []byte
	maxBytes int64

	mu sync.Mutex
}

func deriveKey(secret string) []byte {
	digest := sha256.Sum256([]byte(secret))
	return append([]byte(nil), digest[:]...)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// New derives a 32-byte key from secret. An empty secret is rejected: an
// unencrypted spool would put command output and process telemetry at rest in
// clear text.
func New(path, secret string, maxBytes int64) (*Spool, error) {
	if path == "" {
		return nil, ErrDisabled
	}
	if secret == "" {
		return nil, fmt.Errorf("spool: device secret mancante")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	return &Spool{
		path:     path,
		key:      deriveKey(secret),
		maxBytes: maxBytes,
	}, nil
}

func (s *Spool) Path() string { return s.path }

func (s *Spool) Size() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Stat(s.path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// Append encrypts one payload and appends it. The write is fsynced so a
// process crash after a successful return does not lose the record.
func (s *Spool) Append(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.appendBatchLocked([][]byte{payload})
	return err
}

// AppendBatch encrypts and appends payloads in order with one write and one
// fsync for the whole batch. It returns how many leading records were appended.
// When the spool cap is reached mid-batch it returns the appended count and
// ErrFull; the caller must count the remaining payloads as dropped. On a write
// or sync error it returns 0 and an error.
func (s *Spool) AppendBatch(payloads [][]byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendBatchLocked(payloads)
}

func (s *Spool) appendBatchLocked(payloads [][]byte) (int, error) {
	if len(payloads) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return 0, fmt.Errorf("spool directory: %w", err)
	}
	info, err := os.Stat(s.path)
	if err != nil && !os.IsNotExist(err) {
		return 0, err
	}
	current := int64(0)
	if info != nil {
		current = info.Size()
	}
	var buf bytes.Buffer
	appended := 0
	full := false
	for _, payload := range payloads {
		record, err := s.seal(payload)
		if err != nil {
			return 0, err
		}
		if current+int64(buf.Len())+int64(len(record)) > s.maxBytes {
			full = true
			break
		}
		buf.Write(record)
		appended++
	}
	if appended == 0 {
		if full {
			return 0, ErrFull
		}
		return 0, nil
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, fmt.Errorf("spool open: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(buf.Bytes()); err != nil {
		return 0, fmt.Errorf("spool write: %w", err)
	}
	if err := f.Sync(); err != nil {
		return 0, fmt.Errorf("spool sync: %w", err)
	}
	if full {
		return appended, ErrFull
	}
	return appended, nil
}

func sealWithAEAD(aead cipher.AEAD, payload []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("spool nonce: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, payload, nil)
	record := make([]byte, recordHeader+len(nonce)+len(ciphertext))
	binary.BigEndian.PutUint32(record[:recordHeader], uint32(len(nonce)+len(ciphertext)))
	copy(record[recordHeader:], nonce)
	copy(record[recordHeader+len(nonce):], ciphertext)
	return record, nil
}

func (s *Spool) seal(payload []byte) ([]byte, error) {
	aead, err := newGCM(s.key)
	if err != nil {
		return nil, err
	}
	return sealWithAEAD(aead, payload)
}

// ReadAll decrypts every record in order. It never returns a partially
// decrypted list: one bad record makes the whole file corrupt so the caller
// can preserve it for forensics.
func (s *Spool) ReadAll() ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readAllLocked()
}

func (s *Spool) readAllLocked() ([][]byte, error) {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(s.key)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0)
	for offset := 0; offset < len(data); {
		if len(data)-offset < recordHeader {
			return nil, ErrCorrupt
		}
		length := int(binary.BigEndian.Uint32(data[offset : offset+recordHeader]))
		offset += recordHeader
		if length < aead.NonceSize() || offset+length > len(data) {
			return nil, ErrCorrupt
		}
		nonce := data[offset : offset+aead.NonceSize()]
		ciphertext := data[offset+aead.NonceSize() : offset+length]
		plain, err := aead.Open(nil, nonce, ciphertext, nil)
		if err != nil {
			return nil, ErrCorrupt
		}
		out = append(out, plain)
		offset += length
	}
	return out, nil
}

// ReadFirst decrypts at most limit leading records without loading the rest
// of the spool into memory. The outbox replays in bounded batches, so a
// 50 MiB spool no longer becomes a whole-file allocation on every flush.
// A corrupt record anywhere in the inspected prefix returns ErrCorrupt.
func (s *Spool) ReadFirst(limit int) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, _, err := s.readBatchLocked(0, limit)
	return out, err
}

// ReadBatch decrypts at most limit records starting at encrypted byte offset
// start and returns the offset immediately after the last returned record.
// An offset at EOF returns no records. The offset is opaque to callers and
// must come from a previous ReadBatch call or be zero.
func (s *Spool) ReadBatch(start int64, limit int) ([][]byte, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readBatchLocked(start, limit)
}

func (s *Spool) readBatchLocked(start int64, limit int) ([][]byte, int64, error) {
	if limit <= 0 {
		return nil, start, nil
	}
	if start < 0 {
		return nil, start, ErrCorrupt
	}
	f, err := os.Open(s.path)
	if os.IsNotExist(err) {
		return nil, start, nil
	}
	if err != nil {
		return nil, start, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, start, err
	}
	size := info.Size()
	if start > size {
		return nil, start, ErrCorrupt
	}
	if start == size {
		return nil, start, nil
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, start, err
	}
	aead, err := newGCM(s.key)
	if err != nil {
		return nil, start, err
	}
	minRecord := int64(aead.NonceSize() + aead.Overhead())
	out := make([][]byte, 0, limit)
	offset := start
	var header [recordHeader]byte
	for len(out) < limit && offset < size {
		if size-offset < recordHeader {
			return nil, start, ErrCorrupt
		}
		if _, err := io.ReadFull(f, header[:]); err != nil {
			return nil, start, ErrCorrupt
		}
		length := int64(binary.BigEndian.Uint32(header[:]))
		offset += recordHeader
		if length < minRecord || offset+length > size {
			return nil, start, ErrCorrupt
		}
		buf := make([]byte, length)
		if _, err := io.ReadFull(f, buf); err != nil {
			return nil, start, ErrCorrupt
		}
		plain, err := aead.Open(nil, buf[:aead.NonceSize()], buf[aead.NonceSize():], nil)
		if err != nil {
			return nil, start, ErrCorrupt
		}
		out = append(out, plain)
		offset += length
	}
	return out, offset, nil
}

// RemovePrefix removes the first count records after they have been delivered
// or permanently rejected. It streams the remaining encrypted bytes to a temp
// file and renames it atomically; records appended concurrently stay at the
// tail and are never lost. A count larger than the file is treated as corrupt.
// The scan is buffered so removing a large consumed prefix does not issue one
// seek per record.
func (s *Spool) RemovePrefix(count int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if count <= 0 {
		return nil
	}
	f, err := os.Open(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	size := info.Size()
	reader := bufio.NewReaderSize(f, 32*1024)
	var offset int64
	var header [recordHeader]byte
	for i := 0; i < count; i++ {
		if size-offset < recordHeader {
			_ = f.Close()
			return ErrCorrupt
		}
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			_ = f.Close()
			return ErrCorrupt
		}
		length := int64(binary.BigEndian.Uint32(header[:]))
		offset += recordHeader
		if length < minSealedRecord || offset+length > size {
			_ = f.Close()
			return ErrCorrupt
		}
		if _, err := reader.Discard(int(length)); err != nil {
			_ = f.Close()
			return ErrCorrupt
		}
		offset += length
	}
	if offset >= size {
		if err := f.Close(); err != nil {
			return err
		}
		if err := os.Truncate(s.path, 0); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		_ = f.Close()
		return fmt.Errorf("spool directory: %w", err)
	}
	tmp := s.path + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("spool rewrite: %w", err)
	}
	if _, err := io.Copy(out, reader); err != nil {
		_ = out.Close()
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("spool rewrite: %w", err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("spool sync: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("spool rewrite: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("spool rename: %w", err)
	}
	return nil
}

// Replace rewrites the spool with exactly these records, atomically (temp file
// + rename). The outbox no longer needs it for replay, but the bounded rewrite
// helper remains available for callers that already hold the full list.
func (s *Spool) Replace(records [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(records) == 0 {
		if err := os.Truncate(s.path, 0); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	var buf bytes.Buffer
	for _, payload := range records {
		record, err := s.seal(payload)
		if err != nil {
			return err
		}
		buf.Write(record)
	}
	if int64(buf.Len()) > s.maxBytes {
		return ErrFull
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("spool directory: %w", err)
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("spool rewrite: %w", err)
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("spool rewrite: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("spool sync: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("spool rewrite: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("spool rename: %w", err)
	}
	return nil
}

// RotateKey re-encrypts every queued record from the Spool's current key to a
// key derived from newSecret. It is fail-closed: an empty new secret, a record
// that fails authentication with the old key, a capacity violation or an I/O
// error leaves the existing spool untouched and returns an error. Only after
// every record has been re-encrypted and fsynced does it atomically replace the
// file and make the new key active. A missing or empty spool is a no-op that
// only updates the active key. The old key is never written to disk and no
// secret is logged.
func (s *Spool) RotateKey(newSecret string) error {
	if newSecret == "" {
		return fmt.Errorf("spool: nuova chiave mancante")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	newKey := deriveKey(newSecret)
	f, err := os.Open(s.path)
	if os.IsNotExist(err) {
		s.key = newKey
		return nil
	}
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	size := info.Size()
	if size == 0 {
		if err := f.Close(); err != nil {
			return err
		}
		s.key = newKey
		return nil
	}
	oldAEAD, err := newGCM(s.key)
	if err != nil {
		_ = f.Close()
		return err
	}
	newAEAD, err := newGCM(newKey)
	if err != nil {
		_ = f.Close()
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		_ = f.Close()
		return fmt.Errorf("spool directory: %w", err)
	}
	tmp := s.path + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("spool rewrite: %w", err)
	}
	cleanup := func() {
		_ = out.Close()
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	minRecord := int64(oldAEAD.NonceSize() + oldAEAD.Overhead())
	var offset int64
	var written int64
	var header [recordHeader]byte
	for offset < size {
		if size-offset < recordHeader {
			cleanup()
			return fmt.Errorf("spool rotate: %w", ErrCorrupt)
		}
		if _, err := io.ReadFull(f, header[:]); err != nil {
			cleanup()
			return fmt.Errorf("spool rotate: %w", ErrCorrupt)
		}
		length := int64(binary.BigEndian.Uint32(header[:]))
		offset += recordHeader
		if length < minRecord || offset+length > size {
			cleanup()
			return fmt.Errorf("spool rotate: %w", ErrCorrupt)
		}
		sealed := make([]byte, length)
		if _, err := io.ReadFull(f, sealed); err != nil {
			cleanup()
			return fmt.Errorf("spool rotate: %w", ErrCorrupt)
		}
		plain, err := oldAEAD.Open(nil, sealed[:oldAEAD.NonceSize()], sealed[oldAEAD.NonceSize():], nil)
		if err != nil {
			cleanup()
			return fmt.Errorf("spool rotate: %w", ErrCorrupt)
		}
		record, err := sealWithAEAD(newAEAD, plain)
		if err != nil {
			cleanup()
			return err
		}
		if written+int64(len(record)) > s.maxBytes {
			cleanup()
			return ErrFull
		}
		if _, err := out.Write(record); err != nil {
			cleanup()
			return fmt.Errorf("spool rewrite: %w", err)
		}
		written += int64(len(record))
		offset += length
	}
	if err := out.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("spool sync: %w", err)
	}
	if err := out.Close(); err != nil {
		cleanup()
		return fmt.Errorf("spool rewrite: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("spool rename: %w", err)
	}
	s.key = newKey
	return nil
}

// Clear truncates after all records have been delivered.
func (s *Spool) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return os.Truncate(s.path, 0)
}

// Quarantine moves a corrupt spool aside. It is used when decryption fails so
// an operator can inspect the bytes instead of the agent deleting them.
func (s *Spool) Quarantine() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dest := s.path + ".corrupt"
	_ = os.Remove(dest)
	return os.Rename(s.path, dest)
}
