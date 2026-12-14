package llm

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const TraceFileEnv = "ASSET_KERNEL_LLM_TRACE_FILE"

var (
	ErrTraceRequired   = errors.New("AUDIT_TRACE_REQUIRED")
	ErrWitnessRequired = errors.New("AUDIT_WITNESS_REQUIRED")
	ErrTraceWrite      = errors.New("AUDIT_TRACE_WRITE_FAILED")
)

func newAuditID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("AUDIT_ID_FAILED: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

func AuditFailureCode(err error) string {
	for _, failure := range []error{ErrTraceRequired, ErrWitnessRequired, ErrTraceWrite} {
		if errors.Is(err, failure) {
			return failure.Error()
		}
	}
	return ""
}

func CheckAudit() error {
	path := strings.TrimSpace(os.Getenv(TraceFileEnv))
	if path == "" {
		return ErrTraceRequired
	}
	if WitnessDir() == "" {
		return ErrWitnessRequired
	}
	if err := ensurePrivateDir(WitnessDir()); err != nil {
		return fmt.Errorf("AUDIT_WITNESS_WRITE_FAILED: %w", err)
	}
	return appendTrace(path, nil)
}

func openPrivate(path string, flags int) (*os.File, error) {
	file, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || (flags != os.O_RDONLY && stat.Nlink != 1) || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		_ = file.Close()
		return nil, errors.New("audit files must be private regular files with mode 0600")
	}
	return file, nil
}

func readPrivate(path string) ([]byte, error) {
	file, err := openPrivate(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(file)
	return data, errors.Join(err, file.Close())
}

func syncDirectory(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(handle.Sync(), handle.Close())
}

func lockTrace(path string) (*os.File, error) {
	lock, err := openPrivate(path+".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return lock, nil
}

func appendTrace(path string, line []byte) error {
	lock, err := lockTrace(path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTraceWrite, err)
	}
	defer lock.Close()
	return appendTraceLocked(path, line)
}

// appendTraceLocked appends one complete line; the caller holds the trace lock.
func appendTraceLocked(path string, line []byte) error {
	file, err := openPrivate(path, os.O_CREATE|os.O_RDWR|os.O_APPEND)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTraceWrite, err)
	}
	info, err := file.Stat()
	if err == nil && info.Size() > 0 {
		var tail [1]byte
		if _, err = file.ReadAt(tail[:], info.Size()-1); err == nil && tail[0] != '\n' {
			err = errors.New("incomplete trace line")
		}
	}
	if err == nil && len(line) != 0 {
		_, err = file.Write(line)
	}
	if err = errors.Join(err, file.Sync(), file.Close(), syncDirectory(filepath.Dir(path))); err != nil {
		return fmt.Errorf("%w: %w", ErrTraceWrite, err)
	}
	return nil
}
