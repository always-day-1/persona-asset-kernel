package sidecar

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
)

const (
	maxDocSectionBytes = 4 << 20  // 4 MiB per edited document section
	maxDocTotalBytes   = 16 << 20 // 16 MiB aggregate edited document payload
)

// readVerifiedDocUpdates harvests edited non-protected section files through
// verified file descriptors pinned to secDir, enforcing per-file and aggregate
// size limits and rejecting symlinks, hardlinks, identity swaps, and
// incomplete reads before any document updates are committed.
func readVerifiedDocUpdates(
	secDir string,
	secDirInfo os.FileInfo,
	sections []dockernel.WorkspaceSection,
	maxFileBytes int64,
	maxTotalBytes int64,
) (map[string]string, error) {
	if secDirInfo == nil || !secDirInfo.IsDir() {
		return nil, errors.New("DOC_SECTION_IDENTITY_ERROR: missing baseline sections directory identity")
	}
	dir, err := openPinnedDocDir(secDir)
	if err != nil {
		return nil, fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: open sections dir: %w", err)
	}
	defer dir.Close()

	verifyDir := func() error {
		curDirInfo, serr := dir.Stat()
		if serr != nil || !curDirInfo.IsDir() || !os.SameFile(secDirInfo, curDirInfo) {
			return errors.New("DOC_SECTION_IDENTITY_ERROR: sections directory identity changed")
		}
		pathInfo, lerr := os.Lstat(secDir)
		if lerr != nil || !pathInfo.IsDir() || !os.SameFile(secDirInfo, pathInfo) {
			return errors.New("DOC_SECTION_IDENTITY_ERROR: sections directory path swapped")
		}
		return nil
	}
	if err := verifyDir(); err != nil {
		return nil, err
	}

	docUpdates := make(map[string]string)
	var totalBytes int64
	for _, sec := range sections {
		if sec.Protected {
			continue
		}
		if sec.SectionID == "" || strings.ContainsAny(sec.SectionID, "/\\\x00\r\n") || sec.SectionID == "." || sec.SectionID == ".." {
			return nil, errors.New("DOC_SECTION_IDENTITY_ERROR: invalid section identifier")
		}
		name := sec.SectionID + ".md"
		raw, exists, err := readVerifiedSectionFile(dir, secDir, name, maxFileBytes, maxTotalBytes-totalBytes)
		if err != nil {
			return nil, err
		}
		if err := verifyDir(); err != nil {
			return nil, err
		}
		if !exists {
			continue
		}
		totalBytes += int64(len(raw))
		if totalBytes > maxTotalBytes {
			return nil, errors.New("DOC_SECTION_TOO_LARGE: aggregate document section size exceeded")
		}
		newContent := string(raw)
		if newContent != sec.Content {
			docUpdates[sec.SectionID] = newContent
		}
	}
	return docUpdates, nil
}

func readVerifiedSectionFile(
	dir *os.File,
	secDir string,
	name string,
	maxFileBytes int64,
	remainingTotal int64,
) ([]byte, bool, error) {
	if remainingTotal < 0 {
		return nil, false, errors.New("DOC_SECTION_TOO_LARGE: aggregate document section size exceeded")
	}
	file, err := openSectionFileInDir(dir, secDir, name)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: open %s: %w", name, err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: stat %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: %s is not a regular file", name)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return nil, false, fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: %s must have single link", name)
	}
	if info.Size() < 0 || info.Size() > maxFileBytes {
		return nil, false, fmt.Errorf("DOC_SECTION_TOO_LARGE: %s exceeds per-file limit", name)
	}
	if info.Size() > remainingTotal {
		return nil, false, fmt.Errorf("DOC_SECTION_TOO_LARGE: %s exceeds aggregate document limit", name)
	}

	readCap := maxFileBytes
	if remainingTotal < readCap {
		readCap = remainingTotal
	}
	raw, err := io.ReadAll(io.LimitReader(file, readCap+1))
	if err != nil {
		return nil, false, fmt.Errorf("DOC_SECTION_READ_INCOMPLETE: read %s: %w", name, err)
	}
	if int64(len(raw)) > readCap {
		return nil, false, fmt.Errorf("DOC_SECTION_TOO_LARGE: %s grew past size limit during read", name)
	}

	postInfo, err := file.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: re-stat %s: %w", name, err)
	}
	if !os.SameFile(info, postInfo) || !postInfo.Mode().IsRegular() {
		return nil, false, fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: %s identity changed during read", name)
	}
	if int64(len(raw)) != info.Size() || int64(len(raw)) != postInfo.Size() {
		return nil, false, fmt.Errorf("DOC_SECTION_READ_INCOMPLETE: %s size mismatch (read=%d, stat=%d/%d)", name, len(raw), info.Size(), postInfo.Size())
	}
	if err := verifySectionEntryIdentity(dir, secDir, name, info); err != nil {
		return nil, false, err
	}
	return raw, true, nil
}
