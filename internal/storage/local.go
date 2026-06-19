package storage

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type SavedFile struct {
	OriginalName string
	MimeType     string
	SizeBytes    int64
	StoragePath  string
	Checksum     string
}

type LocalStorage struct {
	Root           string
	MaxUploadBytes int64
}

func NewLocal(root string, maxMB int) *LocalStorage {
	return &LocalStorage{Root: root, MaxUploadBytes: int64(maxMB) * 1024 * 1024}
}

func (s *LocalStorage) Save(fileHeader *multipart.FileHeader, category string) (SavedFile, error) {
	if fileHeader == nil {
		return SavedFile{}, fmt.Errorf("file is required")
	}
	if fileHeader.Size > s.MaxUploadBytes {
		return SavedFile{}, fmt.Errorf("file is too large")
	}
	ext := strings.ToLower(filepath.Ext(fileHeader.Filename))
	originalName := safeOriginalName(fileHeader.Filename, ext)
	if !allowedExt(ext) {
		return SavedFile{}, fmt.Errorf("file extension %s is not allowed", ext)
	}
	src, err := fileHeader.Open()
	if err != nil {
		return SavedFile{}, err
	}
	defer src.Close()

	year := time.Now().Format("2006")
	month := time.Now().Format("01")
	dir := filepath.Join(s.Root, safeSegment(category), year, month)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return SavedFile{}, err
	}
	name := newID() + ext
	path := filepath.Join(dir, name)
	dst, err := os.Create(path)
	if err != nil {
		return SavedFile{}, err
	}
	defer dst.Close()

	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(dst, h), src)
	if err != nil {
		return SavedFile{}, err
	}
	mimeType := fileHeader.Header.Get("Content-Type")
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	return SavedFile{
		OriginalName: originalName,
		MimeType:     mimeType,
		SizeBytes:    written,
		StoragePath:  path,
		Checksum:     hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func safeOriginalName(name string, ext string) string {
	name = strings.TrimSpace(filepath.Base(name))
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '/' || r == '\\' || r == '\r' || r == '\n' {
			return '_'
		}
		return r
	}, name)
	name = strings.Trim(name, " .")
	if name == "" {
		return "file" + ext
	}
	return name
}
func allowedExt(ext string) bool {
	switch ext {
	case ".txt", ".log", ".json", ".yaml", ".yml", ".xml", ".csv", ".zip", ".pdf", ".bin", ".conf", ".cfg":
		return true
	default:
		return false
	}
}

func safeSegment(v string) string {
	v = strings.ToLower(v)
	v = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, v)
	if v == "" {
		return "common"
	}
	return v
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
