package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
)

// MaxArtifactBytes bounds a single uploaded artifact (512 MiB).
const MaxArtifactBytes int64 = 512 << 20

// ErrArtifactTooLarge indicates an upload exceeded MaxArtifactBytes.
var ErrArtifactTooLarge = errors.New("artifact exceeds maximum allowed size")

func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// PutBytes stores raw bytes under content-addressed key.
func (s *Store) PutBytes(ctx context.Context, data []byte, contentType string) (hash string, uri string, err error) {
	sum := sha256.Sum256(data)
	hash = hex.EncodeToString(sum[:])
	key := "objects/" + hash
	_, err = s.Client.PutObject(ctx, s.Bucket, key, bytes.NewReader(data), int64(len(data)), minio.PutObjectOptions{
		ContentType: contentType,
	})
	if err != nil {
		return "", "", err
	}
	uri = fmt.Sprintf("s3://%s/%s", s.Bucket, key)
	return hash, uri, nil
}

// PutStream spools r to a temporary file while incrementally computing SHA-256,
// enforcing maxBytes without buffering the payload in Go heap memory, then uploads to S3.
func (s *Store) PutStream(ctx context.Context, r io.Reader, maxBytes int64, contentType string) (hash string, uri string, size int64, err error) {
	if maxBytes <= 0 {
		maxBytes = MaxArtifactBytes
	}
	tmp, err := os.CreateTemp("", "relando-upload-*.bin")
	if err != nil {
		return "", "", 0, err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, maxBytes+1))
	if err != nil {
		return "", "", 0, err
	}
	if written > maxBytes {
		return "", "", 0, ErrArtifactTooLarge
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return "", "", 0, err
	}

	hash = strings.ToLower(hex.EncodeToString(h.Sum(nil)))
	key := "objects/" + hash
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if _, err := s.Client.PutObject(ctx, s.Bucket, key, tmp, written, minio.PutObjectOptions{
		ContentType: contentType,
	}); err != nil {
		return "", "", 0, err
	}
	uri = fmt.Sprintf("s3://%s/%s", s.Bucket, key)
	return hash, uri, written, nil
}

// Exists checks whether an object with the given sha256 hex digest exists in the bucket.
func (s *Store) Exists(ctx context.Context, hash string) bool {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !validSHA256Hex(hash) || s == nil || s.Client == nil {
		return false
	}
	_, err := s.Client.StatObject(ctx, s.Bucket, "objects/"+hash, minio.StatObjectOptions{})
	return err == nil
}

// OpenStream opens a streaming reader and returns object size for HTTP download.
func (s *Store) OpenStream(ctx context.Context, hash string) (io.ReadCloser, int64, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !validSHA256Hex(hash) {
		return nil, 0, fmt.Errorf("invalid content hash")
	}
	key := "objects/" + hash
	info, err := s.Client.StatObject(ctx, s.Bucket, key, minio.StatObjectOptions{})
	if err != nil {
		return nil, 0, err
	}
	obj, err := s.Client.GetObject(ctx, s.Bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, 0, err
	}
	return obj, info.Size, nil
}

// PresignGetURL returns a short-lived SigV4 presigned GET URL for direct object-store access.
func (s *Store) PresignGetURL(ctx context.Context, hash string, ttl time.Duration) (string, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !validSHA256Hex(hash) {
		return "", fmt.Errorf("invalid content hash")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	key := "objects/" + hash
	if _, err := s.Client.StatObject(ctx, s.Bucket, key, minio.StatObjectOptions{}); err != nil {
		return "", err
	}
	cli := s.PresignClient
	if cli == nil {
		cli = s.Client
	}
	u, err := cli.PresignedGetObject(ctx, s.Bucket, key, ttl, url.Values{})
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

// GetBytes loads an object by content hash (sha256 hex) and verifies its digest.
func (s *Store) GetBytes(ctx context.Context, hash string) ([]byte, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !validSHA256Hex(hash) {
		return nil, fmt.Errorf("invalid content hash")
	}
	key := "objects/" + hash
	obj, err := s.Client.GetObject(ctx, s.Bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	defer obj.Close()
	data, err := io.ReadAll(obj)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != hash {
		return nil, fmt.Errorf("blob hash mismatch: got %s want %s", got, hash)
	}
	return data, nil
}

// Put streams r up to MaxArtifactBytes then stores.
func (s *Store) Put(ctx context.Context, r io.Reader, contentType string) (string, string, error) {
	hash, uri, _, err := s.PutStream(ctx, r, MaxArtifactBytes, contentType)
	return hash, uri, err
}
