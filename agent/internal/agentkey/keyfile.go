// Package agentkey loads and persists the Agent's per-host machine credential.
package agentkey

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Key is the on-disk host credential document. It contains a secret and must
// never be logged or uploaded.
type Key struct {
	KeyID     string    `json:"keyId,omitempty"`
	Token     string    `json:"token"`
	HostID    string    `json:"hostId,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// Load reads a key file. A missing file returns os.ErrNotExist.
func Load(path string) (Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	var k Key
	if err := json.Unmarshal(raw, &k); err != nil {
		return Key{}, fmt.Errorf("agent key file: %w", err)
	}
	if k.Token == "" {
		return Key{}, errors.New("agent key file: token is required")
	}
	if k.CreatedAt.IsZero() {
		if info, statErr := os.Stat(path); statErr == nil {
			k.CreatedAt = info.ModTime().UTC()
		} else {
			k.CreatedAt = time.Now().UTC()
		}
	}
	return k, nil
}

// Save writes the key atomically with restrictive permissions where supported.
func Save(path string, k Key) error {
	if k.Token == "" {
		return errors.New("agent key file: token is required")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".agent-key-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return nil
}

// Age returns how long ago the credential was created.
func (k Key) Age(now time.Time) time.Duration {
	if k.CreatedAt.IsZero() {
		return 0
	}
	return now.Sub(k.CreatedAt)
}
