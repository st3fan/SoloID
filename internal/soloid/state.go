package soloid

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/sys/unix"
)

type ConfigMode int

const (
	RequireKeys    ConfigMode = iota // Reload: missing state is an error, never regenerate it.
	InitializeKeys                   // Startup: create or import keys only if absent.
	CheckOnly                        // Validate without writes; absent state is allowed.
)

type keyState struct {
	Version      int               `json:"version"`
	Secret       string            `json:"secret"`
	SigningKey   json.RawMessage   `json:"signing_key"`
	PreviousKeys []json.RawMessage `json:"previous_public_keys"`
}

func newKeyState() (keyState, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return keyState{}, err
	}
	raw, err := json.Marshal(jose.JSONWebKey{Key: key})
	return keyState{Version: 1, Secret: randomToken(), SigningKey: raw, PreviousKeys: []json.RawMessage{}}, err
}

func hasLegacyKeys(c Config) bool {
	return c.Secret != "" || len(c.SigningKey) != 0 || len(c.PreviousKeys) != 0
}

// LoadConfig validates settings before touching state. CheckOnly may return a nil
// runtime when keys have not been initialized; it must never be used to serve HTTP.
func LoadConfig(path, dataDir string, mode ConfigMode) (*Runtime, error) {
	dataDir = filepath.Clean(dataDir)
	r, err := readSettings(path)
	if err != nil {
		return nil, err
	}
	if hasLegacyKeys(r.Config) {
		if err := r.prepareKeys(); err != nil {
			return nil, fmt.Errorf("legacy config keys: %w", err)
		}
	}
	state, err := readKeyState(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		switch mode {
		case CheckOnly:
			return nil, nil
		case InitializeKeys:
			state, err = initializeKeyState(dataDir, r)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("key state: %w", err)
	}
	return state.install(r)
}

// Existing config keys are migration input, not a second source of truth. Refuse
// a conflict rather than silently rotating keys or ignoring an operator's edit.
func (s keyState) install(r *Runtime) (*Runtime, error) {
	if s.Version != 1 {
		return nil, errors.New("unsupported key state version")
	}
	next := *r
	next.Config.Secret = s.Secret
	next.Config.SigningKey = s.SigningKey
	next.Config.PreviousKeys = s.PreviousKeys
	if err := next.prepareKeys(); err != nil {
		return nil, fmt.Errorf("invalid persisted keys: %w", err)
	}
	if hasLegacyKeys(r.Config) {
		match := r.Config.Secret == s.Secret && r.key.KeyID == next.key.KeyID && len(r.JWKS.Keys) == len(next.JWKS.Keys)
		for _, key := range r.JWKS.Keys {
			match = match && slices.ContainsFunc(next.JWKS.Keys, func(k jose.JSONWebKey) bool { return k.KeyID == key.KeyID })
		}
		if !match {
			return nil, errors.New("config keys differ from persisted keys; restore the matching state or remove legacy config key fields to use persisted keys")
		}
	}
	return &next, nil
}

func checkStateDirectory(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("data directory must be a real directory accessible only by its owner (0700)")
	}
	return nil
}

func readKeyState(dir string) (keyState, error) {
	var state keyState
	if err := checkStateDirectory(dir); err != nil {
		return state, err
	}
	path := filepath.Join(dir, "keys.json")
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return state, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return state, errors.New("keys.json must be a regular owner-only file (0600), not a symlink")
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil {
		// Do not mistake a file disappearing during a read for first startup.
		return state, errors.New("cannot read existing keys.json")
	}
	if len(data) > 1<<20 {
		return state, errors.New("keys.json exceeds 1 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&state) != nil || d.Decode(new(any)) != io.EOF {
		return state, errors.New("invalid keys.json; restore it from backup, do not delete it")
	}
	return state, nil
}

func initializeKeyState(dir string, r *Runtime) (keyState, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return keyState{}, err
	}
	if err := checkStateDirectory(dir); err != nil {
		return keyState{}, err
	}
	// The private directory prevents other users replacing the lock. flock is
	// released by the OS on a crash; initialization never leaves a stale lock.
	fd, err := unix.Open(filepath.Join(dir, ".keys.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return keyState{}, err
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		return keyState{}, err
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	// A concurrent initializer may have completed while we waited.
	state, err := readKeyState(dir)
	if !errors.Is(err, os.ErrNotExist) {
		return state, err
	}
	if hasLegacyKeys(r.Config) {
		state = keyState{1, r.Config.Secret, r.Config.SigningKey, r.Config.PreviousKeys}
	} else {
		state, err = newKeyState()
		if err != nil {
			return keyState{}, err
		}
	}
	file, err := os.CreateTemp(dir, ".keys-*.tmp")
	if err != nil {
		return keyState{}, err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(state); err != nil {
		return keyState{}, err
	}
	if err := file.Sync(); err != nil {
		return keyState{}, err
	}
	if err := file.Close(); err != nil {
		return keyState{}, err
	}
	// Link publishes a complete file atomically, and cannot overwrite any file
	// that appeared in the meantime (unlike rename).
	if err := os.Link(file.Name(), filepath.Join(dir, "keys.json")); err != nil {
		return keyState{}, err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return keyState{}, err
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return keyState{}, err
	}
	return state, nil
}
