package soloid

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func writeSettings(t *testing.T, path string, c Config) {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func keyless(c Config) Config {
	c.Secret, c.SigningKey, c.PreviousKeys = "", nil, nil
	return c
}

func TestPersistentIdentity(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "generate"
		if legacy {
			name = "import"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path, dataDir := filepath.Join(dir, "config.json"), filepath.Join(dir, "data")
			c := configCopy(t, fixture(t))
			var before *Runtime
			if legacy {
				old, err := newKeyState()
				if err != nil {
					t.Fatal(err)
				}
				key, err := parseKey(old.SigningKey, true)
				if err != nil {
					t.Fatal(err)
				}
				pub, _ := json.Marshal(key.Public())
				c.PreviousKeys = []json.RawMessage{pub}
				before = prepared(t, c)
			} else {
				c = keyless(c)
			}
			writeSettings(t, path, c)
			if err := os.Chmod(path, 0400); err != nil {
				t.Fatal(err)
			}
			original, _ := os.ReadFile(path)
			if r, err := LoadConfig(path, dataDir, CheckOnly); err != nil || r != nil {
				t.Fatalf("check before initialization: %v", err)
			}
			if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
				t.Fatal("check wrote state")
			}
			// In migration mode these credentials exist before any state file does.
			var b *browser
			var tokens map[string]any
			var jwks []byte
			if legacy {
				b = newBrowser(t, NewProvider(before, nil))
				tokens = b.tokens("public", nil)
				jwks = b.request("GET", "/jwks.json", nil).Body.Bytes()
			}
			r, err := LoadConfig(path, dataDir, InitializeKeys)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
				t.Fatal("initialization modified read-only config")
			}
			if !legacy {
				b = newBrowser(t, NewProvider(r, nil))
				tokens = b.tokens("public", nil)
				jwks = b.request("GET", "/jwks.json", nil).Body.Bytes()
			} else {
				// Legacy config has no ML-DSA key, so import creates one and access
				// tokens issued before the upgrade stop working.
				b.p = NewProvider(r, nil)
				status(t, b.request("GET", "/userinfo", nil, "Authorization", "Bearer "+tokens["access_token"].(string)), 401)
				tokens["access_token"] = newBrowser(t, b.p).tokens("public", nil)["access_token"]
			}
			statePath := filepath.Join(dataDir, "keys.json")
			persisted, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}
			for path, mode := range map[string]os.FileMode{dataDir: 0700, statePath: 0600} {
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm() != mode {
					t.Fatalf("incorrect permissions on %s: %v", path, err)
				}
			}
			// Remove the legacy input after import. Restarts must use only state.
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			writeSettings(t, path, keyless(c))
			if err := os.Chmod(dataDir, 0500); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(dataDir, 0700)
			if err := os.Chmod(statePath, 0400); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []ConfigMode{InitializeKeys, RequireKeys, CheckOnly} {
				next, err := LoadConfig(path, dataDir, mode)
				if err != nil {
					t.Fatal(err)
				}
				b.p = NewProvider(next, nil)
				if got := b.request("GET", "/jwks.json", nil).Body.Bytes(); !bytes.Equal(got, jwks) {
					t.Fatal("public keys changed across migration/restart")
				}
				status(t, b.request("GET", "/userinfo", nil, "Authorization", "Bearer "+tokens["access_token"].(string)), 200)
				a := authParams("public")
				a.Set("prompt", "none")
				if location(t, b.start(a)).Get("code") == "" {
					t.Fatal("signed session did not survive migration/restart")
				}
				token, err := jwt.ParseSigned(tokens["id_token"].(string), []jose.SignatureAlgorithm{jose.RS256})
				if err != nil {
					t.Fatal(err)
				}
				var claims jwt.Claims
				if err := token.Claims(next.JWKS.Keys[0].Key, &claims); err != nil || claims.Subject != "user-one" {
					t.Fatalf("old ID token no longer verifies: %v", err)
				}
			}
			got, _ := os.ReadFile(statePath)
			if !bytes.Equal(got, persisted) {
				t.Fatal("state was rewritten")
			}
			writeSettings(t, path, c)
			if _, err := LoadConfig(path, dataDir, RequireKeys); err != nil {
				t.Fatal("matching legacy config rejected", err)
			}
		})
	}
}

func TestKeyStateFailsClosed(t *testing.T) {
	base := configCopy(t, fixture(t))
	other, err := newKeyState()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"corrupt", "unreadable", "symlink", "dangling symlink", "directory", "permissions", "directory permissions", "directory symlink", "directory symlink trailing slash", "version", "invalid keys", "unknown field", "trailing JSON", "oversized", "cookie conflict", "signing conflict", "retained conflict"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path, dataDir := filepath.Join(dir, "config.json"), filepath.Join(dir, "data")
			writeSettings(t, path, base)
			if _, err := LoadConfig(path, dataDir, InitializeKeys); err != nil {
				t.Fatal(err)
			}
			statePath := filepath.Join(dataDir, "keys.json")
			original, _ := os.ReadFile(statePath)
			switch name {
			case "corrupt":
				os.WriteFile(statePath, []byte("{"), 0600)
			case "unreadable":
				if os.Geteuid() == 0 {
					t.Skip("root bypasses file read permissions")
				}
				os.Chmod(statePath, 0000)
			case "symlink", "dangling symlink":
				os.Rename(statePath, filepath.Join(dir, "saved.json"))
				target := filepath.Join(dir, "saved.json")
				if name == "dangling symlink" {
					target += ".absent"
				}
				os.Symlink(target, statePath)
			case "directory":
				os.Remove(statePath)
				os.Mkdir(statePath, 0700)
			case "permissions":
				os.Chmod(statePath, 0644)
			case "directory permissions":
				os.Chmod(dataDir, 0755)
			case "directory symlink", "directory symlink trailing slash":
				os.Rename(dataDir, dataDir+"-real")
				os.Symlink(dataDir+"-real", dataDir)
				if name == "directory symlink trailing slash" {
					dataDir += string(os.PathSeparator)
				}
			case "version":
				os.WriteFile(statePath, bytes.Replace(original, []byte(`"version": 2`), []byte(`"version": 3`), 1), 0600)
			case "invalid keys":
				os.WriteFile(statePath, []byte(`{"version":1}`), 0600)
			case "unknown field":
				os.WriteFile(statePath, append([]byte(`{"unexpected":true,`), original[1:]...), 0600)
			case "trailing JSON":
				os.WriteFile(statePath, append(original, []byte(` {}`)...), 0600)
			case "oversized":
				os.WriteFile(statePath, []byte(strings.Repeat(" ", 1<<20+1)), 0600)
			case "cookie conflict", "signing conflict", "retained conflict":
				c := base
				switch name {
				case "cookie conflict":
					c.Secret = randomToken()
				case "signing conflict":
					c.SigningKey = other.SigningKey
				case "retained conflict":
					key, err := parseKey(other.SigningKey, true)
					if err != nil {
						t.Fatal(err)
					}
					pub, _ := json.Marshal(key.Public())
					c.PreviousKeys = []json.RawMessage{pub}
				}
				writeSettings(t, path, c)
			}
			before, _ := os.ReadFile(statePath)
			for _, mode := range []ConfigMode{InitializeKeys, RequireKeys, CheckOnly} {
				if _, err := LoadConfig(path, dataDir, mode); err == nil {
					t.Fatalf("mode %d accepted unsafe state", mode)
				}
			}
			after, _ := os.ReadFile(statePath)
			if !bytes.Equal(before, after) {
				t.Fatal("unsafe state was replaced")
			}
		})
	}
}

func TestMissingStateAndInvalidConfigNeverWrite(t *testing.T) {
	base := keyless(configCopy(t, fixture(t)))
	for _, existingDir := range []bool{false, true} {
		dir := t.TempDir()
		path, dataDir := filepath.Join(dir, "config.json"), filepath.Join(dir, "data")
		if existingDir {
			if err := os.Mkdir(dataDir, 0700); err != nil {
				t.Fatal(err)
			}
		}
		writeSettings(t, path, base)
		if _, err := LoadConfig(path, dataDir, RequireKeys); err == nil {
			t.Fatal("reload accepted missing state")
		}
		if _, err := LoadConfig(path, dataDir, CheckOnly); err != nil {
			t.Fatal(err)
		}
		invalid := base
		invalid.Issuer = "http://unsafe.example"
		writeSettings(t, path, invalid)
		if _, err := LoadConfig(path, dataDir, InitializeKeys); err == nil {
			t.Fatal("invalid settings accepted")
		}
		invalid = base
		invalid.Secret = "incomplete legacy keys"
		writeSettings(t, path, invalid)
		if _, err := LoadConfig(path, dataDir, InitializeKeys); err == nil {
			t.Fatal("incomplete legacy keys accepted")
		}
		entries, err := os.ReadDir(dataDir)
		if existingDir && (err != nil || len(entries) != 0) || !existingDir && !os.IsNotExist(err) {
			t.Fatal("validation wrote to data directory")
		}
	}
}

func TestCompetingKeyInitializers(t *testing.T) {
	dir := t.TempDir()
	path, dataDir := filepath.Join(dir, "config.json"), filepath.Join(dir, "data")
	writeSettings(t, path, keyless(configCopy(t, fixture(t))))
	var wg sync.WaitGroup
	runtimes := make([]*Runtime, 4)
	errors := make([]error, len(runtimes))
	start := make(chan struct{})
	for i := range runtimes {
		wg.Go(func() {
			<-start
			runtimes[i], errors[i] = LoadConfig(path, dataDir, InitializeKeys)
		})
	}
	close(start)
	wg.Wait()
	for i, r := range runtimes {
		if errors[i] != nil {
			t.Fatal(errors[i])
		}
		if r.Config.Secret != runtimes[0].Config.Secret || r.key.KeyID != runtimes[0].key.KeyID {
			t.Fatal("competing initializers returned different identities")
		}
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected only keys.json and lock: %v %v", entries, err)
	}
}

func TestVersionOneStateUpgrade(t *testing.T) {
	dir := t.TempDir()
	path, dataDir := filepath.Join(dir, "config.json"), filepath.Join(dir, "data")
	c := configCopy(t, fixture(t))
	writeSettings(t, path, keyless(c))
	v1 := keyState{Version: 1, Secret: c.Secret, SigningKey: c.SigningKey, PreviousKeys: []json.RawMessage{}}
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dataDir, "keys.json")
	data, _ := json.MarshalIndent(v1, "", "  ")
	if err := os.WriteFile(statePath, data, 0600); err != nil {
		t.Fatal(err)
	}
	// A session and ID token from before the upgrade must survive it.
	before := newBrowser(t, NewProvider(fixture(t), nil))
	tokens := before.tokens("public", nil)

	if _, err := LoadConfig(path, dataDir, RequireKeys); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("reload accepted version 1 state: %v", err)
	}
	if r, err := LoadConfig(path, dataDir, CheckOnly); err != nil || r == nil {
		t.Fatalf("check rejected version 1 state: %v", err)
	}
	if got, _ := os.ReadFile(statePath); !bytes.Equal(got, data) {
		t.Fatal("reload or check rewrote version 1 state")
	}
	r, err := LoadConfig(path, dataDir, InitializeKeys)
	if err != nil {
		t.Fatal(err)
	}
	upgraded, err := readKeyState(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if upgraded.Version != 2 || upgraded.Secret != v1.Secret || r.key.KeyID != fixture(t).key.KeyID || len(upgraded.PreviousKeys) != 0 || r.mldsaKey.KeyID == "" || r.mldsaKey.KeyID == fixture(t).mldsaKey.KeyID {
		t.Fatal("upgrade did not keep existing keys and add a new ML-DSA key")
	}
	if entries, err := os.ReadDir(dataDir); err != nil || len(entries) != 2 {
		t.Fatalf("expected only keys.json and lock: %v %v", entries, err)
	}
	b := newBrowser(t, NewProvider(r, nil))
	b.cookies = before.cookies
	a := authParams("public")
	a.Set("prompt", "none")
	if location(t, b.start(a)).Get("code") == "" {
		t.Fatal("upgrade invalidated sessions")
	}
	if logoutClient(r, tokens["id_token"].(string)) != "public" {
		t.Fatal("upgrade invalidated ID tokens")
	}
	status(t, b.request("GET", "/userinfo", nil, "Authorization", "Bearer "+b.tokens("public", nil)["access_token"].(string)), 200)
	// Later starts reuse the upgraded state.
	persisted, _ := os.ReadFile(statePath)
	again, err := LoadConfig(path, dataDir, InitializeKeys)
	if err != nil || again.mldsaKey.KeyID != r.mldsaKey.KeyID {
		t.Fatal("restart changed the ML-DSA key", err)
	}
	if got, _ := os.ReadFile(statePath); !bytes.Equal(got, persisted) {
		t.Fatal("restart rewrote upgraded state")
	}
}

func TestLegacyKeysWithMLDSAClient(t *testing.T) {
	dir := t.TempDir()
	path, dataDir := filepath.Join(dir, "config.json"), filepath.Join(dir, "data")
	c := configCopy(t, fixture(t))
	c.Clients[2].IDTokenAlg = "ML-DSA-44"
	writeSettings(t, path, c) // Legacy RSA keys and secret remain in config.
	for _, mode := range []ConfigMode{InitializeKeys, RequireKeys, CheckOnly} {
		r, err := LoadConfig(path, dataDir, mode)
		if err != nil {
			t.Fatalf("mode %d rejected matching legacy keys: %v", mode, err)
		}
		if len(r.JWKS.Keys) != 2 || r.JWKS.Keys[0].KeyID != fixture(t).key.KeyID || r.JWKS.Keys[1].KeyID != r.mldsaKey.KeyID {
			t.Fatal("JWKS does not hold the imported RSA key and the new ML-DSA key")
		}
	}
}
