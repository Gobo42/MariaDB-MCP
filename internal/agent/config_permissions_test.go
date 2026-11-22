package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGroupReadableRegistryKeepsSecretsPrivate(t *testing.T) {
	root, file := registryFixture(t)
	for _, directory := range []string{root, filepath.Join(root, "apps.d"), filepath.Join(root, "connections")} {
		if err := os.Chmod(directory, 0750); err != nil {
			t.Fatal(err)
		}
	}
	configs := []string{file, filepath.Join(root, "apps.d/inventory.json"), filepath.Join(root, "connections/inventory.json")}
	for _, path := range configs {
		if err := os.Chmod(path, 0640); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadRegistry(file); err != nil {
		t.Fatalf("group-readable configuration refused: %v", err)
	}
	for _, path := range configs {
		for _, mode := range []os.FileMode{0660, 0650, 0644} {
			os.Chmod(path, mode)
			if _, err := loadRegistry(file); err == nil {
				t.Fatalf("unsafe config mode %o accepted", mode)
			}
		}
		os.Chmod(path, 0640)
	}
	for _, secret := range []string{filepath.Join(root, "oauth.json"), filepath.Join(root, "credentials/inventory.json")} {
		os.Chmod(secret, 0640)
		if _, err := loadRegistry(file); err == nil {
			t.Fatal("group-readable secret accepted")
		}
		os.Chmod(secret, 0600)
	}
	if _, err := loadRegistry(file); err != nil {
		t.Fatal(err)
	}
}

func TestGroupReadableConfigDirectoryPaths(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0750)
	path := filepath.Join(root, "config")
	os.Mkdir(path, 0750)
	old, _ := os.Getwd()
	os.Chdir(root)
	defer os.Chdir(old)
	for _, relative := range []bool{true, false} {
		for _, suffix := range []string{"", "/", "///"} {
			input := "config" + suffix
			if !relative {
				input = path + suffix
			}
			if _, err := configDir(input); err != nil {
				t.Fatalf("config directory %q: %v", input, err)
			}
		}
	}
	for _, mode := range []os.FileMode{0770, 0755} {
		os.Chmod(path, mode)
		if _, err := configDir(path); err == nil {
			t.Fatalf("unsafe directory mode %o accepted", mode)
		}
	}
	os.Chmod(path, 0750)
	if _, err := configDir(filepath.Join(root, "missing") + "///"); err == nil {
		t.Fatal("missing directory accepted")
	}
	if _, err := configDir("/"); err == nil {
		t.Fatal("root accepted")
	}
	os.Symlink(path, filepath.Join(root, "link"))
	if _, err := configDir("link/../config///"); err == nil {
		t.Fatal("symlink traversal accepted")
	}
	secret := filepath.Join(path, "new-secret.json")
	if err := createPrivate(secret, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := createPrivate(secret, nil); err == nil {
		t.Fatal("secret overwrite accepted")
	}
	if _, err := readPrivate(secret, 1024); err != nil {
		t.Fatal(err)
	}
	os.Chmod(secret, 0640)
	if _, err := readPrivate(secret, 1024); err == nil {
		t.Fatal("readPrivate accepted a group-readable secret")
	}
	os.Chmod(secret, 0600)
	if _, err := privateDir(path); err == nil {
		t.Fatal("protected state directory accepts0750")
	}
}
