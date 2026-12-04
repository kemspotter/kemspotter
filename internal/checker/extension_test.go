package checker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"

	"github.com/kemspotter/kemspotter/internal/version"
)

// The browser extension in extension/ is released with the program, so its
// manifest carries the program's version, asks at install for no more than a
// click on its button gives it and the one checker it asks, and names only
// files that are there.
func TestExtensionManifest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repo, "extension", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		ManifestVersion int               `json:"manifest_version"`
		Version         string            `json:"version"`
		Permissions     []string          `json:"permissions"`
		Optional        []string          `json:"optional_permissions"`
		Hosts           []string          `json:"host_permissions"`
		ContentScripts  []json.RawMessage `json:"content_scripts"`
		Icons           map[string]string `json:"icons"`
		Background      struct {
			ServiceWorker string `json:"service_worker"`
		} `json:"background"`
		Action struct {
			Popup string            `json:"default_popup"`
			Icon  map[string]string `json:"default_icon"`
		} `json:"action"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.ManifestVersion != 3 {
		t.Errorf("manifest_version is %d, want 3", m.ManifestVersion)
	}
	if m.Version != version.Version {
		t.Errorf("the extension says version %q and the program %q", m.Version, version.Version)
	}
	if want := []string{"activeTab", "storage"}; !reflect.DeepEqual(m.Permissions, want) {
		t.Errorf("permissions asked for at install are %v, want %v", m.Permissions, want)
	}
	if want := []string{"tabs"}; !reflect.DeepEqual(m.Optional, want) {
		t.Errorf("permissions the switch asks for are %v, want %v", m.Optional, want)
	}
	if len(m.ContentScripts) != 0 {
		t.Errorf("the extension puts %d scripts into pages", len(m.ContentScripts))
	}
	files := []string{m.Background.ServiceWorker, m.Action.Popup, "shared.js", "popup.js", "popup.css", "README.md"}
	for _, f := range m.Icons {
		files = append(files, f)
	}
	for _, f := range m.Action.Icon {
		files = append(files, f)
	}
	for _, f := range files {
		if f == "" {
			t.Errorf("the manifest leaves a file unnamed")
			continue
		}
		if _, err := os.Stat(filepath.Join(repo, "extension", f)); err != nil {
			t.Errorf("the extension has no %s", f)
		}
	}

	// The extension asks the project's checker until someone gives it
	// another, and may reach that one host from the start and no other.
	shared, err := os.ReadFile(filepath.Join(repo, "extension", "shared.js"))
	if err != nil {
		t.Fatal(err)
	}
	address := regexp.MustCompile(`KS\.DEFAULT_ADDRESS = "(https://[a-z0-9.-]+/)";`).FindSubmatch(shared)
	if address == nil {
		t.Fatal("extension/shared.js gives KS.DEFAULT_ADDRESS no https address of a checker")
	}
	if want := []string{string(address[1]) + "*"}; !reflect.DeepEqual(m.Hosts, want) {
		t.Errorf("host_permissions are %v; want the default checker and nothing else, %v", m.Hosts, want)
	}
}
