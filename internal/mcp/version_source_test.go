package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/version"
)

func TestVersionSingleSourceWiresServerAndBridge(t *testing.T) {
	if ServerVersion != version.Version {
		t.Fatalf("ServerVersion %q != version.Version %q", ServerVersion, version.Version)
	}
	var params struct {
		ClientInfo struct {
			Version string `json:"version"`
		} `json:"clientInfo"`
	}
	if err := json.Unmarshal(defaultBridgeInitParams, &params); err != nil {
		t.Fatal(err)
	}
	if params.ClientInfo.Version != version.Version {
		t.Fatalf("bridge clientInfo version %q != %q", params.ClientInfo.Version, version.Version)
	}
	if !strings.Contains(string(defaultBridgeInitParams), version.Version) {
		t.Fatal("bridge init params do not embed the single source version")
	}
}
