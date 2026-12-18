package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestShippedBaselineAdmissionOff(t *testing.T) {
	base, err := loadBaseline("../../../deploy/openshell/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	if base.RequireApprovedImage {
		t.Fatal("shipped baseline must leave image admission off")
	}
}

func TestLoadBaselineDefaultAdmissionOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	base, err := loadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if base.RequireApprovedImage {
		t.Fatal("omitted image admission setting must default off")
	}
}

func TestShippedBaselineMirrorsAliases(t *testing.T) {
	base, err := loadBaseline("../../../deploy/openshell/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{
		"pythonhosted.org", "repo.anaconda.com", "conda.anaconda.org",
		"download.pytorch.org", "ghcr.io", "registry-1.docker.io", "objects.githubusercontent.com",
	} {
		t.Run(alias, func(t *testing.T) {
			for _, host := range base.MirroredHosts {
				if host == alias {
					return
				}
			}
			t.Fatalf("shipped baseline missing mirrored alias %q", alias)
		})
	}
}

func TestBaselineCopiesIdentical(t *testing.T) {
	openshell, err := os.ReadFile("../../../deploy/openshell/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	helm, err := os.ReadFile("../../../deploy/helm/rl-openshell/files/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(openshell, helm) {
		t.Fatal("shipped baseline copies differ")
	}
}
