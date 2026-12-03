package detect

import (
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/model"
)

func TestCorrelatorMatchesThreeTemplates(t *testing.T) {
	now := float64(time.Now().UnixNano()) / 1e9
	tests := []struct {
		name     string
		findings []model.Finding
		wantID   string
	}{
		{
			name: "implant",
			findings: []model.Finding{
				{ID: "f-001-a", Actor: "host-a", TS: now - 20, Tags: []string{"execution"}, Severity: "medium"},
				{ID: "f-001-b", Actor: "host-a", TS: now - 10, Tags: []string{"persistence"}, Severity: "high"},
				{ID: "f-001-c", Actor: "host-a", TS: now - 1, Tags: []string{"command_control"}, Severity: "critical"},
			},
			wantID: "CHAIN-001",
		},
		{
			name: "credential-exfiltration",
			findings: []model.Finding{
				{ID: "f-002-a", Actor: "host-b", TS: now - 20, Tags: []string{"credential_access"}, Severity: "high"},
				{ID: "f-002-b", Actor: "host-b", TS: now - 1, Tags: []string{"command_control"}, Severity: "high"},
			},
			wantID: "CHAIN-002",
		},
		{
			name: "brute-force",
			findings: []model.Finding{
				{ID: "f-003-a", Actor: "host-c", TS: now - 20, Tags: []string{"credential_access"}, Severity: "medium"},
				{ID: "f-003-b", Actor: "host-c", TS: now - 1, Tags: []string{"initial_access"}, Severity: "critical"},
			},
			wantID: "CHAIN-003",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewCorrelator(CorrelatorConfig{Now: func() float64 { return now }})
			incidents := c.Ingest(tt.findings)
			if len(incidents) != 1 {
				t.Fatalf("Ingest returned %d incidents, want 1", len(incidents))
			}
			if incidents[0].TemplateID != tt.wantID {
				t.Fatalf("template_id = %q, want %q", incidents[0].TemplateID, tt.wantID)
			}
			if len(incidents[0].Findings) != len(tt.findings) {
				t.Fatalf("findings = %d, want %d", len(incidents[0].Findings), len(tt.findings))
			}
		})
	}
}

func TestCorrelatorWindowExcludesOldFindings(t *testing.T) {
	now := float64(time.Now().UnixNano()) / 1e9
	c := NewCorrelator(CorrelatorConfig{Now: func() float64 { return now }})
	incidents := c.Ingest([]model.Finding{
		{ID: "old", Actor: "host-a", TS: now - 1201, Tags: []string{"execution"}},
		{ID: "recent-persistence", Actor: "host-a", TS: now - 10, Tags: []string{"persistence"}},
		{ID: "recent-c2", Actor: "host-a", TS: now - 1, Tags: []string{"command_control"}},
	})
	if len(incidents) != 0 {
		t.Fatalf("Ingest returned %d incidents for an out-of-window stage, want 0", len(incidents))
	}
}

func TestCorrelatorEmptyInputProducesNoIncident(t *testing.T) {
	c := NewCorrelator(CorrelatorConfig{})
	if incidents := c.Ingest(nil); len(incidents) != 0 {
		t.Fatalf("Ingest(nil) returned %d incidents, want 0", len(incidents))
	}
}

func TestCorrelatorCatalogHasSixTemplates(t *testing.T) {
	catalog := NewCorrelator(CorrelatorConfig{}).Catalog()
	if len(catalog) != 6 {
		t.Fatalf("Catalog returned %d templates, want 6", len(catalog))
	}
	for i, item := range catalog {
		wantID := "CHAIN-00" + string(rune('1'+i))
		if item["id"] != wantID {
			t.Errorf("catalog[%d].id = %v, want %s", i, item["id"], wantID)
		}
	}
}
