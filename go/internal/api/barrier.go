package api

import (
	"net/http"

	"github.com/Kur1sulab/atfield/go/internal/answercard"
)

// handleBarrier exposes the five independent wall states for the first screen.
// It deliberately has no score, grade, health aggregate, or model judgement.
func (s *Server) handleBarrier(w http.ResponseWriter, r *http.Request) {
	if s.guard(w, r, "read") == nil {
		return
	}

	meta := s.cfg.Store.Meta()
	collectors := make([]answercard.CollectorObservation, 0)
	if s.cfg.Collectors != nil {
		for _, info := range s.cfg.Collectors.CollectorInfo() {
			stat := meta.Collectors[info.Name]
			collectors = append(collectors, answercard.CollectorObservation{
				Name:      info.Name,
				Mode:      info.Mode,
				Interval:  info.Interval,
				Probed:    info.Probed,
				Available: info.Available,
				Runs:      stat.Runs,
				Errors:    stat.Errors,
				Reason:    info.Reason,
			})
		}
	}

	card := answercard.Build(answercard.Input{
		Host:        s.cfg.Host,
		Platform:    platformName(),
		GeneratedAt: s.cfg.Now(),
		Collectors:  collectors,
		Events:      s.cfg.Store.SnapshotEvents(500, "", "", ""),
		Findings:    s.cfg.Store.SnapshotFindings(500, ""),
	})

	barriers := make([]map[string]any, 0, len(card.Walls))
	for _, wall := range card.Walls {
		barriers = append(barriers, map[string]any{
			"key":   string(wall.Kind),
			"cn":    answercard.WallLabel(wall.Kind),
			"state": string(wall.State),
			"desc":  wall.Reason,
		})
	}
	// Keep the legacy barriers projection for the existing map while exposing
	// the complete Card at the same endpoint. The UI and CLI now read the same
	// conclusion, evidence, blindspots, and next-step receipt.
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"inquiry_id":       card.InquiryID,
		"host":             card.Host,
		"platform":         card.Platform,
		"generated_at":     card.GeneratedAt,
		"conclusion":       card.Conclusion,
		"sentence":         card.Sentence,
		"walls":            card.Walls,
		"evidence":         card.Evidence,
		"evidence_summary": card.EvidenceSummary,
		"next_steps":       card.NextSteps,
		"barriers":         barriers,
		"blindspots":       card.Blindspots,
	})
}
