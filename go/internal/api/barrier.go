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
	writeJSON(w, http.StatusOK, map[string]any{
		"barriers":     barriers,
		"blindspots":   card.Blindspots,
		"generated_at": card.GeneratedAt,
	})
}
