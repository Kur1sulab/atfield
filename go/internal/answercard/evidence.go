package answercard

import (
	"sort"

	"github.com/Kur1sulab/atfield/go/internal/model"
)

const evidenceDisplayLimit = 50

// EvidenceSummary counts rows in the card's input window: one per event or
// non-nil finding, regardless of how many hits a finding aggregates.
type EvidenceSummary struct {
	Total       int `json:"total"`
	Displayed   int `json:"displayed"`
	Undisplayed int `json:"undisplayed"`
}

type evidenceRole uint8

const (
	evidenceNone evidenceRole = iota
	evidenceGuardProof
	evidenceTrace
	evidenceBreach
)

type evidenceCandidate struct {
	Evidence
	role evidenceRole
}

func (c evidenceCandidate) displayRow() Evidence {
	row := c.Evidence
	switch c.role {
	case evidenceBreach:
		row.What += "；符合穿透判据"
	case evidenceGuardProof:
		row.What += "；正面校验记录"
	}
	return row
}

func displayEvidence(candidates []evidenceCandidate) []Evidence {
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].At.Before(candidates[j].At) })
	displayed := make([]Evidence, 0, min(len(candidates), evidenceDisplayLimit))
	if len(candidates) <= evidenceDisplayLimit {
		for _, candidate := range candidates {
			displayed = append(displayed, candidate.displayRow())
		}
		return displayed
	}

	// Reserve one row per observed wall. A breached wall's representative
	// must itself meet the breach predicate. Otherwise prefer a trace over a
	// check that cannot establish guarded in the presence of traces. Use the
	// newest row of the chosen role.
	representatives := make(map[model.WallKind]int, len(wallOrder))
	for i := len(candidates) - 1; i >= 0; i-- {
		c := candidates[i]
		if j, ok := representatives[c.Wall]; !ok || c.role > candidates[j].role {
			representatives[c.Wall] = i
		}
	}
	keep := make([]bool, len(candidates))
	for _, i := range representatives {
		keep[i] = true
	}
	remaining := evidenceDisplayLimit - len(representatives)
	for i := len(candidates) - 1; i >= 0 && remaining > 0; i-- {
		if !keep[i] && candidates[i].role == evidenceBreach {
			keep[i] = true
			remaining--
		}
	}
	for i := len(candidates) - 1; i >= 0 && remaining > 0; i-- {
		if !keep[i] {
			keep[i] = true
			remaining--
		}
	}
	// Priority changes membership, not the order readers see.
	for i, candidate := range candidates {
		if keep[i] {
			displayed = append(displayed, candidate.displayRow())
		}
	}
	return displayed
}
