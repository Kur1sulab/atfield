package model

// WallKind identifies the boundary that an observation can support.
type WallKind string

const (
	WallProcess     WallKind = "process"
	WallFile        WallKind = "file"
	WallNetwork     WallKind = "network"
	WallCredentials WallKind = "credentials"
	WallSignal      WallKind = "signal"
)

// WallState is the independent state of one evidence boundary.
// The values are intentionally distinct: silent is not guarded.
type WallState string

const (
	WallStateGuarded  WallState = "guarded"
	WallStateVolatile WallState = "volatile"
	WallStateBreached WallState = "breached"
	WallStateSilent   WallState = "silent"
)

// BlindspotType classifies a gap without conflating missing evidence with safety.
type BlindspotType string

const (
	BlindspotObservationIncomplete  BlindspotType = "observation_incomplete"
	BlindspotPermissionInsufficient BlindspotType = "permission_insufficient"
	BlindspotCollectionUncovered    BlindspotType = "collection_uncovered"

	// Descriptive aliases keep the public model discoverable for callers that
	// prefer the explicit Type suffix.
	BlindspotTypeObservationIncomplete  = BlindspotObservationIncomplete
	BlindspotTypePermissionInsufficient = BlindspotPermissionInsufficient
	BlindspotTypeCollectionUncovered    = BlindspotCollectionUncovered
)

// Blindspot is a coverage gap on a specific wall. Reason is a safe, human-readable explanation.
type Blindspot struct {
	Type   BlindspotType `json:"type"`
	Reason string        `json:"reason"`
	Wall   WallKind      `json:"wall"`
}
