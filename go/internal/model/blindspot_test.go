package model

import (
	"encoding/json"
	"testing"
)

func TestBlindspotSerializesAsFirstClassObject(t *testing.T) {
	blindspot := Blindspot{
		Type:   BlindspotPermissionInsufficient,
		Reason: "认证日志读取需要更高权限",
		Wall:   WallCredentials,
	}
	raw, err := json.Marshal(blindspot)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if got["type"] != string(BlindspotPermissionInsufficient) {
		t.Fatalf("type=%v", got["type"])
	}
	if got["reason"] != blindspot.Reason {
		t.Fatalf("reason=%v", got["reason"])
	}
	if got["wall"] != string(WallCredentials) {
		t.Fatalf("wall=%v", got["wall"])
	}
}

func TestBlindspotTypesAreDistinctAndComplete(t *testing.T) {
	types := []BlindspotType{
		BlindspotObservationIncomplete,
		BlindspotPermissionInsufficient,
		BlindspotCollectionUncovered,
	}
	seen := map[BlindspotType]bool{}
	for _, typ := range types {
		if typ == "" || seen[typ] {
			t.Fatalf("盲区类型不完整或重复: %q", typ)
		}
		seen[typ] = true
	}
}
