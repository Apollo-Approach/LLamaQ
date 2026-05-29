package exit

import (
	"testing"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

func TestStreamInspector_InspectText(t *testing.T) {
	inspector := NewStreamInspector(200, false)

	// Fragment 1 - Score shouldn't exceed 70
	v1 := inspector.InspectText("bash -i ")
	if v1 != nil {
		t.Fatalf("Expected nil verdict on partial payload, got: %v", v1.Detail)
	}

	// Fragment 2 - Combines to score 80
	v2 := inspector.InspectText(">& /dev/tcp")
	if v2 == nil || v2.Action != types.ActionBlock {
		t.Fatalf("Expected BLOCK absolute match across token fragmented stream")
	}

	// Reset should wipe memory
	inspector.Reset()
	v3 := inspector.InspectText(">& /dev/tcp")
	if v3 != nil {
		t.Fatalf("Expected memory wipe, instead got match: %v", v3.Detail)
	}
}

func FuzzStreamInspector(f *testing.F) {
	f.Add("bash -i")
	f.Add(">& /dev/tcp")
	f.Add("\x00\xffab\ncd")
	
	// 100KB payload test simulating excessive payload streams
	padding := make([]byte, 100*1024)
	for i := range padding { padding[i] = 'A' }
	f.Add(string(padding))

	f.Fuzz(func(t *testing.T, data string) {
		inspector := NewStreamInspector(200, false)
		
		// The inspector must not panic on arbitrary UTF-8, random bytes, or massively scaled data segments.
		_ = inspector.InspectText(data)
		inspector.Reset()
	})
}
