package observe

import (
	"bytes"
	"encoding/json"
)

// ReportRecord accepts only the exact encoding the recorder writes. A
// duplicate JSON field must not carry data hidden by a last-value decoder.
func ReportRecord(raw []byte) (Step, bool) {
	step, ok := Read(raw)
	if !ok {
		return Step{}, false
	}
	var record export
	if json.Unmarshal(raw, &record) != nil {
		return Step{}, false
	}
	canonical, err := json.Marshal(record)
	return step, err == nil && bytes.Equal(canonical, raw)
}
