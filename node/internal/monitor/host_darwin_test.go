package monitor

import "testing"

func TestPowerParsing(t *testing.T) {
	if v, ok := power("Now drawing from 'Battery Power'\n"); !v || !ok {
		t.Fatal("battery state")
	}
	if v, ok := power("Now drawing from 'AC Power'\n"); v || !ok {
		t.Fatal("AC state")
	}
	if _, ok := power("unknown"); ok {
		t.Fatal("accepted unknown power source")
	}
}
