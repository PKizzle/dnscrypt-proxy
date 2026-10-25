package main

import (
	"net/http/httptest"
	"testing"
)

// A GET request must not be able to inject queries into the metrics.
func TestRootTestParameterAddsNoQuery(t *testing.T) {
	ui := NewMonitoringUI(&Proxy{monitoringUI: MonitoringUIConfig{Enabled: true}})
	if ui == nil {
		t.Fatal("Failed to create monitoring UI")
	}

	ui.handleRoot(httptest.NewRecorder(), httptest.NewRequest("GET", "/?test=1", nil))

	if got := ui.metricsCollector.GetMetrics()["total_queries"]; got != uint64(0) {
		t.Errorf("Expected total_queries to be 0, got %v", got)
	}
}
