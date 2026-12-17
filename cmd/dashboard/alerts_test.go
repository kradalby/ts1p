package main

import (
	"encoding/json"
	"testing"

	"github.com/kradalby/kra/promrules"
	"github.com/stretchr/testify/require"
)

func TestAlertsQueryExportedMetrics(t *testing.T) {
	declared := promrules.Declared(t, "../..", "ts1p_", "../../cmd/dashboard")
	declared["process_start_time_seconds"] = true // client_golang's process collector

	promrules.Check(t, declared, alertRules)
}

func TestAlertsWatchChartedMetrics(t *testing.T) {
	d, err := buildDashboard()
	require.NoError(t, err)

	b, err := json.Marshal(d)
	require.NoError(t, err)

	var m struct {
		Panels []struct {
			Targets []struct{ Expr string } `json:"targets"`
			Panels  []struct {
				Targets []struct{ Expr string } `json:"targets"`
			} `json:"panels"`
		} `json:"panels"`
	}
	require.NoError(t, json.Unmarshal(b, &m))

	// Rose's restart arm reads the process start time, which no panel needs.
	exprs := []string{"process_start_time_seconds"}

	for _, p := range m.Panels {
		for _, target := range p.Targets {
			exprs = append(exprs, target.Expr)
		}

		for _, inner := range p.Panels {
			for _, target := range inner.Targets {
				exprs = append(exprs, target.Expr)
			}
		}
	}

	promrules.Charted(t, exprs, alertRules)
}
