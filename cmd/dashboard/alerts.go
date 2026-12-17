package main

import (
	"io"
	"time"

	"github.com/kradalby/kra/promrules"
)

var opAuthFailed = `ts1p_op_auth_failed_total{` + promrules.Job + `}`

var alertRules = []promrules.Rule{
	{
		// A credential fault, not a slow API: warms fail once the cache drains.
		Alert:  "Ts1pOpAuthFailed",
		Expr:   promrules.Rose(opAuthFailed, 30*time.Minute),
		For:    "5m",
		Labels: promrules.Severity("critical"),
		Annotations: promrules.About("ts1p (setec) 1Password authentication is failing",
			"The secrets server cannot authenticate to 1Password; secret warms will fail once the cache drains."),
	},
}

func runAlerts(w io.Writer, scrapeJob string) error {
	return promrules.Write(w, promrules.Bind("ts1p", scrapeJob, alertRules))
}
