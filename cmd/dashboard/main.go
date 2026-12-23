package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

func main() {
	alerts := flag.String("alerts", "", "print the Prometheus alert rules for this scrape job instead of the dashboard")

	flag.Parse()

	if *alerts != "" {
		err := runAlerts(os.Stdout, *alerts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "write alerts:", err)
			os.Exit(1)
		}

		return
	}

	d, err := buildDashboard()
	if err != nil {
		fmt.Fprintln(os.Stderr, "build dashboard:", err)
		os.Exit(1)
	}

	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal dashboard:", err)
		os.Exit(1)
	}

	_, err = os.Stdout.Write(append(out, '\n'))
	if err != nil {
		fmt.Fprintln(os.Stderr, "write dashboard:", err)
		os.Exit(1)
	}
}
