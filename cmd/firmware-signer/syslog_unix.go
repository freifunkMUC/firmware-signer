//go:build unix

package main

import (
	"log/slog"
	"log/syslog"
)

// openSyslog fails without a syslog: nobody would notice that signatures are stored without a record.
func openSyslog() (*slog.Logger, error) {
	w, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_INFO, "firmware-signer")
	if err != nil {
		return nil, err
	}
	return slog.New(slog.NewTextHandler(w, nil)), nil
}
