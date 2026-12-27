//go:build !unix

package main

import (
	"errors"
	"log/slog"
)

func openSyslog() (*slog.Logger, error) { return nil, errors.New("only on Unix") }
