package main

import (
	"errors"
	"fmt"
)

var (
	errPersonalDirectUnavailable = errors.New("direct policy unavailable: verified packet isolation is not enabled")
	errPersonalSwitchUnavailable = errors.New("live switch unavailable: verified flow generations are not enabled")
	errPersonalUnknownPolicy     = errors.New("unknown personal launch policy")
	errPersonalFixtureUsed       = errors.New("disposable direct fixture permits exactly one launch")
)

// Nil in ordinary binaries. Only the disposable build registers a backend.
var newPersonalDirectFixture func() (personalDirectFixture, error)

type personalDirectBackend interface {
	verify() error
	close() error
}

type personalDirectFixture interface {
	personalDirectBackend
	prepare(*personalGroup) error
}

// Keep a recognized but unavailable policy distinct from an unknown one.
// No policy fallback is allowed at config, CLI, or daemon admission.
func checkPersonalLaunchPolicy(policy string) error {
	switch policy {
	case "host":
		return nil
	case "direct":
		return errPersonalDirectUnavailable
	default:
		return fmt.Errorf("%w: %q", errPersonalUnknownPolicy, policy)
	}
}
