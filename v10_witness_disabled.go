//go:build !byway_v10_witness

package main

import "context"

func v10WitnessPeer() error { return nil }
func v10WitnessPending(context.Context, *protectedBackend, *v10Bundle, v10Child, int, string, int64) (bool, error) {
	return false, nil
}
func v10WitnessClosed(error, error, int64, int64) error { return nil }
