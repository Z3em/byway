package main

import (
	"errors"
	"fmt"
)

// A reservation is one exclusive route followed by one exclusive rule.
// The positive ACK and exact postcondition are both required. In particular
// an uncertain rule means the associated route cannot safely be removed.
type protectedReservation struct {
	check func(route, rule bool) error
	edit  func(rule, add bool) error
	route bool
	rule  bool
	lost  bool
}

func (r *protectedReservation) start(fresh func() error) error {
	if err := r.check(false, false); err != nil {
		return err
	}
	for _, rule := range []bool{false, true} {
		if err := fresh(); err != nil {
			return err
		}
		if err := r.edit(rule, true); err != nil {
			r.lost = true
			return err
		}
		if err := r.check(true, rule); err != nil {
			r.lost = true
			return err
		}
		r.route, r.rule = true, rule
	}
	return nil
}

func (r *protectedReservation) stop() error {
	if r.lost {
		return errors.New("uncertain route/rule ownership; leave residue for overlay disposal")
	}
	if !r.route {
		return nil
	}
	fail := func(err error) error {
		r.lost = true
		return fmt.Errorf("unverified reservation withdrawal: %w", err)
	}
	if err := r.check(true, r.rule); err != nil {
		return fail(err)
	}
	if r.rule {
		if err := r.edit(true, false); err != nil {
			return fail(err)
		}
		r.rule = false
		if err := r.check(true, false); err != nil {
			return fail(err)
		}
	}
	if err := r.edit(false, false); err != nil {
		return fail(err)
	}
	r.route = false
	if err := r.check(false, false); err != nil {
		return fail(err)
	}
	return nil
}
