package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
	"golang.org/x/sys/unix"
)

type controlResult struct {
	Selection string          `json:"selection"`
	Verified  bool            `json:"verified"`
	Cleanup   string          `json:"cleanup"`
	Outcome   string          `json:"outcome"`
	Report    *routing.Report `json:"report"`
	Error     string          `json:"error,omitempty"`
}

func runControl(args []string, out io.Writer) (int, error) {
	if err := adminGuest(); err != nil {
		return 125, err
	}
	if len(args) < 2 || args[1] != "guest" || args[0] == "--status" && len(args) != 2 ||
		args[0] == "--switch" && (len(args) != 3 || !config.ValidPolicyName(args[2])) {
		return 125, fmt.Errorf("usage: byway --status guest | --switch guest NAME")
	}
	req := packet{Kind: args[0][2:]}
	if req.Kind == "switch" {
		req.Selection = args[2]
	}
	remote := func() (*controlResult, error) {
		if _, err := currentSocket(); err != nil {
			return nil, err
		}
		fd, err := dialDaemon(ownerSock)
		if err != nil {
			return nil, err
		}
		defer unix.Close(fd)
		if _, err = verifyPeer(fd, 0, 0, true); err != nil {
			return nil, err
		}
		if err = sendPacket(fd, req); err != nil {
			return nil, err
		}
		reply, _, err := expectPacket(fd, "control", 0, admitTimeout)
		if err != nil {
			return nil, err
		}
		if reply.Control == nil {
			return nil, fmt.Errorf("owner returned no administrative result")
		}
		return reply.Control, nil
	}
	r, err := remote()
	if err != nil {
		r = &controlResult{Cleanup: "uncertain", Outcome: "unavailable", Error: err.Error()}
	}
	if err = json.NewEncoder(out).Encode(r); err != nil {
		return 125, err
	}
	if r.Error != "" || !r.Verified {
		return 1, nil
	}
	return 0, nil
}

func (o *owner) control(ctx context.Context, conn int, req packet) error {
	if req.Kind == "status" && req.Selection != "" ||
		req.Kind == "switch" && !config.ValidPolicyName(req.Selection) {
		return fmt.Errorf("invalid administrative request")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	outcome := "status"
	err := o.reconcile(ctx)
	if req.Kind == "switch" {
		outcome = "refused"
		if err == nil {
			previous := o.ledger.Selection
			err = o.switchTo(ctx, req.Selection)
			if o.ledger.Selection != previous && o.ledger.Selection == req.Selection {
				outcome = "selected"
			}
		}
		// Fresh verification is separate from transaction success.
		err = errors.Join(err, o.reconcile(ctx))
	}
	r := controlResult{Selection: o.ledger.Selection, Cleanup: "complete", Outcome: outcome}
	if o.ledger.Version != 3 {
		r.Selection = "guest"
	}
	if o.uncertain || o.witnessLost || o.ledger.Phase != "active" && o.ledger.Phase != "switch-retiring" {
		r.Cleanup = "uncertain"
	} else if o.ledger.Other != nil {
		r.Cleanup = "incomplete"
	}
	if _, _, e := o.admission(); e == nil {
		r.Verified, r.Report = true, &o.current
	} else {
		err = errors.Join(err, e)
	}
	if err != nil {
		r.Error = err.Error()
	}
	return sendPacket(conn, packet{Kind: "control", Control: &r})
}
