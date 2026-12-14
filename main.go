package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"

	"golang.org/x/sys/unix"
)

func main() {
	if run, operands, child := personalInvocation(os.Args[1:]); run != nil {
		if err := run(operands); err != nil {
			if child {
				os.Exit(125)
			}
			var exit personalExit
			if errors.As(err, &exit) {
				os.Exit(int(exit))
			}
			slog.Error("byway", "err", err)
			os.Exit(1)
		}
		return
	}
	configPath := flag.String("config", "byway.toml", "path to config file")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	if os.Getuid() != 0 {
		logger.Error("byway must run as root")
		os.Exit(1)
	}

	daemon := NewDaemon(*configPath, logger)

	ctx, cancel := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM)
	defer cancel()

	if err := daemon.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("daemon error", "err", err)
		os.Exit(1)
	}
}

func personalInvocation(args []string) (run func([]string) error, operands []string, child bool) {
	if len(args) == 0 {
		return nil, nil, false
	}
	switch args[0] {
	case personalApprove:
		return personalApprovalCLI, args[1:], false
	case personalChildArg:
		return personalChildMain, args[1:], true
	default:
		if args[0] == "--policy" || args[0] == "--switch" || args[0] == "--user" || args[0] == "--detach" || personalKey.MatchString(args[0]) {
			return runPersonalCLI, args, false
		}
		return nil, nil, false
	}
}
