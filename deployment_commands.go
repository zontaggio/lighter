package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"jangada/internal/app"
	"jangada/internal/deploy"
	"os"
	"strings"
	"time"
)

func checkDeploymentQueue(args []string) error   { return deploymentQueue(args, false) }
func cleanupDeploymentQueue(args []string) error { return deploymentQueue(args, true) }
func deploymentQueue(args []string, cleanup bool) error {
	flags := flag.NewFlagSet("deployment-queue", flag.ContinueOnError)
	var force bool
	var team, seconds int64
	if cleanup {
		flags.Int64Var(&team, "team-id", -1, "server team ID")
	} else {
		flags.Int64Var(&seconds, "seconds", 3600, "minimum age in seconds")
		flags.BoolVar(&force, "force", false, "fail deployments without prompting")
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || team < 0 || seconds < 0 || seconds > int64((1<<63-1)/time.Second) {
		return errors.New("invalid deployment queue options")
	}
	a, err := app.New(app.ConfigFromEnv())
	if err != nil {
		return err
	}
	defer a.Close()
	deploy.Register(a)
	ctx := context.Background()
	if cleanup {
		deploy.CleanupQueue(ctx, a, team)
		return nil
	}
	ids := deploy.CheckQueue(ctx, a, time.Duration(seconds)*time.Second, false)
	if len(ids) == 0 {
		fmt.Printf("No deployments found in the last %d seconds.\n", seconds)
		return nil
	}
	fmt.Printf("Found %d deployments created in the last %d seconds.\n", len(ids), seconds)
	in := bufio.NewScanner(os.Stdin)
	for _, id := range ids {
		fmt.Printf("Deployment %d created at %v is older than %d seconds. Setting status to failed.\n", id, a.DB.Value("SELECT created_at FROM application_deployment_queues WHERE id=?", id), seconds)
		if !force {
			fmt.Print("Do you want to cancel this deployment? [Y/n] ")
			if !in.Scan() {
				return in.Err()
			}
			switch strings.ToLower(strings.TrimSpace(in.Text())) {
			case "", "y", "yes":
			default:
				continue
			}
		}
		deploy.FailStale(ctx, a, id)
	}
	return nil
}
