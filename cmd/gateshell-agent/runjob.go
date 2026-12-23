package main

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/Hefty-Innovations/gateshell-go/internal/jobs"
)

// newRunJobCmd wraps a scheduled command so the agent learns when it fails:
//
//	0 3 * * * gateshell-agent run-job --name backup -- /usr/local/bin/backup.sh
func newRunJobCmd() *cobra.Command {
	var name, dir string
	cmd := &cobra.Command{
		Use:           "run-job --name NAME -- COMMAND [ARGS...]",
		Short:         "Run a scheduled command and record whether it failed",
		Args:          cobra.MinimumNArgs(1),
		SilenceUsage:  true,
		SilenceErrors: false,
		RunE: func(_ *cobra.Command, args []string) error {
			code, err := jobs.Run(dir, name, args, os.Stdin, os.Stdout, os.Stderr)
			if err != nil {
				return err
			}
			os.Exit(code)
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "name shown in alerts")
	cmd.Flags().StringVar(&dir, "dir", jobs.DefaultDir, "where results are recorded")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}
