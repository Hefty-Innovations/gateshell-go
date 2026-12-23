// Package jobs records how scheduled jobs ended, so the agent can alert on a
// failure. The agent cannot see other users' crontabs or their exit statuses,
// so the job reports itself: `gateshell-agent run-job` writes one small file
// per job into a drop-box directory the agent reads.
//
// Any local user can write there, so reports are untrusted: they can raise or
// hide an alert for a job name, and nothing else.
package jobs

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"
	"time"
)

// DefaultDir is created by the installer, owned by the service user with mode
// 1733: everyone may add a report, only the agent may list them.
const DefaultDir = "/var/spool/gateshell-agent/jobs"

const (
	maxReports    = 500
	maxReportSize = 4096
)

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Report is the outcome of a job's most recent run.
type Report struct {
	Name     string    `json:"name"`
	ExitCode int       `json:"exit_code"`
	Finished time.Time `json:"finished"`
}

// Run runs argv with the caller's stdio and records how it ended. It returns
// the job's own exit status; a report that cannot be written is only warned
// about, so wrapping a job never changes whether it works.
func Run(dir, name string, argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if !validName.MatchString(name) {
		return 2, fmt.Errorf("job name %q: use up to 64 letters, digits, '.', '_' or '-'", name)
	}
	if len(argv) == 0 {
		return 2, errors.New("no command to run")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		switch {
		case errors.As(err, &exit):
			code = exit.ExitCode()
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				code = 128 + int(status.Signal())
			}
		default:
			fmt.Fprintln(stderr, "gateshell-agent run-job:", err)
			code = 127
		}
	}
	if err := write(dir, Report{Name: name, ExitCode: code, Finished: time.Now().UTC()}); err != nil {
		fmt.Fprintln(stderr, "gateshell-agent run-job: could not record the result:", err)
	}
	return code, nil
}

func write(dir string, report Report) error {
	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".report-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	// cron often runs with a umask that would hide the file from the agent.
	if chmodErr := tmp.Chmod(0o644); err == nil {
		err = chmodErr
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	// The uid keeps two users' jobs of the same name apart.
	return os.Rename(tmp.Name(), filepath.Join(dir, fmt.Sprintf("%s.%d.json", report.Name, os.Getuid())))
}

// Read returns the latest report per job name, sorted by name. A missing
// directory means no job has been set up.
func Read(dir string) ([]Report, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	latest := map[string]Report{}
	read := 0
	for _, entry := range entries {
		// Regular files only: a symlink or pipe here is not a report.
		if !entry.Type().IsRegular() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		if read++; read > maxReports {
			break
		}
		report, ok := readOne(filepath.Join(dir, entry.Name()))
		if ok && report.Finished.After(latest[report.Name].Finished) {
			latest[report.Name] = report
		}
	}
	reports := make([]Report, 0, len(latest))
	for _, report := range latest {
		reports = append(reports, report)
	}
	sort.Slice(reports, func(i, j int) bool { return reports[i].Name < reports[j].Name })
	return reports, nil
}

func readOne(path string) (Report, bool) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Report{}, false
	}
	defer file.Close()
	var report Report
	if json.NewDecoder(io.LimitReader(file, maxReportSize)).Decode(&report) != nil {
		return Report{}, false
	}
	return report, validName.MatchString(report.Name)
}
