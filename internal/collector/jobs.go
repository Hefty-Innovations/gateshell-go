package collector

import (
	"fmt"
	"time"

	"github.com/Hefty-Innovations/gateshell-go/internal/jobs"
)

// JobNamePrefix marks a service that is a reported job rather than a daemon.
const JobNamePrefix = "job:"

// JobReportChecker turns `gateshell-agent run-job` reports into services, so
// the app's service alert rules cover failed jobs.
type JobReportChecker struct{ Dir string }

func (JobReportChecker) Kind() ServiceKind { return ServiceKindCron }

func (c JobReportChecker) Check() ([]ServiceStatus, error) {
	reports, err := jobs.Read(c.Dir)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	statuses := make([]ServiceStatus, 0, len(reports))
	for _, r := range reports {
		statuses = append(statuses, ServiceStatus{
			Kind:      ServiceKindCron,
			Name:      JobNamePrefix + r.Name,
			Running:   r.ExitCode == 0,
			Detail:    fmt.Sprintf("exit %d at %s", r.ExitCode, r.Finished.Format(time.RFC3339)),
			LastCheck: now,
		})
	}
	return statuses, nil
}
