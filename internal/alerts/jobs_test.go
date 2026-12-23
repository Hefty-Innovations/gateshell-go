package alerts

import (
	"strings"
	"testing"
	"time"

	"github.com/Hefty-Innovations/gateshell-go/internal/collector"
)

// No rule needed: every failed run alerts once, and a success never does.
func TestEachFailedJobRunAlertsOnce(t *testing.T) {
	pub := &fakePublisher{}
	e := NewEvaluator(pub, nil)
	name := collector.JobNamePrefix + "backup"
	e.SetRules(nil, []ServiceRule{{Name: "also watched", ServiceName: name}})
	report := func(ok bool, detail string) {
		e.Handle(collector.Sample{Timestamp: time.Now(), Services: []collector.ServiceStatus{
			{Name: name, Running: ok, Detail: detail},
		}})
	}

	report(false, "exit 1 at monday")
	report(false, "exit 1 at monday") // the same run, seen again
	report(false, "exit 1 at tuesday")
	report(true, "exit 0 at wednesday")

	if len(pub.published) != 2 || !strings.Contains(pub.published[0], `"backup" FAILED`) {
		t.Fatalf("published %v", pub.published)
	}
}
