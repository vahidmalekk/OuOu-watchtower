package limits

import (
	"testing"
	"time"

	"github.com/watchtower-easm/watchtower/internal/config"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

func p(n int) *int       { return &n }
func p32(n int32) *int32 { return &n }

func TestApplyStoredValuesOverDefaults(t *testing.T) {
	def := FromConfig(config.Worker{MaxConcurrentScans: 0, ClusterMaxRunningScans: 4, MaxToolsPerScan: 2, MaxHostsPerScan: 20000,
		ToolTimeout: 15 * time.Minute, ScanTimeout: 30 * time.Minute})
	// Nothing stored: the deployment's values.
	if got := Apply(def, Stored(db.WorkerSetting{})); got != def {
		t.Errorf("no settings: %+v", got)
	}
	row := db.WorkerSetting{MaxConcurrentScans: p32(3), MaxToolsPerScan: p32(1), ToolTimeoutMinutes: p32(45), ScanTimeoutMinutes: p32(120)}
	got := Apply(def, Stored(row))
	want := Limits{MaxConcurrentScans: 3, ClusterMaxRunningScans: 4, MaxToolsPerScan: 1, MaxHostsPerScan: 20000, ToolTimeout: 45 * time.Minute, ScanTimeout: 2 * time.Hour}
	if got != want {
		t.Errorf("stored over defaults:\n got %+v\nwant %+v", got, want)
	}
	if v := got.Values(); v["tool_timeout_minutes"] != 45 || v["scan_timeout_minutes"] != 120 || v["max_concurrent_scans"] != 3 {
		t.Errorf("values: %v", v)
	}
	// A stored value outside its range is ignored rather than applied.
	bad := Apply(def, map[string]*int{"max_tools_per_scan": p(500), "cluster_max_running_scans": p(0), "max_hosts_per_scan": p(5)})
	if bad != def {
		t.Errorf("out-of-range stored values were applied: %+v", bad)
	}
	// 0 is a real value for scans per worker (automatic), not "unset".
	if auto := Apply(Limits{MaxConcurrentScans: 5}, map[string]*int{"max_concurrent_scans": p(0)}); auto.MaxConcurrentScans != 0 {
		t.Errorf("0 must be stored as automatic: %+v", auto)
	}
}

func TestValidate(t *testing.T) {
	ok := map[string]*int{"max_concurrent_scans": p(0), "cluster_max_running_scans": p(64), "max_tools_per_scan": nil,
		"max_hosts_per_scan": p(100), "tool_timeout_minutes": p(240), "scan_timeout_minutes": nil}
	if errs := Validate(ok); errs != nil {
		t.Fatalf("valid settings rejected: %v", errs)
	}
	for key, v := range map[string]int{"max_concurrent_scans": 17, "cluster_max_running_scans": 0, "max_tools_per_scan": 9,
		"max_hosts_per_scan": 99, "tool_timeout_minutes": 0, "scan_timeout_minutes": 1441} {
		in := map[string]*int{}
		for k, x := range ok {
			in[k] = x
		}
		in[key] = p(v)
		if errs := Validate(in); len(errs) != 1 || errs[key] == "" {
			t.Errorf("%s=%d: %v", key, v, errs)
		}
	}
	missing := map[string]*int{"max_concurrent_scans": p(1)}
	if errs := Validate(missing); len(errs) != len(Fields)-1 {
		t.Errorf("missing settings: %v", errs)
	}
	extra := map[string]*int{}
	for k, x := range ok {
		extra[k] = x
	}
	extra["cpu_limit"] = p(4)
	if errs := Validate(extra); errs["cpu_limit"] == "" {
		t.Errorf("unknown setting accepted: %v", errs)
	}
	// Every field has a range and the keys are the ones Values reports.
	vals := Limits{}.Values()
	for _, f := range Fields {
		if _, known := vals[f.Key]; !known || f.Max <= f.Min || f.Label == "" || f.Help == "" || f.Applies == "" {
			t.Errorf("field %+v", f)
		}
	}
}
