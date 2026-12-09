// Package limits holds how much work the workers take on: how many scans run at once, how many tools
// a scan runs in parallel, how many hosts it handles and how long it may take. Each value comes from
// the deployment's configuration unless an administrator has set it in the UI (table worker_settings),
// in which case the stored value wins. Workers, the API and the scheduler read the same values.
package limits

import (
	"context"
	"fmt"
	"time"

	"github.com/watchtower-easm/watchtower/internal/config"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// Limits are the effective values.
type Limits struct {
	MaxConcurrentScans     int // per worker; 0 = derive from the worker's CPU and memory
	ClusterMaxRunningScans int
	MaxToolsPerScan        int
	MaxHostsPerScan        int
	ToolTimeout            time.Duration
	ScanTimeout            time.Duration
}

// Field describes one setting for the API and the UI.
type Field struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Help  string `json:"help"`
	Unit  string `json:"unit"`
	Min   int    `json:"min"`
	Max   int    `json:"max"`
	// Applies says when a change takes effect.
	Applies string `json:"applies"`
}

// Fields lists the settings in display order. The ranges match the table's CHECK constraints.
var Fields = []Field{
	{"max_concurrent_scans", "Scans at once, per worker", "How many scans one worker runs at the same time. 0 lets each worker decide from its CPU and memory. Each running scan can use several hundred megabytes while its tools run.", "scans", 0, 16, "within a few seconds; scans that are already running finish"},
	{"cluster_max_running_scans", "Scans at once, all workers together", "Upper bound on running scans across every worker. Further scans wait in the queue.", "scans", 1, 64, "within a few seconds; scans that are already running finish"},
	{"max_tools_per_scan", "Tools in parallel, per scan", "How many subdomain sources (Subfinder, crt.sh, Wayback Machine, Amass, brute force) one scan runs at the same time. Lower it when the worker runs short of memory; Amass alone can need 350 MB.", "tools", 1, 8, "to scans that start after the change"},
	{"max_hosts_per_scan", "Hostnames per scan", "Upper bound on the hostnames one scan resolves and probes. A project with more gets a warning and the rest is left out of that scan.", "hostnames", 100, 200000, "to scans that start after the change"},
	{"tool_timeout_minutes", "Time limit per tool run", "How long one run of a tool may take before it is stopped. Nuclei, Amass and the virtual host scan have their own limits in their settings.", "minutes", 1, 240, "to scans that start after the change"},
	{"scan_timeout_minutes", "Time limit per scan", "The base time limit of a whole scan. Projects that permit probing get one more hour, and projects that permit vulnerability checks get 13.5 more hours, on top of it.", "minutes", 5, 1440, "to scans queued after the change"},
}

// FromConfig returns the values the deployment was started with.
func FromConfig(w config.Worker) Limits {
	return Limits{MaxConcurrentScans: w.MaxConcurrentScans, ClusterMaxRunningScans: w.ClusterMaxRunningScans, MaxToolsPerScan: w.MaxToolsPerScan,
		MaxHostsPerScan: w.MaxHostsPerScan, ToolTimeout: w.ToolTimeout, ScanTimeout: w.ScanTimeout}
}

// Values returns the limits as the whole numbers the settings use (timeouts in minutes).
func (l Limits) Values() map[string]int {
	return map[string]int{"max_concurrent_scans": l.MaxConcurrentScans, "cluster_max_running_scans": l.ClusterMaxRunningScans,
		"max_tools_per_scan": l.MaxToolsPerScan, "max_hosts_per_scan": l.MaxHostsPerScan,
		"tool_timeout_minutes": int(l.ToolTimeout / time.Minute), "scan_timeout_minutes": int(l.ScanTimeout / time.Minute)}
}

// Stored returns what is set in the UI: one entry per setting, nil where the default applies.
func Stored(row db.WorkerSetting) map[string]*int {
	conv := func(v *int32) *int {
		if v == nil {
			return nil
		}
		n := int(*v)
		return &n
	}
	return map[string]*int{"max_concurrent_scans": conv(row.MaxConcurrentScans), "cluster_max_running_scans": conv(row.ClusterMaxRunningScans),
		"max_tools_per_scan": conv(row.MaxToolsPerScan), "max_hosts_per_scan": conv(row.MaxHostsPerScan),
		"tool_timeout_minutes": conv(row.ToolTimeoutMinutes), "scan_timeout_minutes": conv(row.ScanTimeoutMinutes)}
}

// Apply returns defaults with every stored value put in its place. A stored value outside its range
// (the table forbids it, but the row could predate a narrower range) is ignored.
func Apply(defaults Limits, stored map[string]*int) Limits {
	out := defaults
	get := func(key string) (int, bool) {
		v := stored[key]
		if v == nil {
			return 0, false
		}
		for _, f := range Fields {
			if f.Key == key && (*v < f.Min || *v > f.Max) {
				return 0, false
			}
		}
		return *v, true
	}
	if v, ok := get("max_concurrent_scans"); ok {
		out.MaxConcurrentScans = v
	}
	if v, ok := get("cluster_max_running_scans"); ok {
		out.ClusterMaxRunningScans = v
	}
	if v, ok := get("max_tools_per_scan"); ok {
		out.MaxToolsPerScan = v
	}
	if v, ok := get("max_hosts_per_scan"); ok {
		out.MaxHostsPerScan = v
	}
	if v, ok := get("tool_timeout_minutes"); ok {
		out.ToolTimeout = time.Duration(v) * time.Minute
	}
	if v, ok := get("scan_timeout_minutes"); ok {
		out.ScanTimeout = time.Duration(v) * time.Minute
	}
	return out
}

// Load returns the effective limits: the stored settings over the defaults. On a database error the
// defaults are returned together with the error, so a caller can keep working.
func Load(ctx context.Context, q *db.Queries, defaults Limits) (Limits, error) {
	row, err := q.GetWorkerSettings(ctx)
	if err != nil {
		return defaults, err
	}
	return Apply(defaults, Stored(row)), nil
}

// Validate checks values submitted for storing: every setting must be present, either nil (use the
// default) or a whole number in its range. It returns messages by setting.
func Validate(in map[string]*int) map[string]string {
	errs := map[string]string{}
	known := map[string]bool{}
	for _, f := range Fields {
		known[f.Key] = true
		v, present := in[f.Key]
		if !present {
			errs[f.Key] = "This setting is missing."
			continue
		}
		if v != nil && (*v < f.Min || *v > f.Max) {
			errs[f.Key] = fmt.Sprintf("Enter a whole number between %d and %d, or leave it empty for the default.", f.Min, f.Max)
		}
	}
	for k := range in {
		if !known[k] {
			errs[k] = "Unknown setting."
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errs
}
