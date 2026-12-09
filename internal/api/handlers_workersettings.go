package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/watchtower-easm/watchtower/internal/limits"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// Worker settings: how much work the workers take on. Values an administrator sets here replace the
// ones the deployment was started with; workers pick a change up within a few seconds, no restart.

// workerLimits returns the effective limits; on a database error, the deployment's own values.
func (s *Server) workerLimits(ctx context.Context) limits.Limits {
	l, err := limits.Load(ctx, s.q, limits.FromConfig(s.cfg.Worker))
	if err != nil {
		s.log.Warn("could not read the worker settings; using the configured values", "error", err.Error())
	}
	return l
}

type workerSettingDTO struct {
	limits.Field
	Default   int  `json:"default"`   // what the deployment was started with
	Value     *int `json:"value"`     // what is set here; null = the default applies
	Effective int  `json:"effective"` // what the workers use
}

func (s *Server) writeWorkerSettings(w http.ResponseWriter, r *http.Request) {
	row, err := s.q.GetWorkerSettings(r.Context())
	if err != nil {
		s.internalError(w, r, "load worker settings", err)
		return
	}
	defaults := limits.FromConfig(s.cfg.Worker)
	stored := limits.Stored(row)
	def, eff := defaults.Values(), limits.Apply(defaults, stored).Values()
	items := make([]workerSettingDTO, 0, len(limits.Fields))
	for _, f := range limits.Fields {
		items = append(items, workerSettingDTO{Field: f, Default: def[f.Key], Value: stored[f.Key], Effective: eff[f.Key]})
	}
	var updatedAt *time.Time
	if row.UpdatedBy != nil {
		updatedAt = &row.UpdatedAt
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "updated_at": updatedAt})
}

func (s *Server) handleGetWorkerSettings(w http.ResponseWriter, r *http.Request, _ *Principal) {
	s.writeWorkerSettings(w, r)
}

// handlePutWorkerSettings stores every setting: a whole number in its range, or null for the default.
func (s *Server) handlePutWorkerSettings(w http.ResponseWriter, r *http.Request, p *Principal) {
	var raw map[string]json.RawMessage
	if !decodeJSON(w, r, &raw) {
		return
	}
	in := map[string]*int{}
	errs := map[string]string{}
	for k, v := range raw {
		if string(v) == "null" {
			in[k] = nil
			continue
		}
		var n int
		if err := json.Unmarshal(v, &n); err != nil {
			errs[k] = "Enter a whole number, or leave it empty for the default."
			in[k] = nil
			continue
		}
		in[k] = &n
	}
	for k, msg := range limits.Validate(in) {
		if errs[k] == "" {
			errs[k] = msg
		}
	}
	if len(errs) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", errs)
		return
	}
	before, err := s.q.GetWorkerSettings(r.Context())
	if err != nil {
		s.internalError(w, r, "load worker settings", err)
		return
	}
	conv := func(key string) *int32 {
		if in[key] == nil {
			return nil
		}
		n := int32(*in[key])
		return &n
	}
	if err := s.q.SetWorkerSettings(r.Context(), db.SetWorkerSettingsParams{MaxConcurrentScans: conv("max_concurrent_scans"),
		ClusterMaxRunningScans: conv("cluster_max_running_scans"), MaxToolsPerScan: conv("max_tools_per_scan"),
		MaxHostsPerScan: conv("max_hosts_per_scan"), ToolTimeoutMinutes: conv("tool_timeout_minutes"),
		ScanTimeoutMinutes: conv("scan_timeout_minutes"), UpdatedBy: &p.User.ID}); err != nil {
		s.internalError(w, r, "store worker settings", err)
		return
	}
	s.audit(r, s.q, p, "worker.settings.update", "worker_settings", "", "success", map[string]any{"before": limits.Stored(before), "after": in})
	s.writeWorkerSettings(w, r)
}
