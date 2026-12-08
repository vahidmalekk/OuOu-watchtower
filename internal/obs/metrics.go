package obs

import (
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics is the process-wide Prometheus registry and the instruments used so far.
type Metrics struct {
	Registry      *prometheus.Registry
	HTTPRequests  *prometheus.CounterVec
	HTTPDuration  *prometheus.HistogramVec
	AuthEvents    *prometheus.CounterVec
	AuditFailures prometheus.Counter
	RateLimited   prometheus.Counter
}

// NewMetrics builds the registry. pool may be nil (tests).
func NewMetrics(version string, pool *pgxpool.Pool) *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		Registry: reg,
		HTTPRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "watchtower_http_requests_total", Help: "HTTP requests by route, method and status class.",
		}, []string{"route", "method", "status"}),
		HTTPDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "watchtower_http_request_duration_seconds", Help: "HTTP request duration by route.",
			Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
		}, []string{"route", "method"}),
		AuthEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "watchtower_auth_events_total", Help: "Authentication events by kind and outcome.",
		}, []string{"kind", "outcome"}),
		AuditFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "watchtower_audit_write_failures_total", Help: "Audit log entries that could not be written.",
		}),
		RateLimited: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "watchtower_http_rate_limited_total", Help: "Requests rejected by the rate limiter.",
		}),
	}
	info := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "watchtower_build_info", Help: "Build information.",
	}, []string{"version"})
	info.WithLabelValues(version).Set(1)
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.HTTPRequests, m.HTTPDuration, m.AuthEvents, m.AuditFailures, m.RateLimited, info)
	if pool != nil {
		gauge := func(name, help string, f func() float64) {
			reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, f))
		}
		gauge("watchtower_db_pool_connections_total", "Open database connections.", func() float64 { return float64(pool.Stat().TotalConns()) })
		gauge("watchtower_db_pool_connections_in_use", "Database connections in use.", func() float64 { return float64(pool.Stat().AcquiredConns()) })
		gauge("watchtower_db_pool_connections_max", "Configured database connection limit.", func() float64 { return float64(pool.Stat().MaxConns()) })
		gauge("watchtower_db_pool_acquire_wait_seconds_total", "Cumulative time spent waiting for a connection.", func() float64 { return pool.Stat().AcquireDuration().Seconds() })
		gauge("watchtower_db_pool_empty_acquires_total", "Acquires that had to wait because the pool was empty.", func() float64 { return float64(pool.Stat().EmptyAcquireCount()) })
	}
	return m
}

// Handler serves the metrics endpoint.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}
