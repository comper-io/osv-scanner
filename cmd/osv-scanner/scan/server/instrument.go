package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	requestDeadline = 10 * time.Minute

	// nginx's non-standard "client closed request"; nobody reads it, it only labels logs and metrics.
	statusClientClosedRequest = 499
)

var (
	requestsInFlight = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "osv_scanner_server_requests_in_flight",
		Help: "Requests currently being served.",
	}, []string{"path"})
	requestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "osv_scanner_server_request_duration_seconds",
		Help:    "Request duration.",
		Buckets: []float64{0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600},
	}, []string{"path"})
	requestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "osv_scanner_server_requests_total",
		Help: "Completed requests by HTTP status code.",
	}, []string{"path", "code"})

	inFlightMu     sync.Mutex
	inFlightStarts = map[*http.Request]time.Time{}

	_ = promauto.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "osv_scanner_server_oldest_request_age_seconds",
		Help: "Age of the oldest request still being served, 0 when idle.",
	}, oldestRequestAge)
)

func oldestRequestAge() float64 {
	inFlightMu.Lock()
	defer inFlightMu.Unlock()
	var oldest float64
	for _, started := range inFlightStarts {
		oldest = max(oldest, time.Since(started).Seconds())
	}

	return oldest
}

type statusRecorder struct {
	http.ResponseWriter

	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func instrument(path string, deadline time.Duration, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		tenant := r.Header.Get("X-Comper-Tenant")
		repoID := r.Header.Get("X-Comper-Repo-Id")
		cmdlogger.Infof("Started request method=%s path=%s tenant=%q repo_id=%q", r.Method, path, tenant, repoID)

		ctx, cancel := context.WithTimeout(r.Context(), deadline)
		defer cancel()
		r = r.WithContext(ctx)

		inFlightMu.Lock()
		inFlightStarts[r] = started
		inFlightMu.Unlock()
		requestsInFlight.WithLabelValues(path).Inc()

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			inFlightMu.Lock()
			delete(inFlightStarts, r)
			inFlightMu.Unlock()
			requestsInFlight.WithLabelValues(path).Dec()

			duration := time.Since(started)
			requestDuration.WithLabelValues(path).Observe(duration.Seconds())
			requestsTotal.WithLabelValues(path, strconv.Itoa(rec.status)).Inc()
			cmdlogger.Infof("Completed request method=%s path=%s tenant=%q repo_id=%q status=%d duration=%s",
				r.Method, path, tenant, repoID, rec.status, duration)
		}()

		next(rec, r)
	}
}

// A cancelled scan can return partial results without an error, so the context
// has to be checked whatever the scan returned.
func writeContextError(w http.ResponseWriter, r *http.Request) bool {
	err := r.Context().Err()
	switch {
	case err == nil:
		return false
	case errors.Is(err, context.DeadlineExceeded):
		cmdlogger.Errorf("Request exceeded deadline of %s path=%s", requestDeadline, r.URL.Path)
		http.Error(w, "Scan exceeded the request deadline", http.StatusGatewayTimeout)
	default:
		http.Error(w, "Client closed request", statusClientClosedRequest)
	}

	return true
}
