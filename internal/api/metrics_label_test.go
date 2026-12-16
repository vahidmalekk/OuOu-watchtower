package api

import "testing"

// The method of a request becomes a label of the request metrics. Go accepts any token as a method
// and the /api/ fallback answers every one of them, so the raw value would let anybody, without
// signing in, create as many metric series as they like until the process runs out of memory.
func TestMetricMethodLabelIsFromAFixedSet(t *testing.T) {
	for in, want := range map[string]string{
		"GET": "GET", "POST": "POST", "PUT": "PUT", "PATCH": "PATCH", "DELETE": "DELETE", "HEAD": "HEAD", "OPTIONS": "OPTIONS",
		"get": "OTHER", "PROPFIND": "OTHER", "X" + string(make([]byte, 4000)): "OTHER", "": "OTHER",
	} {
		if got := metricMethod(in); got != want {
			t.Errorf("metricMethod(%.20q) = %q, want %q", in, got, want)
		}
	}
}
