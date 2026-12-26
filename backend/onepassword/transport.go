package onepassword

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"strings"
)

const maxBody = 50 << 20

// orderlyTransport answers a failed request to 1Password with a 503. The SDK's WASM
// host panics when a request fails, which aborts the core halfway through a call, and
// the core never gets back what that call held. A few dozen of those, and every call
// faults with "out of bounds memory access" until the process restarts. It handles a
// 503 like any other answer. See kradalby/ts1p#2.
//
// The host panics the same way on a body over maxBody, its default limit.
type orderlyTransport struct {
	next http.RoundTripper
	log  *slog.Logger
}

// RoundTrip implements http.RoundTripper.
func (t orderlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)

	// The SDK uses http.DefaultClient, so other code may share this transport.
	if !strings.Contains(req.URL.Hostname(), ".1password.") {
		return resp, err //nolint:wrapcheck // a transport passes errors on as they are
	}

	var body []byte
	if err == nil {
		// Read it here: the host panics on a body that breaks off, too.
		body, err = io.ReadAll(http.MaxBytesReader(nil, resp.Body, maxBody))
		_ = resp.Body.Close()
	}

	if err != nil {
		t.log.Warn("request to 1Password failed", "host", req.URL.Hostname(), "err", err)

		body = nil
		resp = &http.Response{
			Status:     "503 Service Unavailable",
			StatusCode: http.StatusServiceUnavailable,
			Proto:      req.Proto,
			ProtoMajor: req.ProtoMajor,
			ProtoMinor: req.ProtoMinor,
			Header:     http.Header{},
			Request:    req,
		}
	}

	resp.Body = io.NopCloser(bytes.NewReader(body))

	return resp, nil
}
