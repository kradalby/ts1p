package onepassword

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// endlessBody never ends, so only a limit on the read stops it.
type endlessBody struct{}

func (endlessBody) Read(p []byte) (int, error) { return len(p), nil }
func (endlessBody) Close() error               { return nil }

// fakeToken is well-formed enough for the SDK to send its first request.
func fakeToken() string {
	hex := strings.Repeat("ab", 32)

	return "ops_" + base64.RawURLEncoding.EncodeToString([]byte(`{
		"signInAddress": "example.1password.com",
		"userAuth": {"method": "SRPg-4096", "alg": "PBES2g-HS256", "iterations": 650000, "salt": "AAAAAAAAAAAAAAAAAAAAAA"},
		"email": "x@1passwordserviceaccounts.com",
		"srpX": "`+hex+`",
		"muk": {"alg": "A256GCM", "ext": true, "k": "`+strings.Repeat("A", 43)+`", "key_ops": ["encrypt", "decrypt"], "kty": "oct", "kid": "mp"},
		"secretKey": "A3-AAAAAA-AAAAAA-AAAAA-AAAAA-AAAAA-AAAAA",
		"throttleSecret": {"seed": "`+hex+`", "uuid": "AAAAAAAAAAAAAAAAAAAAAAAAAA"},
		"deviceUuid": "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	}`))
}

// TestFailedRequestsSpareCore runs the SDK's real WASM core against a network that
// fails. Without orderlyTransport the core faults from the 23rd try on.
func TestFailedRequestsSpareCore(t *testing.T) {
	for name, next := range map[string]roundTripFunc{
		"refused": func(*http.Request) (*http.Response, error) {
			return nil, errors.New("no route to host")
		},
		"stalled": func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		},
		"cut_off": func(r *http.Request) (*http.Response, error) {
			body := io.MultiReader(strings.NewReader("{"), iotest.ErrReader(errors.New("reset by peer")))
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body), Request: r}, nil
		},
		"too_big": func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: endlessBody{}, Request: r}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			sent := 0
			count := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				sent++
				return next(r)
			})

			old := http.DefaultClient.Transport
			http.DefaultClient.Transport = orderlyTransport{count, slog.New(slog.DiscardHandler)}

			t.Cleanup(func() { http.DefaultClient.Transport = old })

			tries := 25
			if name == "too_big" {
				tries = 2 // slow, and the first one tells
			}

			for range tries {
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
				if name != "stalled" {
					ctx = t.Context()
				}

				_, _, err := connectVault(ctx, fakeToken(), "v")

				cancel()
				require.ErrorContains(t, err, "503")
				require.False(t, isClientFault(err), "the core is broken: %v", err)
				require.False(t, isAuthError(err), "an outage is no bad credential: %v", err)
			}

			require.Equal(t, tries, sent)
		})
	}
}

func TestNewInstallsTransport(t *testing.T) {
	old := http.DefaultClient.Transport

	t.Cleanup(func() { http.DefaultClient.Transport = old })

	ctx, cancel := context.WithCancel(t.Context())
	cancel() // no request leaves

	_, err := New(ctx, fakeToken(), "v", slog.New(slog.DiscardHandler), func() {})
	require.Error(t, err)
	require.IsType(t, orderlyTransport{}, http.DefaultClient.Transport)
}

func TestOrderlyTransportKeepsAnswers(t *testing.T) {
	big := strings.Repeat("a", maxBody)
	tr := orderlyTransport{roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{"A": {"b"}}, Body: io.NopCloser(strings.NewReader(big)), Request: r}, nil
	}), slog.New(slog.DiscardHandler)}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.1password.com", nil)
	require.NoError(t, err)

	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)

	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.Equal(t, "b", resp.Header.Get("A"))
	require.Equal(t, maxBody, strings.Count(string(body), "a"), "a body at the limit must pass unchanged")
}

func TestOrderlyTransportLeavesOthersAlone(t *testing.T) {
	want := errors.New("no route to host")
	tr := orderlyTransport{roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, want }), slog.New(slog.DiscardHandler)}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)

	resp, err := tr.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}

	require.ErrorIs(t, err, want)
}
