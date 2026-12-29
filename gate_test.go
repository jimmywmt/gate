// File: gate_test.go
// Responsibilities: regression tests for middleware chaining, route grouping,
// CORS origin handling, and panic recovery.
// Spec mapping: verifies the Group prefix/method bug fix and the CORS
// multi-origin/wildcard behavior contract documented in gate.go.
// Notes: tests use only the standard library's net/http/httptest package.
package gate

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// TestChainOrder verifies Chain executes middlewares first-to-last and ends at
// the wrapped handler.
func TestChainOrder(t *testing.T) {
	var got []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, "handler")
	})
	middleware := func(name string) Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = append(got, name)
				next.ServeHTTP(w, r)
			})
		}
	}

	Chain(handler, middleware("first"), middleware("second")).ServeHTTP(
		httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/", nil),
	)

	want := []string{"first", "second", "handler"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("execution order = %v, want %v", got, want)
	}
}

// TestGroupSupportsMethodPatternsAndPrefixes verifies Group inserts the prefix
// between an optional HTTP method and the path, and normalizes boundary slashes.
func TestGroupSupportsMethodPatternsAndPrefixes(t *testing.T) {
	mux := http.NewServeMux()
	var got []string
	shared := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = append(got, "shared")
			next.ServeHTTP(w, r)
		})
	}
	extra := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = append(got, "extra")
			next.ServeHTTP(w, r)
		})
	}
	group := Group(mux, "/api/", shared)

	group("GET /health", func(w http.ResponseWriter, r *http.Request) {
		got = append(got, "health")
		w.WriteHeader(http.StatusNoContent)
	}, extra)

	group("/items", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("GET /api/health status = %d, want %d", rr.Code, http.StatusNoContent)
	}
	want := []string{"shared", "extra", "health"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("middleware/handler order = %v, want %v", got, want)
	}

	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/health", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/health status = %d, want %d", rr.Code, http.StatusMethodNotAllowed)
	}

	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/items", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/items status = %d, want %d", rr.Code, http.StatusOK)
	}
}

// TestGroupDoesNotMutateCallerSlice verifies Group copies middleware slices and
// does not overwrite the spare capacity of the caller's slice.
func TestGroupDoesNotMutateCallerSlice(t *testing.T) {
	base := make([]Middleware, 0, 4)
	base = append(base, func(next http.Handler) http.Handler { return next })

	full := base[:cap(base)]
	mux := http.NewServeMux()
	group := Group(mux, "/api", base...)
	group("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}, func(next http.Handler) http.Handler { return next })

	if full[1] != nil {
		t.Fatalf("Group mutated caller slice backing array: full[1] = %v", full[1])
	}
}

// TestCORSMiddlewareAllowsExactOrigin verifies the middleware returns only the
// matched origin, adds Vary: Origin, and propagates credentials when configured.
func TestCORSMiddlewareAllowsExactOrigin(t *testing.T) {
	var called bool
	handler := CORSMiddleware(CORSConfig{
		AllowedOrigins: []string{"https://a.example", "https://b.example"},
		AllowedMethods: []string{http.MethodGet, http.MethodPost, http.MethodOptions},
		AllowedHeaders: []string{"Content-Type"},
		AllowCreds:     true,
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://b.example")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if !called {
		t.Fatal("next handler was not called")
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "https://b.example" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, "https://b.example")
	}
	if got := rr.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("Vary = %q, want %q", got, "Origin")
	}
	if got := rr.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("Access-Control-Allow-Credentials = %q, want true", got)
	}
}

// TestCORSMiddlewareRejectsDisallowedOrigin verifies disallowed origins receive
// no CORS headers while normal requests still reach the handler.
func TestCORSMiddlewareRejectsDisallowedOrigin(t *testing.T) {
	var called bool
	handler := CORSMiddleware(CORSConfig{
		AllowedOrigins: []string{"https://a.example"},
		AllowedMethods: []string{http.MethodGet},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Origin", "https://evil.example")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if !called {
		t.Fatal("next handler was not called")
	}
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want empty", got)
	}
}

// TestCORSMiddlewareHandlesPreflight verifies preflight requests terminate with
// 204 No Content and include the configured CORS headers.
func TestCORSMiddlewareHandlesPreflight(t *testing.T) {
	var called bool
	handler := CORSMiddleware(CORSConfig{
		AllowedOrigins: []string{"https://a.example"},
		AllowedMethods: []string{http.MethodGet, http.MethodPost},
		AllowedHeaders: []string{"Content-Type", "Authorization"},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))

	req := httptest.NewRequest(http.MethodOptions, "/api/products", nil)
	req.Header.Set("Origin", "https://a.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want %d", rr.Code, http.StatusNoContent)
	}
	if called {
		t.Fatal("preflight request reached the next handler")
	}
	if got := rr.Header().Get("Access-Control-Allow-Methods"); got != "GET, POST" {
		t.Fatalf("Access-Control-Allow-Methods = %q, want %q", got, "GET, POST")
	}
}

// TestCORSWildcardWithCredentialsPanics verifies the invalid combination of a
// wildcard origin with credentials fails fast during construction.
func TestCORSWildcardWithCredentialsPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("CORSMiddleware did not panic for wildcard origin with credentials")
		}
	}()
	_ = CORSMiddleware(CORSConfig{
		AllowedOrigins: []string{"*"},
		AllowCreds:     true,
	})
}

// TestRecoveryMiddlewareReturnsInternalServerError verifies panics are converted
// into a 500 response and the next handler is not resumed.
func TestRecoveryMiddlewareReturnsInternalServerError(t *testing.T) {
	handler := RecoveryMiddleware(RecoveryConfig{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	}))

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/panic", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want %d", rr.Code, http.StatusInternalServerError)
	}
}
