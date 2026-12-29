// Package gate provides lightweight middleware helpers for Go's standard
// net/http stack. It intentionally avoids heavy frameworks and keeps native
// http.ServeMux routing.
//
// File: gate.go
// Responsibilities: middleware chaining, generic JWT authentication and
// authorization, CORS handling, panic recovery, and route grouping.
// Data flow: handlers are wrapped with Middleware values via Chain or Group;
// requests pass through the middleware chain and then reach the final handler.
//
// Important invariants:
//   - Middleware never parses or mutates request bodies.
//   - Chain(h, m1, m2) executes m1 first, then m2, then h.
//   - Authentication failures are delegated to an ErrorHandler; the default
//     handler uses http.Error with a plain-text response.
package gate

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// Middleware wraps an http.Handler with additional behavior.
type Middleware func(http.Handler) http.Handler

// Chain wraps h with middlewares in order; Chain(h, m1, m2) runs m1 -> m2 -> h.
func Chain(h http.Handler, middlewares ...Middleware) http.Handler {
	for i := len(middlewares) - 1; i >= 0; i-- {
		h = middlewares[i](h)
	}
	return h
}

// ErrorHandler writes an authentication or authorization failure response.
// REST APIs should provide a JSON error handler; the default writes plain text.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, status int, msg string)

var defaultErrorHandler ErrorHandler = func(w http.ResponseWriter, r *http.Request, status int, msg string) {
	http.Error(w, msg, status)
}

// AuthConfig configures AuthMiddleware.
//
// JWTSecret, ContextKey, and Extractor are expected to be provided by callers.
// Tokens are read from the Authorization header using the Bearer scheme.
type AuthConfig[T any] struct {
	// JWTSecret is the HMAC key used to verify token signatures.
	JWTSecret []byte

	// ContextKey is the request context key used to store T. Callers must use
	// the same key to read the claim downstream; a private typed key is safest.
	ContextKey any

	// Extractor converts jwt.MapClaims into the application claim type T and
	// returns false when required claims are missing or invalid.
	Extractor func(claims jwt.MapClaims) (T, bool)

	// ErrorHandler writes the response for missing or invalid credentials.
	// When nil, the default plain-text http.Error handler is used.
	ErrorHandler ErrorHandler
}

// AuthMiddleware returns middleware that validates a Bearer JWT and stores the
// extracted claim T in the request context under cfg.ContextKey.
//
// Missing or malformed headers, invalid signatures, invalid/expired tokens, and
// Extractor failure respond with 401 through cfg.ErrorHandler. Valid tokens call
// the next handler with the claim in its context.
func AuthMiddleware[T any](cfg AuthConfig[T]) Middleware {
	if cfg.ErrorHandler == nil {
		cfg.ErrorHandler = defaultErrorHandler
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				cfg.ErrorHandler(w, r, http.StatusUnauthorized, "Missing authorization token")
				return
			}

			parts := strings.Split(authHeader, " ")
			if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
				cfg.ErrorHandler(w, r, http.StatusUnauthorized, "Invalid authorization format")
				return
			}

			token, err := jwt.Parse(parts[1], func(t *jwt.Token) (interface{}, error) {
				if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
					return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
				}
				return cfg.JWTSecret, nil
			})

			if err != nil || !token.Valid {
				cfg.ErrorHandler(w, r, http.StatusUnauthorized, "Invalid or expired token")
				return
			}

			claims, ok := token.Claims.(jwt.MapClaims)
			if !ok {
				cfg.ErrorHandler(w, r, http.StatusUnauthorized, "Failed to parse token claims")
				return
			}

			userClaim, ok := cfg.Extractor(claims)
			if !ok {
				cfg.ErrorHandler(w, r, http.StatusUnauthorized, "Failed to extract user data")
				return
			}

			ctx := context.WithValue(r.Context(), cfg.ContextKey, userClaim)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AuthorizeMiddleware returns middleware that allows a request only when the
// claim T stored under contextKey satisfies assert.
//
// Missing claim values respond with 401; a false assert result responds with
// 403. errHandler may be nil, in which case the default plain-text handler is
// used. T must match the dynamic type stored by AuthMiddleware.
func AuthorizeMiddleware[T any](
	contextKey any,
	assert func(T) bool,
	errHandler ErrorHandler,
) Middleware {
	if errHandler == nil {
		errHandler = defaultErrorHandler
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claim, ok := r.Context().Value(contextKey).(T)
			if !ok {
				errHandler(w, r, http.StatusUnauthorized, "Unauthorized status")
				return
			}
			if !assert(claim) {
				errHandler(w, r, http.StatusForbidden, "Permission denied")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CORSConfig configures CORSMiddleware.
//
// AllowedOrigins is an exact-match allowlist such as
// []string{"https://erp.example.com"}. A single "*" allows every origin but
// cannot be combined with AllowCreds=true; doing so panics. Empty slices omit
// their corresponding Access-Control-Allow-* header.
type CORSConfig struct {
	// AllowedOrigins lists exact origins, or []string{"*"} for public APIs
	// that do not use credentials.
	AllowedOrigins []string

	// AllowedMethods populates Access-Control-Allow-Methods, for example
	// []string{"GET", "POST", "OPTIONS"}.
	AllowedMethods []string

	// AllowedHeaders populates Access-Control-Allow-Headers, for example
	// []string{"Content-Type", "Authorization"}.
	AllowedHeaders []string

	// AllowCreds enables Access-Control-Allow-Credentials for allowed origins.
	// It requires an exact origin allowlist.
	AllowCreds bool
}

// CORSMiddleware returns middleware that applies CORS headers only when the
// request Origin matches cfg.AllowedOrigins (or the wildcard "*").
//
// It adds "Vary: Origin" for exact matching, short-circuits preflight OPTIONS
// requests with 204 No Content, and never joins multiple origins into one
// Access-Control-Allow-Origin header. Disallowed origins receive no CORS
// headers; non-preflight requests still reach the next handler. Construction
// panics if "*" is combined with AllowCreds=true.
func CORSMiddleware(cfg CORSConfig) Middleware {
	wildcard := false
	for _, origin := range cfg.AllowedOrigins {
		if origin == "*" {
			wildcard = true
			break
		}
	}
	if wildcard && cfg.AllowCreds {
		panic("gate: CORS wildcard origin cannot be combined with AllowCreds")
	}

	methods := strings.Join(cfg.AllowedMethods, ", ")
	headers := strings.Join(cfg.AllowedHeaders, ", ")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin == "" {
				next.ServeHTTP(w, r)
				return
			}

			allowed := wildcard
			if !allowed {
				w.Header().Add("Vary", "Origin")
				for _, candidate := range cfg.AllowedOrigins {
					if candidate == origin {
						allowed = true
						break
					}
				}
			}

			if allowed {
				if wildcard {
					w.Header().Set("Access-Control-Allow-Origin", "*")
				} else {
					w.Header().Set("Access-Control-Allow-Origin", origin)
				}
				if methods != "" {
					w.Header().Set("Access-Control-Allow-Methods", methods)
				}
				if headers != "" {
					w.Header().Set("Access-Control-Allow-Headers", headers)
				}
				if cfg.AllowCreds {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}

			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RecoveryConfig configures RecoveryMiddleware.
type RecoveryConfig struct {
	// Logger receives the panic value and stack trace. Defaults to slog.Default().
	Logger *slog.Logger

	// ErrorHandler writes the 500 response after a panic. Defaults to the
	// plain-text http.Error handler. If the wrapped handler already wrote a
	// response, the original status remains on the wire; use a buffered
	// response writer in callers that require atomic error responses.
	ErrorHandler ErrorHandler
}

// RecoveryMiddleware returns middleware that recovers panics from downstream
// handlers, logs the panic value and stack trace, and responds with 500 through
// cfg.ErrorHandler (or the default handler).
//
// It should normally be the outermost middleware so panics in other middleware
// are also recovered. The recovered request is considered handled.
func RecoveryMiddleware(cfg RecoveryConfig) Middleware {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ErrorHandler == nil {
		cfg.ErrorHandler = defaultErrorHandler
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if err := recover(); err != nil {
					stack := make([]byte, 2048)
					length := runtime.Stack(stack, false)
					cfg.Logger.Error(
						"panic recovered in http middleware",
						slog.Any("error", err),
						slog.String("path", r.URL.Path),
						slog.String("stack", string(stack[:length])),
					)
					cfg.ErrorHandler(w, r, http.StatusInternalServerError, "Internal Server Error")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// Group registers routes on mux under a shared path prefix with shared
// middlewares and optional per-route middlewares.
//
// pattern may be a path ("/health") or a Go 1.22 method pattern
// ("GET /health"); in the latter case the prefix is inserted between the
// method and the path ("GET /api/health"). prefix should start with "/".
// Middlewares run in this order: shared middlewares, extraMiddlewares, handler.
// Middleware slices are copied so later append operations cannot mutate the
// caller's backing array.
func Group(
	mux *http.ServeMux,
	prefix string,
	middlewares ...Middleware,
) func(string, http.HandlerFunc, ...Middleware) {
	base := append([]Middleware(nil), middlewares...)

	return func(pattern string, handlerFunc http.HandlerFunc, extraMiddlewares ...Middleware) {
		allMiddlewares := append(append([]Middleware(nil), base...), extraMiddlewares...)
		mux.Handle(joinGroupPattern(prefix, pattern), Chain(handlerFunc, allMiddlewares...))
	}
}

// joinGroupPattern inserts prefix into a path or method pattern while
// preserving an optional leading HTTP method.
func joinGroupPattern(prefix, pattern string) string {
	method, path, ok := strings.Cut(pattern, " ")
	if ok && path != "" {
		return method + " " + joinPath(prefix, path)
	}
	return joinPath(prefix, pattern)
}

// joinPath joins prefix and path with exactly one slash at the boundary.
func joinPath(prefix, path string) string {
	if prefix == "" {
		return path
	}
	return strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(path, "/")
}
