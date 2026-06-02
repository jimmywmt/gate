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

type Middleware func(http.Handler) http.Handler

func Chain(h http.Handler, middlewares ...Middleware) http.Handler {
	for i := len(middlewares) - 1; i >= 0; i-- {
		h = middlewares[i](h)
	}
	return h
}

type ErrorHandler func(w http.ResponseWriter, r *http.Request, status int, msg string)

var defaultErrorHandler = func(w http.ResponseWriter, r *http.Request, status int, msg string) {
	http.Error(w, msg, status)
}

type AuthConfig[T any] struct {
	JWTSecret    []byte
	ContextKey   any
	Extractor    func(claims jwt.MapClaims) (T, bool)
	ErrorHandler ErrorHandler
}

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

type CORSConfig struct {
	AllowedOrigins []string
	AllowedMethods []string
	AllowedHeaders []string
	AllowCreds     bool
}

func CORSMiddleware(cfg CORSConfig) Middleware {
	origins := strings.Join(cfg.AllowedOrigins, ", ")
	methods := strings.Join(cfg.AllowedMethods, ", ")
	headers := strings.Join(cfg.AllowedHeaders, ", ")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if origins != "" {
				w.Header().Set("Access-Control-Allow-Origin", origins)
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

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusOK)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type RecoveryConfig struct {
	Logger       *slog.Logger
	ErrorHandler ErrorHandler
}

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

func Group(
	mux *http.ServeMux,
	prefix string,
	middlewares ...Middleware,
) func(string, http.HandlerFunc, ...Middleware) {
	return func(pattern string, handlerFunc http.HandlerFunc, extraMiddlewares ...Middleware) {
		allMiddlewares := append(middlewares, extraMiddlewares...)
		mux.Handle(prefix+pattern, Chain(handlerFunc, allMiddlewares...))
	}
}
