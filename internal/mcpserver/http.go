package mcpserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
)

// NewToken returns a new random bearer token and its SHA-256 hex digest.
func NewToken() (token, digest string, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	token = "afa_" + base64.RawURLEncoding.EncodeToString(b[:])
	return token, HashToken(token), nil
}

// HashToken hashes a bearer token for storage/comparison.
func HashToken(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

// ErrNotLoopback is returned for non-loopback listen addresses.
var ErrNotLoopback = errors.New("the HTTP transport only listens on loopback addresses (127.0.0.1 or ::1); remote exposure is not supported")

// CheckLoopback validates a listen address.
func CheckLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return ErrNotLoopback
	}
	return nil
}

type ctxKey struct{}

// HTTPHandler authenticates each request by bearer token and routes it to
// a per-client MCP server. Sessions are stateless: every request is
// authenticated independently, so one client can never ride on another
// client's session.
func HTTPHandler(svc *fsops.Service, loader *config.Loader, listenAddr string, maxBody int64) http.Handler {
	var mu sync.Mutex
	servers := map[string]*mcp.Server{}
	getServer := func(r *http.Request) *mcp.Server {
		id, _ := r.Context().Value(ctxKey{}).(string)
		if id == "" {
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		if s, ok := servers[id]; ok {
			return s
		}
		s := New(svc, id, "http")
		servers[id] = s
		return s
	}
	h := mcp.NewStreamableHTTPHandler(getServer, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, MaxRequestBodyBytes: maxBody})
	_, port, _ := net.SplitHostPort(listenAddr)
	allowedHosts := map[string]bool{"127.0.0.1:" + port: true, "localhost:" + port: true, "[::1]:" + port: true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowedHosts[strings.ToLower(r.Host)] {
			http.Error(w, "forbidden host", http.StatusForbidden) // DNS-rebinding protection
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || !allowedHosts[strings.ToLower(u.Host)] {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		id := authenticate(loader, r.Header.Get("Authorization"))
		if id == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ai-filesystem-access"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
	})
}

func authenticate(loader *config.Loader, header string) string {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || tok == "" || len(tok) > 256 {
		return ""
	}
	cfg, err := loader.Get()
	if err != nil {
		return ""
	}
	digest := HashToken(tok)
	found := ""
	for id, cl := range cfg.Clients {
		if cl == nil {
			continue
		}
		for _, t := range cl.HTTPTokens {
			if subtle.ConstantTimeCompare([]byte(t.SHA256), []byte(digest)) == 1 {
				found = id
			}
		}
	}
	return found
}

// ServeHTTP runs the loopback HTTP transport until ctx is cancelled.
func ServeHTTP(ctx context.Context, svc *fsops.Service, loader *config.Loader, addr string, maxBody int64) error {
	if err := CheckLoopback(addr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: HTTPHandler(svc, loader, ln.Addr().String(), maxBody), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	fmt.Fprintf(errWriter, "ai-filesystem-access: listening on http://%s/ (loopback only, bearer-token authentication)\n", ln.Addr())
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
