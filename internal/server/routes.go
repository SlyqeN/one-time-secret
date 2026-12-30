package server

import (
	"io/fs"
	"net/http"
	"strings"
)

func (s *Server) serveIndexHTML(w http.ResponseWriter, r *http.Request) {
	indexFile, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(indexFile)
}

func (s *Server) routes() {
	// Public & Secret endpoints
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/config", s.rateLimitMiddleware(s.handleConfig))
	s.mux.HandleFunc("POST /api/v1/secret", s.rateLimitMiddleware(s.handleCreateSecret))
	s.mux.HandleFunc("GET /api/v1/secret/{slug}/status", s.rateLimitMiddleware(s.handleStatus))
	s.mux.HandleFunc("POST /api/v1/secret/{slug}", s.rateLimitMiddleware(s.handleGetSecret))
	s.mux.HandleFunc("DELETE /api/v1/secret/{slug}", s.rateLimitMiddleware(s.handleBurnSecret))
	s.mux.HandleFunc("POST /api/v1/secret/{slug}/burn", s.rateLimitMiddleware(s.handleBurnSecret))

	// Auth endpoints
	s.mux.HandleFunc("POST /api/v1/auth/register", s.rateLimitMiddleware(s.handleAuthRegister))
	s.mux.HandleFunc("POST /api/v1/auth/login", s.rateLimitMiddleware(s.handleAuthLogin))
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.rateLimitMiddleware(s.handleAuthLogout))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.rateLimitMiddleware(s.handleAuthMe))

	// User endpoints (/api/v1/my/*)
	s.mux.HandleFunc("GET /api/v1/my/secrets", s.requireAuth(s.handleMySecrets))
	s.mux.HandleFunc("DELETE /api/v1/my/secrets/{slug}", s.requireAuth(s.handleMyBurnSecret))
	s.mux.HandleFunc("GET /api/v1/my/secrets/{slug}/events", s.requireAuth(s.handleMySecretEvents))

	// Admin endpoints (/api/v1/admin/*)
	s.mux.HandleFunc("GET /api/v1/admin/stats", s.requireAdmin(s.handleAdminStats))
	s.mux.HandleFunc("GET /api/v1/admin/secrets", s.requireAdmin(s.handleAdminListSecrets))
	s.mux.HandleFunc("DELETE /api/v1/admin/secrets/{slug}", s.requireAdmin(s.handleAdminBurnSecret))

	s.mux.HandleFunc("GET /api/v1/admin/users", s.requireAdmin(s.handleAdminListUsers))
	s.mux.HandleFunc("POST /api/v1/admin/users", s.requireAdmin(s.handleAdminCreateUser))
	s.mux.HandleFunc("PATCH /api/v1/admin/users/{id}", s.requireAdmin(s.handleAdminUpdateUser))
	s.mux.HandleFunc("DELETE /api/v1/admin/users/{id}", s.requireAdmin(s.handleAdminDeleteUser))

	s.mux.HandleFunc("GET /api/v1/admin/policies", s.requireAdmin(s.handleAdminListPolicies))
	s.mux.HandleFunc("POST /api/v1/admin/policies", s.requireAdmin(s.handleAdminCreatePolicy))
	s.mux.HandleFunc("PATCH /api/v1/admin/policies/{id}", s.requireAdmin(s.handleAdminUpdatePolicy))
	s.mux.HandleFunc("DELETE /api/v1/admin/policies/{id}", s.requireAdmin(s.handleAdminDeletePolicy))

	s.mux.HandleFunc("GET /api/v1/admin/events", s.requireAdmin(s.handleAdminListEvents))
	s.mux.HandleFunc("GET /api/v1/admin/dictionaries", s.requireAdmin(s.handleAdminDictionaries))

	s.mux.HandleFunc("GET /api/v1/admin/reports/export.xlsx", s.requireAdmin(s.handleAdminExportXLSX))
	s.mux.HandleFunc("GET /api/v1/admin/reports/export.csv", s.requireAdmin(s.handleAdminExportCSV))

	// Direct secret URL routing (serves Web UI)
	s.mux.HandleFunc("GET /secret/{slug}", s.serveIndexHTML)
	s.mux.HandleFunc("GET /s/{slug}", s.serveIndexHTML)

	// Static Web UI Files (Embedded)
	sub, err := fs.Sub(webFS, "web")
	if err == nil {
		fileServer := http.FileServer(http.FS(sub))
		s.mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			if path == "/sw.js" || strings.HasSuffix(path, "/sw.js") {
				w.Header().Set("Cache-Control", "no-cache")
				w.Header().Set("Service-Worker-Allowed", "/")
				w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			} else if strings.HasSuffix(path, ".webmanifest") {
				w.Header().Set("Content-Type", "application/manifest+json")
			} else if strings.HasSuffix(path, ".js") {
				w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			}
			fileServer.ServeHTTP(w, r)
		})
	}
}
