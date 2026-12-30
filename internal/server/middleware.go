package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"one-time-secret/internal/models"
)

const sessionCookieName = "sid"
const sessionDuration = 7 * 24 * time.Hour

type rateLimiter struct {
	mu      sync.Mutex
	clients map[string]*clientBucket
	rate    int
	window  time.Duration
}

type clientBucket struct {
	tokens    int
	lastCheck time.Time
}

func newRateLimiter(rate int, window time.Duration) *rateLimiter {
	rl := &rateLimiter{
		clients: make(map[string]*clientBucket),
		rate:    rate,
		window:  window,
	}

	go func() {
		ticker := time.NewTicker(window * 2)
		for range ticker.C {
			rl.mu.Lock()
			now := time.Now()
			for ip, bucket := range rl.clients {
				if now.Sub(bucket.lastCheck) > window*2 {
					delete(rl.clients, ip)
				}
			}
			rl.mu.Unlock()
		}
	}()

	return rl
}

func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	b, exists := rl.clients[ip]
	if !exists {
		rl.clients[ip] = &clientBucket{
			tokens:    rl.rate - 1,
			lastCheck: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastCheck)
	b.lastCheck = now
	addedTokens := int(float64(elapsed) / float64(rl.window) * float64(rl.rate))
	if addedTokens > 0 {
		b.tokens += addedTokens
		if b.tokens > rl.rate {
			b.tokens = rl.rate
		}
	}

	if b.tokens > 0 {
		b.tokens--
		return true
	}
	return false
}

func getClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return strings.TrimSpace(xri)
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func (s *Server) clientHash(r *http.Request) string {
	ip := getClientIP(r)
	h := sha256.New()
	h.Write(s.cryptoKey)
	h.Write([]byte(ip))
	return hex.EncodeToString(h.Sum(nil))[:12]
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, models.ErrorResponse{
		Error:   code,
		Message: message,
	})
}

func checkOrigin(r *http.Request) bool {
	if r.Method != http.MethodPost && r.Method != http.MethodPatch && r.Method != http.MethodDelete {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if r.Host == "" {
		return true
	}
	return strings.EqualFold(u.Host, r.Host)
}

func originCheckMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !checkOrigin(r) {
			writeError(w, http.StatusForbidden, "bad_origin", "Заголовок Origin не совпадает с Host")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimitMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkOrigin(r) {
			writeError(w, http.StatusForbidden, "bad_origin", "Заголовок Origin не совпадает с Host")
			return
		}
		ip := getClientIP(r)
		if !s.limiter.allow(ip) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "Слишком много запросов, повторите позже")
			return
		}
		next(w, r)
	}
}

func (s *Server) createSessionToken(userID int, expiresAt time.Time) string {
	raw := fmt.Sprintf("%d.%d", userID, expiresAt.UTC().Unix())
	payload := base64.RawURLEncoding.EncodeToString([]byte(raw))
	mac := hmac.New(sha256.New, s.sessionKey)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

func (s *Server) parseSessionToken(token string) (int, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return 0, false
	}
	payload, sig := parts[0], parts[1]

	mac := hmac.New(sha256.New, s.sessionKey)
	mac.Write([]byte(payload))
	expectedSig, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(mac.Sum(nil), expectedSig) {
		return 0, false
	}

	rawBytes, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return 0, false
	}
	fields := strings.Split(string(rawBytes), ".")
	if len(fields) != 2 {
		return 0, false
	}
	userID, err1 := strconv.Atoi(fields[0])
	expUnix, err2 := strconv.ParseInt(fields[1], 10, 64)
	if err1 != nil || err2 != nil || userID <= 0 {
		return 0, false
	}
	if time.Now().UTC().Unix() > expUnix {
		return 0, false
	}
	return userID, true
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, userID int) {
	expiresAt := time.Now().UTC().Add(sessionDuration)
	token := s.createSessionToken(userID, expiresAt)
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   int(sessionDuration.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) currentUser(r *http.Request) *models.User {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	userID, ok := s.parseSessionToken(c.Value)
	if !ok {
		return nil
	}
	u, err := s.db.GetUserByID(r.Context(), userID)
	if err != nil || u == nil || !u.IsActive {
		return nil
	}
	return u
}

func (s *Server) requireAuth(next func(w http.ResponseWriter, r *http.Request, user *models.User)) http.HandlerFunc {
	return s.rateLimitMiddleware(func(w http.ResponseWriter, r *http.Request) {
		user := s.currentUser(r)
		if user == nil {
			writeError(w, http.StatusUnauthorized, "auth_required", "Требуется вход в систему")
			return
		}
		next(w, r, user)
	})
}

func (s *Server) requireAdmin(next func(w http.ResponseWriter, r *http.Request, user *models.User)) http.HandlerFunc {
	return s.rateLimitMiddleware(func(w http.ResponseWriter, r *http.Request) {
		user := s.currentUser(r)
		if user == nil || user.Role != "admin" {
			writeError(w, http.StatusForbidden, "forbidden", "Доступ разрешён только администратору")
			return
		}
		next(w, r, user)
	})
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; media-src 'self' blob:; worker-src 'self'; manifest-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}
