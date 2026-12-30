package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"one-time-secret/internal/database"
	"one-time-secret/internal/models"
)

func setupTestServer(t *testing.T) (*Server, *database.DB) {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL must point to a dedicated disposable database; setup drops tables")
	}

	db, err := database.New(dbURL)
	if err != nil {
		t.Fatalf("failed to connect to test database: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
	})

	ctx := context.Background()
	dropSQL := `
		DROP TABLE IF EXISTS access_events CASCADE;
		DROP TABLE IF EXISTS event_types CASCADE;
		DROP TABLE IF EXISTS secret_payloads CASCADE;
		DROP TABLE IF EXISTS secrets CASCADE;
		DROP TABLE IF EXISTS secret_statuses CASCADE;
		DROP TABLE IF EXISTS ttl_policies CASCADE;
		DROP TABLE IF EXISTS users CASCADE;
		DROP TABLE IF EXISTS roles CASCADE;
	`
	if _, err := db.ExecContext(ctx, dropSQL); err != nil {
		t.Fatalf("failed cleaning test db: %v", err)
	}

	db.SetAdminCredentials("admin", "admin12345")
	if err := db.InitSchema(ctx); err != nil {
		t.Fatalf("InitSchema failed: %v", err)
	}

	srv := New(db, []byte("0123456789abcdef0123456789abcdef"))
	return srv, db
}

func doJSONRequest(t *testing.T, h http.Handler, method, path string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case []byte:
			reader = bytes.NewReader(v)
		case string:
			reader = strings.NewReader(v)
		default:
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal error: %v", err)
			}
			reader = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func findSessionCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == "sid" {
			return c
		}
	}
	return nil
}

func TestHandleHealth(t *testing.T) {
	srv, _ := setupTestServer(t)

	rec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/health", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	if rec.Body.String() != "OK" {
		t.Fatalf("expected OK, got %s", rec.Body.String())
	}
}

func TestLegacyMigrationAndConfig(t *testing.T) {
	srv, db := setupTestServer(t)
	ctx := context.Background()

	// Simulate legacy v1 1-table schema
	_, err := db.ExecContext(ctx, `
		DROP TABLE IF EXISTS access_events, event_types, secret_payloads, secrets, secret_statuses, ttl_policies, users, roles CASCADE;
		CREATE TABLE secrets (
			slug VARCHAR(255) PRIMARY KEY,
			encrypted_data TEXT NOT NULL,
			password_hash VARCHAR(255) NOT NULL,
			failed_attempts INT DEFAULT 0 NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL
		);
	`)
	if err != nil {
		t.Fatalf("failed creating legacy schema: %v", err)
	}

	if err := db.InitSchema(ctx); err != nil {
		t.Fatalf("InitSchema migration failed: %v", err)
	}

	rec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/config", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/v1/config, got %d", rec.Code)
	}
	var cfgResp models.ConfigResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("failed decoding config response: %v", err)
	}
	if len(cfgResp.Policies) != 4 {
		t.Fatalf("expected 4 seeded TTL policies, got %d", len(cfgResp.Policies))
	}
	if cfgResp.MaxPayloadBytes != 4194304 {
		t.Fatalf("expected max_payload_bytes=4194304, got %d", cfgResp.MaxPayloadBytes)
	}
}

func TestCreateAndGetSecret_Success(t *testing.T) {
	srv, _ := setupTestServer(t)

	rec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data:     "super-secret-data",
		Password: "password123",
		TTL:      60,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected status 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var createResp models.CreateSecretResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if createResp.Slug == "" || createResp.ExpiresAt == "" {
		t.Fatalf("expected slug and expires_at, got %+v", createResp)
	}

	// Status check
	recStatus := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/secret/"+createResp.Slug+"/status", nil)
	if recStatus.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", recStatus.Code)
	}
	var statusResp models.SecretStatusResponse
	_ = json.Unmarshal(recStatus.Body.Bytes(), &statusResp)
	if !statusResp.HasPassword {
		t.Fatal("expected has_password=true")
	}

	// Get secret with correct password
	recGet := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/"+createResp.Slug, models.GetSecretRequest{
		Password: "password123",
	})
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", recGet.Code, recGet.Body.String())
	}

	var secResp models.SecretResponse
	if err := json.Unmarshal(recGet.Body.Bytes(), &secResp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if secResp.Data != "super-secret-data" {
		t.Fatalf("expected 'super-secret-data', got %s", secResp.Data)
	}
}

func TestGetSecret_OneTimeReadOnly(t *testing.T) {
	srv, _ := setupTestServer(t)

	rec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data:     "one-time-only",
		Password: "pass",
	})
	var createResp models.CreateSecretResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &createResp)

	// First read
	recGet1 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/"+createResp.Slug, models.GetSecretRequest{Password: "pass"})
	if recGet1.Code != http.StatusOK {
		t.Fatalf("expected 200 on first read, got %d", recGet1.Code)
	}

	// Second read -> 404
	recGet2 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/"+createResp.Slug, models.GetSecretRequest{Password: "pass"})
	if recGet2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on second read, got %d", recGet2.Code)
	}
}

func TestGetSecret_WrongPassword(t *testing.T) {
	srv, _ := setupTestServer(t)

	rec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data:     "secret-content",
		Password: "correct-password",
	})
	var createResp models.CreateSecretResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &createResp)

	recGet := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/"+createResp.Slug, models.GetSecretRequest{Password: "wrong-password"})
	if recGet.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401 Unauthorized, got %d", recGet.Code)
	}
	var errResp models.ErrorResponse
	_ = json.Unmarshal(recGet.Body.Bytes(), &errResp)
	if errResp.Error != "wrong_password" || errResp.AttemptsLeft == nil || *errResp.AttemptsLeft != 2 {
		t.Fatalf("unexpected wrong_password response: %+v", errResp)
	}
}

func TestGetSecret_DestroyedAfterThreeFailedAttempts(t *testing.T) {
	srv, _ := setupTestServer(t)

	rec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data:     "top-secret",
		Password: "real-password",
	})
	var createResp models.CreateSecretResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &createResp)

	// Attempt 1 -> 401 (attempts_left=2)
	w1 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/"+createResp.Slug, models.GetSecretRequest{Password: "bad-pass"})
	if w1.Code != http.StatusUnauthorized {
		t.Fatalf("attempt 1: expected 401, got %d", w1.Code)
	}

	// Attempt 2 -> 401 (attempts_left=1)
	w2 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/"+createResp.Slug, models.GetSecretRequest{Password: "bad-pass"})
	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("attempt 2: expected 401, got %d", w2.Code)
	}

	// Attempt 3 -> 403 Forbidden (locked)
	w3 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/"+createResp.Slug, models.GetSecretRequest{Password: "bad-pass"})
	if w3.Code != http.StatusForbidden {
		t.Fatalf("attempt 3: expected 403 Forbidden, got %d", w3.Code)
	}

	// Subsequent attempt with right password -> 404 Not Found
	w4 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/"+createResp.Slug, models.GetSecretRequest{Password: "real-password"})
	if w4.Code != http.StatusNotFound {
		t.Fatalf("attempt 4: expected 404 Not Found, got %d", w4.Code)
	}
}

func TestGetSecret_NotFound(t *testing.T) {
	srv, _ := setupTestServer(t)

	rec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/nonexistent", models.GetSecretRequest{Password: "pass"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected status 404, got %d", rec.Code)
	}
}

func TestCreateSecret_Validation(t *testing.T) {
	srv, _ := setupTestServer(t)

	// Bad JSON
	rec1 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", []byte("{invalid-json"))
	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad JSON, got %d", rec1.Code)
	}

	// Empty data
	rec2 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{Data: ""})
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty data, got %d", rec2.Code)
	}

	// Password > 72 bytes
	rec3 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data:     "hello",
		Password: strings.Repeat("a", 73),
	})
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for password > 72 bytes, got %d", rec3.Code)
	}

	// Data > 4 MB -> 413
	rec4 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data: strings.Repeat("A", MaxPayloadBytes+10),
	})
	if rec4.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for data > 4MB, got %d", rec4.Code)
	}
}

func TestBurnSecret_AndExpiryWorker(t *testing.T) {
	srv, db := setupTestServer(t)

	rec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data: "will-be-burned",
	})
	var createResp models.CreateSecretResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &createResp)

	// Burn via DELETE
	burnRec := doJSONRequest(t, srv.Handler(), http.MethodDelete, "/api/v1/secret/"+createResp.Slug, nil)
	if burnRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on burn, got %d", burnRec.Code)
	}

	// Verify it cannot be retrieved
	getRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret/"+createResp.Slug, []byte("{}"))
	if getRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after burn, got %d", getRec.Code)
	}

	// Create secret and expire it via worker
	rec2 := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data: "will-expire",
	})
	var expResp models.CreateSecretResponse
	_ = json.Unmarshal(rec2.Body.Bytes(), &expResp)

	_, err := db.ExecContext(context.Background(), `UPDATE secrets SET expires_at = NOW() - INTERVAL '1 minute' WHERE slug = $1;`, expResp.Slug)
	if err != nil {
		t.Fatalf("failed updating expires_at: %v", err)
	}

	expiredCount, err := db.ExpireOverdueSecrets(context.Background())
	if err != nil {
		t.Fatalf("ExpireOverdueSecrets failed: %v", err)
	}
	if expiredCount != 1 {
		t.Fatalf("expected 1 expired secret, got %d", expiredCount)
	}

	statusRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/secret/"+expResp.Slug+"/status", nil)
	if statusRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for expired secret status, got %d", statusRec.Code)
	}
}

func TestAuthAndUserCabinetFlow(t *testing.T) {
	srv, _ := setupTestServer(t)

	// Unauthenticated /api/v1/auth/me -> 401
	meUnauth := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/auth/me", nil)
	if meUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /auth/me, got %d", meUnauth.Code)
	}

	// Register new user
	regRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/auth/register", models.RegisterRequest{
		Login:       "ivan_petrov",
		DisplayName: "Иван Петров",
		Password:    "secretpass123",
	})
	if regRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on register, got %d: %s", regRec.Code, regRec.Body.String())
	}
	cookie := findSessionCookie(regRec)
	if cookie == nil {
		t.Fatal("expected sid session cookie on register")
	}

	// Duplicate registration -> 409 login_taken
	dupRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/auth/register", models.RegisterRequest{
		Login:       "ivan_petrov",
		DisplayName: "Иван 2",
		Password:    "secretpass123",
	})
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate login, got %d", dupRec.Code)
	}

	// Check /api/v1/auth/me with cookie
	meRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/auth/me", nil, cookie)
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /auth/me, got %d", meRec.Code)
	}

	// Create 2 secrets as logged-in user with labels
	s1Rec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data:          "ciphertext-1",
		Label:         "Ключи от сервера",
		HasAttachment: true,
	}, cookie)
	if s1Rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating user secret 1, got %d", s1Rec.Code)
	}
	var s1 models.CreateSecretResponse
	_ = json.Unmarshal(s1Rec.Body.Bytes(), &s1)

	s2Rec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data:  "ciphertext-2",
		Label: "Пароль от БД",
	}, cookie)
	var s2 models.CreateSecretResponse
	_ = json.Unmarshal(s2Rec.Body.Bytes(), &s2)

	// List user secrets (/api/v1/my/secrets)
	myRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/my/secrets?q=сервера", nil, cookie)
	if myRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /my/secrets, got %d", myRec.Code)
	}
	var myResp models.MySecretsResponse
	_ = json.Unmarshal(myRec.Body.Bytes(), &myResp)
	if myResp.Stats.Total != 2 || myResp.Stats.Active != 2 {
		t.Fatalf("expected stats total=2, active=2, got %+v", myResp.Stats)
	}
	if len(myResp.Items) != 1 || myResp.Items[0].Slug != s1.Slug || myResp.Items[0].Label != "Ключи от сервера" {
		t.Fatalf("expected 1 filtered item with label, got %+v", myResp.Items)
	}

	// Burn s2 via DELETE /api/v1/my/secrets/{slug}
	burnMyRec := doJSONRequest(t, srv.Handler(), http.MethodDelete, "/api/v1/my/secrets/"+s2.Slug, nil, cookie)
	if burnMyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 burning own secret, got %d", burnMyRec.Code)
	}

	// Check events for s2 via GET /api/v1/my/secrets/{slug}/events
	evRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/my/secrets/"+s2.Slug+"/events", nil, cookie)
	if evRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /my/secrets/{slug}/events, got %d", evRec.Code)
	}
	var evResp struct {
		Items []models.Event `json:"items"`
	}
	_ = json.Unmarshal(evRec.Body.Bytes(), &evResp)
	if len(evResp.Items) < 2 {
		t.Fatalf("expected at least 2 events (created + burned), got %d", len(evResp.Items))
	}

	// Regular user cannot access /api/v1/admin/stats -> 403 forbidden
	forbRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/admin/stats", nil, cookie)
	if forbRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin user, got %d", forbRec.Code)
	}

	// Logout -> 204
	logoutRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/auth/logout", nil, cookie)
	if logoutRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on logout, got %d", logoutRec.Code)
	}
}

func TestAdminEndpointsAndReports(t *testing.T) {
	srv, _ := setupTestServer(t)

	// Login as bootstrapped admin
	loginRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login", models.LoginRequest{
		Login:    "admin",
		Password: "admin12345",
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin login, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
	adminCookie := findSessionCookie(loginRec)
	if adminCookie == nil {
		t.Fatal("expected admin session cookie")
	}

	var adminAuth models.AuthResponse
	_ = json.Unmarshal(loginRec.Body.Bytes(), &adminAuth)

	// 1. Admin stats
	statsRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/admin/stats", nil, adminCookie)
	if statsRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /admin/stats, got %d", statsRec.Code)
	}
	var stats models.AdminStatsResponse
	_ = json.Unmarshal(statsRec.Body.Bytes(), &stats)
	if len(stats.Daily) != 14 {
		t.Fatalf("expected 14 daily entries, got %d", len(stats.Daily))
	}

	// 2. Admin dictionaries
	dictRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/admin/dictionaries", nil, adminCookie)
	if dictRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /admin/dictionaries, got %d", dictRec.Code)
	}

	// 3. Admin users CRUD & self_protect
	createUserRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/admin/users", models.AdminCreateUserRequest{
		Login:       "operator1",
		DisplayName: "Оператор 1",
		Password:    "operator123",
		Role:        "user",
	}, adminCookie)
	if createUserRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on admin user create, got %d: %s", createUserRec.Code, createUserRec.Body.String())
	}
	var createdUser models.AuthResponse
	_ = json.Unmarshal(createUserRec.Body.Bytes(), &createdUser)

	// Self-protection: admin cannot block or delete self -> 409
	falseVal := false
	selfPatchRec := doJSONRequest(t, srv.Handler(), http.MethodPatch, fmt.Sprintf("/api/v1/admin/users/%d", adminAuth.User.ID), models.AdminUpdateUserRequest{
		IsActive: &falseVal,
	}, adminCookie)
	if selfPatchRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 self_protect on self block, got %d", selfPatchRec.Code)
	}
	selfDelRec := doJSONRequest(t, srv.Handler(), http.MethodDelete, fmt.Sprintf("/api/v1/admin/users/%d", adminAuth.User.ID), nil, adminCookie)
	if selfDelRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 self_protect on self delete, got %d", selfDelRec.Code)
	}

	// Block operator1 and verify login returns 403 user_blocked
	blockRec := doJSONRequest(t, srv.Handler(), http.MethodPatch, fmt.Sprintf("/api/v1/admin/users/%d", createdUser.User.ID), models.AdminUpdateUserRequest{
		IsActive: &falseVal,
	}, adminCookie)
	if blockRec.Code != http.StatusOK {
		t.Fatalf("expected 200 blocking operator1, got %d", blockRec.Code)
	}
	blockedLoginRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login", models.LoginRequest{
		Login:    "operator1",
		Password: "operator123",
	})
	if blockedLoginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 user_blocked, got %d", blockedLoginRec.Code)
	}

	// Delete operator1 -> 204
	delUserRec := doJSONRequest(t, srv.Handler(), http.MethodDelete, fmt.Sprintf("/api/v1/admin/users/%d", createdUser.User.ID), nil, adminCookie)
	if delUserRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting operator1, got %d", delUserRec.Code)
	}

	// 4. Admin policies CRUD
	trueVal := true
	createPolRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/admin/policies", models.AdminCreatePolicyRequest{
		Label:     "30 минут",
		Minutes:   30,
		IsDefault: false,
		IsActive:  &trueVal,
	}, adminCookie)
	if createPolRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating policy, got %d: %s", createPolRec.Code, createPolRec.Body.String())
	}
	var newPolicy models.AdminPolicy
	_ = json.Unmarshal(createPolRec.Body.Bytes(), &newPolicy)

	// Duplicate minutes -> 409 duplicate_minutes
	dupPolRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/admin/policies", models.AdminCreatePolicyRequest{
		Label:   "Дубль 30 минут",
		Minutes: 30,
	}, adminCookie)
	if dupPolRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 duplicate_minutes, got %d", dupPolRec.Code)
	}

	// Make new policy default -> 200
	makeDefRec := doJSONRequest(t, srv.Handler(), http.MethodPatch, fmt.Sprintf("/api/v1/admin/policies/%d", newPolicy.ID), models.AdminUpdatePolicyRequest{
		IsDefault: &trueVal,
	}, adminCookie)
	if makeDefRec.Code != http.StatusOK {
		t.Fatalf("expected 200 setting default policy, got %d: %s", makeDefRec.Code, makeDefRec.Body.String())
	}

	// Cannot deactivate default policy -> 409
	deactDefRec := doJSONRequest(t, srv.Handler(), http.MethodPatch, fmt.Sprintf("/api/v1/admin/policies/%d", newPolicy.ID), models.AdminUpdatePolicyRequest{
		IsActive: &falseVal,
	}, adminCookie)
	if deactDefRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 deactivating default policy, got %d", deactDefRec.Code)
	}

	// Switch default back to policy 2 (60 min) and delete the 30-min policy
	polListRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/admin/policies", nil, adminCookie)
	var polList struct {
		Items []models.AdminPolicy `json:"items"`
	}
	_ = json.Unmarshal(polListRec.Body.Bytes(), &polList)
	for _, p := range polList.Items {
		if p.Minutes == 60 {
			_ = doJSONRequest(t, srv.Handler(), http.MethodPatch, fmt.Sprintf("/api/v1/admin/policies/%d", p.ID), models.AdminUpdatePolicyRequest{
				IsDefault: &trueVal,
			}, adminCookie)
		}
	}
	delPolRec := doJSONRequest(t, srv.Handler(), http.MethodDelete, fmt.Sprintf("/api/v1/admin/policies/%d", newPolicy.ID), nil, adminCookie)
	if delPolRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting unused policy, got %d: %s", delPolRec.Code, delPolRec.Body.String())
	}

	// 5. Admin secrets & burn
	secCreateRec := doJSONRequest(t, srv.Handler(), http.MethodPost, "/api/v1/secret", models.CreateSecretRequest{
		Data:  "admin-managed-secret",
		Label: "Отчётный секрет",
	}, adminCookie)
	var adminSec models.CreateSecretResponse
	_ = json.Unmarshal(secCreateRec.Body.Bytes(), &adminSec)

	admSecListRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/admin/secrets?status=active&owner=admin", nil, adminCookie)
	if admSecListRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /admin/secrets, got %d", admSecListRec.Code)
	}

	admBurnRec := doJSONRequest(t, srv.Handler(), http.MethodDelete, "/api/v1/admin/secrets/"+adminSec.Slug, nil, adminCookie)
	if admBurnRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin secret burn, got %d", admBurnRec.Code)
	}

	// 6. Admin events
	admEvRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/admin/events?limit=20", nil, adminCookie)
	if admEvRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /admin/events, got %d", admEvRec.Code)
	}

	// 7. Export XLSX (4 sheets)
	xlsxRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/admin/reports/export.xlsx", nil, adminCookie)
	if xlsxRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on export.xlsx, got %d", xlsxRec.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(xlsxRec.Body.Bytes()), int64(xlsxRec.Body.Len()))
	if err != nil {
		t.Fatalf("invalid xlsx zip: %v", err)
	}
	if len(zr.File) < 9 {
		t.Fatalf("expected at least 9 files in xlsx archive, got %d", len(zr.File))
	}

	// 8. Export CSV (UTF-8 BOM + ;)
	for _, entity := range []string{"secrets", "users", "events"} {
		csvRec := doJSONRequest(t, srv.Handler(), http.MethodGet, "/api/v1/admin/reports/export.csv?entity="+entity, nil, adminCookie)
		if csvRec.Code != http.StatusOK {
			t.Fatalf("expected 200 on export.csv?entity=%s, got %d", entity, csvRec.Code)
		}
		b := csvRec.Body.Bytes()
		if len(b) < 3 || b[0] != 0xEF || b[1] != 0xBB || b[2] != 0xBF {
			t.Fatalf("expected UTF-8 BOM in CSV for %s", entity)
		}
		if !strings.Contains(string(b), ";") {
			t.Fatalf("expected ';' delimiter in CSV for %s", entity)
		}
	}
}

func TestCSRFOriginCheck(t *testing.T) {
	srv, _ := setupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "http://localhost:8888/api/v1/secret", strings.NewReader(`{"data":"abc"}`))
	req.Host = "localhost:8888"
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 bad_origin, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestWebUI_Index(t *testing.T) {
	srv, _ := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Secretik") {
		t.Fatalf("expected response body to contain 'Secretik'")
	}
}

func TestWebUI_SecretRoute(t *testing.T) {
	srv, _ := setupTestServer(t)

	for _, path := range []string{"/secret/testslug", "/s/testslug"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200 for %s, got %d", path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "Secretik") {
			t.Fatalf("expected response body for %s to contain 'Secretik'", path)
		}
	}
}
