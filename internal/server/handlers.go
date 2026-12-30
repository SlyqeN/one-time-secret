package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"one-time-secret/internal/crypto"
	"one-time-secret/internal/database"
	"one-time-secret/internal/generator"
	"one-time-secret/internal/models"
	"one-time-secret/internal/report"
)

func parseDateParam(val string, endOfDay bool) (*time.Time, error) {
	val = strings.TrimSpace(val)
	if val == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, val); err == nil {
		u := t.UTC()
		return &u, nil
	}
	t, err := time.Parse("2006-01-02", val)
	if err != nil {
		return nil, err
	}
	if endOfDay {
		t = t.Add(24*time.Hour - time.Nanosecond)
	}
	u := t.UTC()
	return &u, nil
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK"))
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	policies, err := s.db.GetActivePolicies(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка загрузки справочника сроков хранения")
		return
	}
	if policies == nil {
		policies = make([]models.Policy, 0)
	}
	user := s.currentUser(r)

	writeJSON(w, http.StatusOK, models.ConfigResponse{
		Policies:        policies,
		User:            user,
		MaxPayloadBytes: MaxPayloadBytes,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if slug == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "Не указан идентификатор секрета")
		return
	}
	status, err := s.db.GetSecretStatus(r.Context(), slug)
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Секрет не найден или уже уничтожен")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка проверки статуса секрета")
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleCreateSecret(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 6<<20) // 6 MiB envelope limit
	var req models.CreateSecretRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Размер данных превышает 4 МБ")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный формат JSON")
		return
	}

	if req.Data == "" {
		writeError(w, http.StatusBadRequest, "empty_data", "Поле data не может быть пустым")
		return
	}
	if len(req.Data) > MaxPayloadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Размер зашифрованных данных превышает 4 МБ")
		return
	}
	if len(req.Password) > 72 {
		writeError(w, http.StatusBadRequest, "password_too_long", "Пароль не должен превышать 72 байта")
		return
	}
	if len([]rune(req.Label)) > 80 {
		writeError(w, http.StatusBadRequest, "label_too_long", "Метка не должна превышать 80 символов")
		return
	}

	policy, err := s.db.ResolvePolicy(r.Context(), req.TTLPolicyID, req.TTL)
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusBadRequest, "invalid_policy", "Указан недопустимый срок хранения")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка выбора срока хранения")
		return
	}

	encrypted, err := crypto.Encrypt(req.Data, s.cryptoKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "crypto_error", "Ошибка серверного шифрования")
		return
	}

	slug, err := generator.NewSlug(10)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "generator_error", "Ошибка генерации идентификатора")
		return
	}

	user := s.currentUser(r)
	var ownerID *int
	label := ""
	if user != nil {
		ownerID = &user.ID
		label = strings.TrimSpace(req.Label)
	}

	expiresAt := time.Now().UTC().Add(time.Duration(policy.Minutes) * time.Minute)
	_, err = s.db.CreateSecret(r.Context(), database.CreateSecretParams{
		Slug:          slug,
		OwnerID:       ownerID,
		TTLPolicyID:   policy.ID,
		Label:         label,
		HasPassword:   req.Password != "",
		HasAttachment: req.HasAttachment,
		PayloadSize:   len(req.Data),
		Ciphertext:    encrypted,
		Password:      req.Password,
		ExpiresAt:     expiresAt,
		ClientHash:    s.clientHash(r),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Не удалось сохранить секрет")
		return
	}

	writeJSON(w, http.StatusCreated, models.CreateSecretResponse{
		Slug:      slug,
		ExpiresAt: expiresAt.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleGetSecret(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	var req models.GetSecretRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "bad_request", "Некорректный формат JSON")
			return
		}
	}

	var userID *int
	if u := s.currentUser(r); u != nil {
		userID = &u.ID
	}

	ciphertext, attemptsLeft, err := s.db.ConsumeSecret(r.Context(), slug, req.Password, userID, s.clientHash(r))
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Секрет не найден или уже уничтожен")
		return
	}
	if errors.Is(err, database.ErrWrongPassword) {
		writeJSON(w, http.StatusUnauthorized, models.ErrorResponse{
			Error:        "wrong_password",
			Message:      "Неверный пароль",
			AttemptsLeft: &attemptsLeft,
		})
		return
	}
	if errors.Is(err, database.ErrSecretLocked) {
		writeError(w, http.StatusForbidden, "locked", "Секрет заблокирован и уничтожен после 3 неверных попыток")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка чтения секрета")
		return
	}

	decrypted, err := crypto.Decrypt(ciphertext, s.cryptoKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "crypto_error", "Ошибка расшифровки секрета")
		return
	}

	writeJSON(w, http.StatusOK, models.SecretResponse{Data: decrypted})
}

func (s *Server) handleBurnSecret(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if slug == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "Не указан идентификатор секрета")
		return
	}

	var userID *int
	if u := s.currentUser(r); u != nil {
		userID = &u.ID
	}

	err := s.db.BurnSecret(r.Context(), slug, nil, userID, s.clientHash(r), "Уничтожен вручную по ссылке")
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Секрет не найден или уже закрыт")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка удаления секрета")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "burned"})
}

// Auth Handlers

func (s *Server) handleAuthRegister(w http.ResponseWriter, r *http.Request) {
	var req models.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный формат JSON")
		return
	}

	user, err := s.db.RegisterUser(r.Context(), req.Login, req.DisplayName, req.Password, "user", s.clientHash(r), true)
	if errors.Is(err, database.ErrLoginTaken) {
		writeError(w, http.StatusConflict, "login_taken", "Пользователь с таким логином уже существует")
		return
	}
	if errors.Is(err, database.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid_input", "Логин (3-32 символа a-z0-9_.-), отображаемое имя (до 64 символов) и пароль (8-72 байта) обязательны")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка регистрации пользователя")
		return
	}

	s.setSessionCookie(w, r, user.ID)
	writeJSON(w, http.StatusCreated, models.AuthResponse{User: *user})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req models.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный формат JSON")
		return
	}

	user, err := s.db.AuthenticateUser(r.Context(), req.Login, req.Password, s.clientHash(r))
	if errors.Is(err, database.ErrWrongPassword) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Неверный логин или пароль")
		return
	}
	if errors.Is(err, database.ErrUserBlocked) {
		writeError(w, http.StatusForbidden, "user_blocked", "Учётная запись заблокирована администратором")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка входа в систему")
		return
	}

	s.setSessionCookie(w, r, user.ID)
	writeJSON(w, http.StatusOK, models.AuthResponse{User: *user})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	s.clearSessionCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	user := s.currentUser(r)
	if user == nil {
		writeError(w, http.StatusUnauthorized, "auth_required", "Требуется авторизация")
		return
	}
	writeJSON(w, http.StatusOK, models.AuthResponse{User: *user})
}

// User Handlers (/api/v1/my/*)

func (s *Server) handleMySecrets(w http.ResponseWriter, r *http.Request, user *models.User) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	q := strings.TrimSpace(r.URL.Query().Get("q"))

	resp, err := s.db.ListUserSecrets(r.Context(), user.ID, status, q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Не удалось загрузить список секретов")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleMyBurnSecret(w http.ResponseWriter, r *http.Request, user *models.User) {
	slug := r.PathValue("slug")
	err := s.db.BurnSecret(r.Context(), slug, &user.ID, &user.ID, s.clientHash(r), "Уничтожен владельцем из личного кабинета")
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Активный секрет не найден")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка уничтожения секрета")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "burned"})
}

func (s *Server) handleMySecretEvents(w http.ResponseWriter, r *http.Request, user *models.User) {
	slug := r.PathValue("slug")
	events, err := s.db.GetSecretEventsForUser(r.Context(), slug, user.ID, user.Role == "admin")
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Секрет не найден")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка загрузки истории событий")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": events})
}

// Admin Handlers (/api/v1/admin/*)

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request, _ *models.User) {
	stats, err := s.db.GetAdminStats(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка загрузки статистики")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAdminListSecrets(w http.ResponseWriter, r *http.Request, _ *models.User) {
	q := r.URL.Query()
	from, err := parseDateParam(q.Get("from"), false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_date", "Некорректный формат даты from (ожидается YYYY-MM-DD)")
		return
	}
	to, err := parseDateParam(q.Get("to"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_date", "Некорректный формат даты to (ожидается YYYY-MM-DD)")
		return
	}

	var hasPassword *bool
	if hp := strings.TrimSpace(q.Get("has_password")); hp == "true" || hp == "false" {
		b := hp == "true"
		hasPassword = &b
	}

	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}

	items, total, err := s.db.ListAdminSecrets(r.Context(), models.AdminSecretsFilter{
		Status:      strings.TrimSpace(q.Get("status")),
		Owner:       strings.TrimSpace(q.Get("owner")),
		Query:       strings.TrimSpace(q.Get("q")),
		From:        from,
		To:          to,
		HasPassword: hasPassword,
		Limit:       limit,
		Offset:      offset,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка загрузки секретов")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}

func (s *Server) handleAdminBurnSecret(w http.ResponseWriter, r *http.Request, admin *models.User) {
	slug := r.PathValue("slug")
	err := s.db.BurnSecret(r.Context(), slug, nil, &admin.ID, s.clientHash(r), "Принудительно уничтожен администратором "+admin.Login)
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Активный секрет не найден")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка уничтожения секрета")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "burned"})
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request, _ *models.User) {
	q := r.URL.Query().Get("q")
	users, err := s.db.ListAdminUsers(r.Context(), q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка загрузки пользователей")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": users})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request, _ *models.User) {
	var req models.AdminCreateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный формат JSON")
		return
	}

	user, err := s.db.RegisterUser(r.Context(), req.Login, req.DisplayName, req.Password, req.Role, s.clientHash(r), false)
	if errors.Is(err, database.ErrLoginTaken) {
		writeError(w, http.StatusConflict, "login_taken", "Логин уже занят")
		return
	}
	if errors.Is(err, database.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid_input", "Проверьте корректность логина, имени, роли и пароля (8-72 байта)")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка создания пользователя")
		return
	}
	writeJSON(w, http.StatusCreated, models.AuthResponse{User: *user})
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request, admin *models.User) {
	targetID, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || targetID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный ID пользователя")
		return
	}

	var req models.AdminUpdateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный формат JSON")
		return
	}

	updated, err := s.db.AdminUpdateUser(r.Context(), targetID, admin.ID, req, s.clientHash(r))
	if errors.Is(err, database.ErrSelfProtect) {
		writeError(w, http.StatusConflict, "self_protect", "Нельзя понизить в правах или заблокировать собственную учётную запись")
		return
	}
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Пользователь не найден")
		return
	}
	if errors.Is(err, database.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid_input", "Некорректные параметры пользователя")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка обновления пользователя")
		return
	}
	writeJSON(w, http.StatusOK, models.AuthResponse{User: *updated})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, admin *models.User) {
	targetID, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || targetID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный ID пользователя")
		return
	}

	err = s.db.AdminDeleteUser(r.Context(), targetID, admin.ID, s.clientHash(r))
	if errors.Is(err, database.ErrSelfProtect) {
		writeError(w, http.StatusConflict, "self_protect", "Нельзя удалить собственную учётную запись")
		return
	}
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Пользователь не найден")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка удаления пользователя")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminListPolicies(w http.ResponseWriter, r *http.Request, _ *models.User) {
	items, err := s.db.ListAdminPolicies(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка загрузки справочника сроков")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAdminCreatePolicy(w http.ResponseWriter, r *http.Request, admin *models.User) {
	var req models.AdminCreatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный формат JSON")
		return
	}

	created, err := s.db.CreateAdminPolicy(r.Context(), req, admin.ID, s.clientHash(r))
	if errors.Is(err, database.ErrDuplicateMinutes) {
		writeError(w, http.StatusConflict, "duplicate_minutes", "Срок хранения с таким количеством минут уже существует")
		return
	}
	if errors.Is(err, database.ErrDefaultPolicyConflict) {
		writeError(w, http.StatusConflict, "default_policy_conflict", "Политика по умолчанию должна быть активной")
		return
	}
	if errors.Is(err, database.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid_input", "Название обязательно (до 32 симв.), минуты от 5 до 43200")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка создания политики")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":          created.ID,
		"label":       created.Label,
		"minutes":     created.Minutes,
		"is_default":  created.IsDefault,
		"is_active":   created.IsActive,
		"usage_count": created.UsageCount,
		"policy":      created,
	})
}

func (s *Server) handleAdminUpdatePolicy(w http.ResponseWriter, r *http.Request, admin *models.User) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный ID политики")
		return
	}

	var req models.AdminUpdatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный формат JSON")
		return
	}

	updated, err := s.db.UpdateAdminPolicy(r.Context(), id, req, admin.ID, s.clientHash(r))
	if errors.Is(err, database.ErrDefaultPolicyConflict) {
		writeError(w, http.StatusConflict, "default_policy_conflict", "Нельзя деактивировать или снять политику по умолчанию")
		return
	}
	if errors.Is(err, database.ErrDuplicateMinutes) {
		writeError(w, http.StatusConflict, "duplicate_minutes", "Срок хранения с таким количеством минут уже существует")
		return
	}
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Политика не найдена")
		return
	}
	if errors.Is(err, database.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid_input", "Некорректные параметры политики")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка обновления политики")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":          updated.ID,
		"label":       updated.Label,
		"minutes":     updated.Minutes,
		"is_default":  updated.IsDefault,
		"is_active":   updated.IsActive,
		"usage_count": updated.UsageCount,
		"policy":      updated,
	})
}

func (s *Server) handleAdminDeletePolicy(w http.ResponseWriter, r *http.Request, admin *models.User) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "Некорректный ID политики")
		return
	}

	err = s.db.DeleteAdminPolicy(r.Context(), id, admin.ID, s.clientHash(r))
	if errors.Is(err, database.ErrPolicyInUse) {
		writeError(w, http.StatusConflict, "policy_in_use", "Нельзя удалить политику, которая используется секретами или назначена по умолчанию")
		return
	}
	if errors.Is(err, database.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Политика не найдена")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка удаления политики")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminListEvents(w http.ResponseWriter, r *http.Request, _ *models.User) {
	q := r.URL.Query()
	from, err := parseDateParam(q.Get("from"), false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_date", "Некорректный формат даты from")
		return
	}
	to, err := parseDateParam(q.Get("to"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_date", "Некорректный формат даты to")
		return
	}

	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}

	items, total, err := s.db.ListAdminEvents(r.Context(), models.AdminEventsFilter{
		Type:     strings.TrimSpace(q.Get("type")),
		User:     strings.TrimSpace(q.Get("user")),
		Slug:     strings.TrimSpace(q.Get("slug")),
		Severity: strings.TrimSpace(q.Get("severity")),
		From:     from,
		To:       to,
		Limit:    limit,
		Offset:   offset,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка загрузки журнала событий")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}

func (s *Server) handleAdminDictionaries(w http.ResponseWriter, r *http.Request, _ *models.User) {
	dicts, err := s.db.GetDictionaries(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка загрузки справочников")
		return
	}
	writeJSON(w, http.StatusOK, dicts)
}

func (s *Server) handleAdminExportXLSX(w http.ResponseWriter, r *http.Request, _ *models.User) {
	q := r.URL.Query()
	from, err := parseDateParam(q.Get("from"), false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_date", "Некорректный формат даты from")
		return
	}
	to, err := parseDateParam(q.Get("to"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_date", "Некорректный формат даты to")
		return
	}

	reportData, err := s.db.BuildReportData(r.Context(), from, to)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка сбора данных для отчёта")
		return
	}

	xlsxBytes, err := report.BuildXLSX(reportData)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "report_error", "Ошибка формирования XLSX-отчёта")
		return
	}

	filename := fmt.Sprintf("secretik-report-%s.xlsx", time.Now().UTC().Format("2006-01-02"))
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(xlsxBytes)
}

func (s *Server) handleAdminExportCSV(w http.ResponseWriter, r *http.Request, _ *models.User) {
	q := r.URL.Query()
	entity := strings.TrimSpace(q.Get("entity"))
	if entity == "" {
		entity = "secrets"
	}
	if entity != "secrets" && entity != "users" && entity != "events" {
		writeError(w, http.StatusBadRequest, "invalid_entity", "Параметр entity должен быть одним из: secrets, users, events")
		return
	}

	from, err := parseDateParam(q.Get("from"), false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_date", "Некорректный формат даты from")
		return
	}
	to, err := parseDateParam(q.Get("to"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_date", "Некорректный формат даты to")
		return
	}

	reportData, err := s.db.BuildReportData(r.Context(), from, to)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db_error", "Ошибка сбора данных для CSV-отчёта")
		return
	}

	csvBytes, err := report.BuildCSV(entity, reportData)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "report_error", "Ошибка формирования CSV-отчёта")
		return
	}

	filename := fmt.Sprintf("secretik-%s-%s.csv", entity, time.Now().UTC().Format("2006-01-02"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(csvBytes)
}
