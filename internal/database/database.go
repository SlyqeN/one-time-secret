package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"one-time-secret/internal/models"

	"github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrNotFound              = errors.New("not found")
	ErrWrongPassword         = errors.New("wrong password")
	ErrSecretLocked          = errors.New("secret locked")
	ErrLoginTaken            = errors.New("login taken")
	ErrUserBlocked           = errors.New("user blocked")
	ErrSelfProtect           = errors.New("self protect")
	ErrDuplicateMinutes      = errors.New("duplicate minutes")
	ErrPolicyInUse           = errors.New("policy in use")
	ErrDefaultPolicyConflict = errors.New("default policy conflict")
	ErrInvalidInput          = errors.New("invalid input")
)

var LoginRegex = regexp.MustCompile(`^[a-z0-9_.-]{3,32}$`)

type DB struct {
	*sql.DB
	adminLogin    string
	adminPassword string
}

func New(url string) (*DB, error) {
	db, err := sql.Open("postgres", url)
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(5 * time.Minute)
	db.SetConnMaxIdleTime(1 * time.Minute)

	if err := db.Ping(); err != nil {
		return nil, err
	}
	slog.Info("Успешное подключение к базе данных")
	return &DB{
		DB:         db,
		adminLogin: "admin",
	}, nil
}

func (db *DB) SetAdminCredentials(login, password string) {
	if strings.TrimSpace(login) != "" {
		db.adminLogin = strings.ToLower(strings.TrimSpace(login))
	}
	if password != "" {
		db.adminPassword = password
	}
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func formatNullTime(nt sql.NullTime) *string {
	if !nt.Valid {
		return nil
	}
	s := nt.Time.UTC().Format(time.RFC3339)
	return &s
}

func formatNullString(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	s := ns.String
	return &s
}

func (db *DB) InitSchema(ctx context.Context) error {
	// Check if legacy 1-table schema exists (secrets table with column encrypted_data)
	var hasLegacy bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'secrets' AND column_name = 'encrypted_data'
		);
	`).Scan(&hasLegacy)
	if err != nil {
		return fmt.Errorf("failed checking legacy schema: %w", err)
	}
	if hasLegacy {
		slog.Info("Обнаружена старая таблица secrets (v1). Выполняется миграция к схеме Secretik 2.0 (8 таблиц)...")
		if _, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS secrets CASCADE;`); err != nil {
			return fmt.Errorf("failed dropping legacy secrets table: %w", err)
		}
	}

	schemaSQL := `
	CREATE TABLE IF NOT EXISTS roles (
		id SMALLSERIAL PRIMARY KEY,
		code VARCHAR(16) UNIQUE NOT NULL,
		name VARCHAR(64) NOT NULL,
		description TEXT NOT NULL DEFAULT ''
	);

	CREATE TABLE IF NOT EXISTS users (
		id SERIAL PRIMARY KEY,
		role_id SMALLINT NOT NULL REFERENCES roles(id),
		login VARCHAR(32) UNIQUE NOT NULL CHECK (login ~ '^[a-z0-9_.-]{3,32}$'),
		display_name VARCHAR(64) NOT NULL,
		password_hash VARCHAR(72) NOT NULL,
		is_active BOOLEAN NOT NULL DEFAULT TRUE,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		last_login_at TIMESTAMPTZ NULL
	);

	CREATE TABLE IF NOT EXISTS ttl_policies (
		id SMALLSERIAL PRIMARY KEY,
		label VARCHAR(32) NOT NULL,
		minutes INT NOT NULL UNIQUE CHECK (minutes BETWEEN 5 AND 43200),
		is_default BOOLEAN NOT NULL DEFAULT FALSE,
		is_active BOOLEAN NOT NULL DEFAULT TRUE
	);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_ttl_policies_default ON ttl_policies(is_default) WHERE is_default;

	CREATE TABLE IF NOT EXISTS secret_statuses (
		id SMALLSERIAL PRIMARY KEY,
		code VARCHAR(16) UNIQUE NOT NULL,
		name VARCHAR(64) NOT NULL
	);

	CREATE TABLE IF NOT EXISTS secrets (
		id BIGSERIAL PRIMARY KEY,
		slug VARCHAR(16) UNIQUE NOT NULL,
		owner_id INT NULL REFERENCES users(id) ON DELETE SET NULL,
		ttl_policy_id SMALLINT NOT NULL REFERENCES ttl_policies(id),
		status_id SMALLINT NOT NULL REFERENCES secret_statuses(id),
		label VARCHAR(80) NOT NULL DEFAULT '',
		has_password BOOLEAN NOT NULL DEFAULT FALSE,
		has_attachment BOOLEAN NOT NULL DEFAULT FALSE,
		payload_size INT NOT NULL,
		failed_attempts SMALLINT NOT NULL DEFAULT 0,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		expires_at TIMESTAMPTZ NOT NULL,
		closed_at TIMESTAMPTZ NULL
	);
	CREATE INDEX IF NOT EXISTS idx_secrets_status_expires ON secrets(status_id, expires_at);
	CREATE INDEX IF NOT EXISTS idx_secrets_owner_created ON secrets(owner_id, created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_secrets_created_at ON secrets(created_at);

	CREATE TABLE IF NOT EXISTS secret_payloads (
		secret_id BIGINT PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
		ciphertext TEXT NOT NULL,
		password_hash VARCHAR(72) NULL
	);

	CREATE TABLE IF NOT EXISTS event_types (
		id SMALLSERIAL PRIMARY KEY,
		code VARCHAR(24) UNIQUE NOT NULL,
		name VARCHAR(64) NOT NULL,
		severity VARCHAR(8) NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'critical'))
	);

	CREATE TABLE IF NOT EXISTS access_events (
		id BIGSERIAL PRIMARY KEY,
		secret_id BIGINT NULL REFERENCES secrets(id) ON DELETE CASCADE,
		event_type_id SMALLINT NOT NULL REFERENCES event_types(id),
		user_id INT NULL REFERENCES users(id) ON DELETE SET NULL,
		client_hash CHAR(12) NOT NULL DEFAULT '',
		details VARCHAR(200) NOT NULL DEFAULT '',
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_access_events_created_at ON access_events(created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_access_events_secret_id ON access_events(secret_id);
	CREATE INDEX IF NOT EXISTS idx_access_events_event_type_id ON access_events(event_type_id);
	`

	if _, err := db.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("failed creating schema: %w", err)
	}

	seedsSQL := `
	INSERT INTO roles (code, name, description) VALUES
		('admin', 'Администратор', 'Управление пользователями, справочниками, отчёты'),
		('user', 'Пользователь', 'Создание секретов и отслеживание их статуса')
	ON CONFLICT (code) DO NOTHING;

	INSERT INTO ttl_policies (label, minutes, is_default, is_active) VALUES
		('10 минут', 10, FALSE, TRUE),
		('1 час', 60, NOT EXISTS (SELECT 1 FROM ttl_policies WHERE is_default = TRUE), TRUE),
		('24 часа', 1440, FALSE, TRUE),
		('7 дней', 10080, FALSE, TRUE)
	ON CONFLICT DO NOTHING;

	INSERT INTO secret_statuses (code, name) VALUES
		('active', 'Ожидает получателя'),
		('read', 'Прочитан'),
		('burned', 'Уничтожен вручную'),
		('expired', 'Истёк срок'),
		('locked', 'Заблокирован (подбор пароля)')
	ON CONFLICT (code) DO NOTHING;

	INSERT INTO event_types (code, name, severity) VALUES
		('secret_created', 'Секрет создан', 'info'),
		('secret_opened', 'Секрет прочитан', 'info'),
		('wrong_password', 'Неверный пароль', 'warning'),
		('secret_locked', 'Секрет заблокирован после 3 ошибок', 'critical'),
		('secret_burned', 'Секрет уничтожен вручную', 'info'),
		('secret_expired', 'Истёк срок хранения', 'info'),
		('user_registered', 'Регистрация пользователя', 'info'),
		('user_login', 'Вход в систему', 'info'),
		('login_failed', 'Неудачная попытка входа', 'warning'),
		('user_updated', 'Изменение учётной записи', 'info'),
		('policy_changed', 'Изменён справочник сроков', 'info')
	ON CONFLICT (code) DO NOTHING;
	`

	if _, err := db.ExecContext(ctx, seedsSQL); err != nil {
		return fmt.Errorf("failed seeding dictionaries: %w", err)
	}

	// Ensure at least one policy is marked default
	_, _ = db.ExecContext(ctx, `
		UPDATE ttl_policies
		SET is_default = TRUE, is_active = TRUE
		WHERE id = (SELECT id FROM ttl_policies ORDER BY CASE WHEN minutes = 60 THEN 0 ELSE 1 END, minutes ASC LIMIT 1)
		  AND NOT EXISTS (SELECT 1 FROM ttl_policies WHERE is_default = TRUE);
	`)

	return db.BootstrapAdmin(ctx, db.adminLogin, db.adminPassword)
}

func (db *DB) BootstrapAdmin(ctx context.Context, login, password string) error {
	login = strings.ToLower(strings.TrimSpace(login))
	if login == "" {
		login = "admin"
	}
	if password == "" {
		return errors.New("admin password is required")
	}

	var adminCount int
	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM users u
		JOIN roles r ON r.id = u.role_id
		WHERE r.code = 'admin';
	`).Scan(&adminCount)
	if err != nil {
		return fmt.Errorf("failed counting admins: %w", err)
	}
	if adminCount > 0 {
		return nil
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	if err != nil {
		return fmt.Errorf("failed hashing admin password: %w", err)
	}

	_, err = db.ExecContext(ctx, `
		INSERT INTO users (role_id, login, display_name, password_hash, is_active)
		VALUES ((SELECT id FROM roles WHERE code = 'admin'), $1, 'Администратор', $2, TRUE)
		ON CONFLICT (login) DO UPDATE
		SET role_id = (SELECT id FROM roles WHERE code = 'admin'),
		    is_active = TRUE;
	`, login, string(hash))
	if err != nil {
		return fmt.Errorf("failed bootstrapping admin: %w", err)
	}

	slog.Info("Создана начальная учётная запись администратора", "login", login)
	return nil
}

func (db *DB) LogEvent(ctx context.Context, eventCode string, secretID *int64, userID *int, clientHash, details string) error {
	if len(clientHash) > 12 {
		clientHash = clientHash[:12]
	}
	if len([]rune(details)) > 200 {
		r := []rune(details)
		details = string(r[:200])
	}
	_, err := db.ExecContext(ctx, `
		INSERT INTO access_events (secret_id, event_type_id, user_id, client_hash, details)
		VALUES ($1, (SELECT id FROM event_types WHERE code = $2), $3, $4, $5);
	`, secretID, eventCode, userID, clientHash, details)
	return err
}

func logEventTx(ctx context.Context, tx *sql.Tx, eventCode string, secretID *int64, userID *int, clientHash, details string) error {
	if len(clientHash) > 12 {
		clientHash = clientHash[:12]
	}
	if len([]rune(details)) > 200 {
		r := []rune(details)
		details = string(r[:200])
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO access_events (secret_id, event_type_id, user_id, client_hash, details)
		VALUES ($1, (SELECT id FROM event_types WHERE code = $2), $3, $4, $5);
	`, secretID, eventCode, userID, clientHash, details)
	return err
}

func (db *DB) ExpireOverdueSecrets(ctx context.Context) (int, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		SELECT s.id
		FROM secrets s
		JOIN secret_statuses st ON st.id = s.status_id
		WHERE st.code = 'active' AND s.expires_at <= NOW()
		FOR UPDATE OF s SKIP LOCKED;
	`)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()

	if len(ids) == 0 {
		return 0, nil
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE secrets
		SET status_id = (SELECT id FROM secret_statuses WHERE code = 'expired'),
		    closed_at = NOW()
		WHERE id = ANY($1);
	`, pq.Array(ids))
	if err != nil {
		return 0, err
	}

	_, err = tx.ExecContext(ctx, `
		DELETE FROM secret_payloads
		WHERE secret_id = ANY($1);
	`, pq.Array(ids))
	if err != nil {
		return 0, err
	}

	for _, id := range ids {
		sid := id
		if err := logEventTx(ctx, tx, "secret_expired", &sid, nil, "system", "Истёк срок хранения секрета"); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(ids), nil
}

func (db *DB) DeleteExpired(ctx context.Context) error {
	_, err := db.ExpireOverdueSecrets(ctx)
	return err
}

// Policies

func (db *DB) GetActivePolicies(ctx context.Context) ([]models.Policy, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id, label, minutes, is_default, is_active
		FROM ttl_policies
		WHERE is_active = TRUE
		ORDER BY minutes ASC;
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	policies := make([]models.Policy, 0)
	for rows.Next() {
		var p models.Policy
		if err := rows.Scan(&p.ID, &p.Label, &p.Minutes, &p.IsDefault, &p.IsActive); err != nil {
			return nil, err
		}
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

func (db *DB) ResolvePolicy(ctx context.Context, policyID, ttlMinutes int) (*models.Policy, error) {
	var p models.Policy
	if policyID > 0 {
		err := db.QueryRowContext(ctx, `
			SELECT id, label, minutes, is_default, is_active
			FROM ttl_policies
			WHERE id = $1 AND is_active = TRUE;
		`, policyID).Scan(&p.ID, &p.Label, &p.Minutes, &p.IsDefault, &p.IsActive)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		return &p, nil
	}

	if ttlMinutes > 0 {
		err := db.QueryRowContext(ctx, `
			SELECT id, label, minutes, is_default, is_active
			FROM ttl_policies
			WHERE minutes = $1 AND is_active = TRUE;
		`, ttlMinutes).Scan(&p.ID, &p.Label, &p.Minutes, &p.IsDefault, &p.IsActive)
		if err == nil {
			return &p, nil
		}
	}

	err := db.QueryRowContext(ctx, `
		SELECT id, label, minutes, is_default, is_active
		FROM ttl_policies
		WHERE is_default = TRUE
		LIMIT 1;
	`).Scan(&p.ID, &p.Label, &p.Minutes, &p.IsDefault, &p.IsActive)
	if errors.Is(err, sql.ErrNoRows) {
		err = db.QueryRowContext(ctx, `
			SELECT id, label, minutes, is_default, is_active
			FROM ttl_policies
			WHERE is_active = TRUE
			ORDER BY minutes ASC
			LIMIT 1;
		`).Scan(&p.ID, &p.Label, &p.Minutes, &p.IsDefault, &p.IsActive)
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// Secrets

type CreateSecretParams struct {
	Slug          string
	OwnerID       *int
	TTLPolicyID   int
	Label         string
	HasPassword   bool
	HasAttachment bool
	PayloadSize   int
	Ciphertext    string
	Password      string
	ExpiresAt     time.Time
	ClientHash    string
}

func (db *DB) CreateSecret(ctx context.Context, params CreateSecretParams) (int64, error) {
	var passwordHash *string
	if params.HasPassword && params.Password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(params.Password), 10)
		if err != nil {
			return 0, err
		}
		h := string(hash)
		passwordHash = &h
	}

	label := params.Label
	if params.OwnerID == nil {
		label = ""
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var secretID int64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO secrets (
			slug, owner_id, ttl_policy_id, status_id, label,
			has_password, has_attachment, payload_size, failed_attempts, expires_at
		) VALUES (
			$1, $2, $3, (SELECT id FROM secret_statuses WHERE code = 'active'), $4,
			$5, $6, $7, 0, $8
		) RETURNING id;
	`, params.Slug, params.OwnerID, params.TTLPolicyID, label,
		params.HasPassword, params.HasAttachment, params.PayloadSize, params.ExpiresAt.UTC()).Scan(&secretID)
	if err != nil {
		return 0, err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO secret_payloads (secret_id, ciphertext, password_hash)
		VALUES ($1, $2, $3);
	`, secretID, params.Ciphertext, passwordHash)
	if err != nil {
		return 0, err
	}

	details := fmt.Sprintf("size=%dB", params.PayloadSize)
	if params.HasPassword {
		details += ", password=true"
	}
	if params.HasAttachment {
		details += ", attachment=true"
	}
	if err := logEventTx(ctx, tx, "secret_created", &secretID, params.OwnerID, params.ClientHash, details); err != nil {
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return secretID, nil
}

func (db *DB) GetSecretStatus(ctx context.Context, slug string) (*models.SecretStatusResponse, error) {
	_, _ = db.ExpireOverdueSecrets(ctx)

	var hasPassword bool
	var expiresAt time.Time
	err := db.QueryRowContext(ctx, `
		SELECT s.has_password, s.expires_at
		FROM secrets s
		JOIN secret_statuses st ON st.id = s.status_id
		JOIN secret_payloads sp ON sp.secret_id = s.id
		WHERE s.slug = $1 AND st.code = 'active' AND s.expires_at > NOW();
	`, slug).Scan(&hasPassword, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	return &models.SecretStatusResponse{
		HasPassword: hasPassword,
		ExpiresAt:   formatTime(expiresAt),
	}, nil
}

func (db *DB) ConsumeSecret(ctx context.Context, slug, password string, userID *int, clientHash string) (string, int, error) {
	_, _ = db.ExpireOverdueSecrets(ctx)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", 0, err
	}
	defer tx.Rollback()

	var (
		secretID       int64
		statusCode     string
		hasPassword    bool
		failedAttempts int
		expiresAt      time.Time
		ciphertext     sql.NullString
		passwordHash   sql.NullString
	)

	err = tx.QueryRowContext(ctx, `
		SELECT s.id, st.code, s.has_password, s.failed_attempts, s.expires_at,
		       sp.ciphertext, sp.password_hash
		FROM secrets s
		JOIN secret_statuses st ON st.id = s.status_id
		LEFT JOIN secret_payloads sp ON sp.secret_id = s.id
		WHERE s.slug = $1
		FOR UPDATE OF s;
	`, slug).Scan(&secretID, &statusCode, &hasPassword, &failedAttempts, &expiresAt, &ciphertext, &passwordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrNotFound
	}
	if err != nil {
		return "", 0, err
	}

	if statusCode != "active" || !ciphertext.Valid {
		return "", 0, ErrNotFound
	}

	if !expiresAt.After(time.Now()) {
		_, _ = tx.ExecContext(ctx, `
			UPDATE secrets
			SET status_id = (SELECT id FROM secret_statuses WHERE code = 'expired'),
			    closed_at = NOW()
			WHERE id = $1;
		`, secretID)
		_, _ = tx.ExecContext(ctx, `DELETE FROM secret_payloads WHERE secret_id = $1;`, secretID)
		_ = logEventTx(ctx, tx, "secret_expired", &secretID, nil, clientHash, "Истёк срок хранения")
		_ = tx.Commit()
		return "", 0, ErrNotFound
	}

	if hasPassword {
		if !passwordHash.Valid || bcrypt.CompareHashAndPassword([]byte(passwordHash.String), []byte(password)) != nil {
			newAttempts := failedAttempts + 1
			if newAttempts >= 3 {
				_, err = tx.ExecContext(ctx, `
					UPDATE secrets
					SET failed_attempts = $1,
					    status_id = (SELECT id FROM secret_statuses WHERE code = 'locked'),
					    closed_at = NOW()
					WHERE id = $2;
				`, newAttempts, secretID)
				if err != nil {
					return "", 0, err
				}
				_, err = tx.ExecContext(ctx, `DELETE FROM secret_payloads WHERE secret_id = $1;`, secretID)
				if err != nil {
					return "", 0, err
				}
				if err := logEventTx(ctx, tx, "wrong_password", &secretID, userID, clientHash, "Неверный пароль (попытка 3 из 3)"); err != nil {
					return "", 0, err
				}
				if err := logEventTx(ctx, tx, "secret_locked", &secretID, userID, clientHash, "Секрет заблокирован и уничтожен после 3 ошибок"); err != nil {
					return "", 0, err
				}
				if err := tx.Commit(); err != nil {
					return "", 0, err
				}
				return "", 0, ErrSecretLocked
			}

			_, err = tx.ExecContext(ctx, `
				UPDATE secrets
				SET failed_attempts = $1
				WHERE id = $2;
			`, newAttempts, secretID)
			if err != nil {
				return "", 0, err
			}
			details := fmt.Sprintf("Неверный пароль (попытка %d из 3)", newAttempts)
			if err := logEventTx(ctx, tx, "wrong_password", &secretID, userID, clientHash, details); err != nil {
				return "", 0, err
			}
			if err := tx.Commit(); err != nil {
				return "", 0, err
			}
			return "", 3 - newAttempts, ErrWrongPassword
		}
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE secrets
		SET status_id = (SELECT id FROM secret_statuses WHERE code = 'read'),
		    closed_at = NOW()
		WHERE id = $1;
	`, secretID)
	if err != nil {
		return "", 0, err
	}

	_, err = tx.ExecContext(ctx, `DELETE FROM secret_payloads WHERE secret_id = $1;`, secretID)
	if err != nil {
		return "", 0, err
	}

	if err := logEventTx(ctx, tx, "secret_opened", &secretID, userID, clientHash, "Секрет прочитан и удалён"); err != nil {
		return "", 0, err
	}

	if err := tx.Commit(); err != nil {
		return "", 0, err
	}

	return ciphertext.String, 0, nil
}

func (db *DB) BurnSecret(ctx context.Context, slug string, ownerOnlyID *int, actorUserID *int, clientHash, reason string) error {
	_, _ = db.ExpireOverdueSecrets(ctx)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var (
		secretID   int64
		ownerID    sql.NullInt64
		statusCode string
		expiresAt  time.Time
	)

	err = tx.QueryRowContext(ctx, `
		SELECT s.id, s.owner_id, st.code, s.expires_at
		FROM secrets s
		JOIN secret_statuses st ON st.id = s.status_id
		WHERE s.slug = $1
		FOR UPDATE OF s;
	`, slug).Scan(&secretID, &ownerID, &statusCode, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	if ownerOnlyID != nil {
		if !ownerID.Valid || int(ownerID.Int64) != *ownerOnlyID {
			return ErrNotFound
		}
	}

	if statusCode != "active" || !expiresAt.After(time.Now()) {
		return ErrNotFound
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE secrets
		SET status_id = (SELECT id FROM secret_statuses WHERE code = 'burned'),
		    closed_at = NOW()
		WHERE id = $1;
	`, secretID)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `DELETE FROM secret_payloads WHERE secret_id = $1;`, secretID)
	if err != nil {
		return err
	}

	if reason == "" {
		reason = "Уничтожен вручную"
	}
	if err := logEventTx(ctx, tx, "secret_burned", &secretID, actorUserID, clientHash, reason); err != nil {
		return err
	}

	return tx.Commit()
}

// Users & Authentication

func scanUser(scanner interface{ Scan(dest ...any) error }) (models.UserWithPassword, error) {
	var (
		u           models.UserWithPassword
		createdAt   time.Time
		lastLoginAt sql.NullTime
	)
	err := scanner.Scan(
		&u.ID,
		&u.RoleID,
		&u.Login,
		&u.DisplayName,
		&u.PasswordHash,
		&u.Role,
		&u.RoleName,
		&u.IsActive,
		&createdAt,
		&lastLoginAt,
	)
	if err != nil {
		return u, err
	}
	u.CreatedAt = formatTime(createdAt)
	u.LastLoginAt = formatNullTime(lastLoginAt)
	return u, nil
}

func (db *DB) GetUserByID(ctx context.Context, id int) (*models.User, error) {
	row := db.QueryRowContext(ctx, `
		SELECT u.id, u.role_id, u.login, u.display_name, u.password_hash,
		       r.code, r.name, u.is_active, u.created_at, u.last_login_at
		FROM users u
		JOIN roles r ON r.id = u.role_id
		WHERE u.id = $1;
	`, id)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u.User, nil
}

func (db *DB) GetUserByLogin(ctx context.Context, login string) (*models.UserWithPassword, error) {
	login = strings.ToLower(strings.TrimSpace(login))
	row := db.QueryRowContext(ctx, `
		SELECT u.id, u.role_id, u.login, u.display_name, u.password_hash,
		       r.code, r.name, u.is_active, u.created_at, u.last_login_at
		FROM users u
		JOIN roles r ON r.id = u.role_id
		WHERE u.login = $1;
	`, login)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (db *DB) RegisterUser(ctx context.Context, login, displayName, password, roleCode, clientHash string, updateLastLogin bool) (*models.User, error) {
	login = strings.ToLower(strings.TrimSpace(login))
	displayName = strings.TrimSpace(displayName)
	if !LoginRegex.MatchString(login) {
		return nil, ErrInvalidInput
	}
	if displayName == "" || len([]rune(displayName)) > 64 {
		return nil, ErrInvalidInput
	}
	if len(password) < 8 || len(password) > 72 {
		return nil, ErrInvalidInput
	}
	if roleCode == "" {
		roleCode = "user"
	}
	if roleCode != "user" && roleCode != "admin" {
		return nil, ErrInvalidInput
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	if err != nil {
		return nil, err
	}

	var lastLogin any
	if updateLastLogin {
		now := time.Now().UTC()
		lastLogin = now
	}

	var newID int
	err = db.QueryRowContext(ctx, `
		INSERT INTO users (role_id, login, display_name, password_hash, is_active, last_login_at)
		VALUES ((SELECT id FROM roles WHERE code = $1), $2, $3, $4, TRUE, $5)
		RETURNING id;
	`, roleCode, login, displayName, string(hash), lastLogin).Scan(&newID)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return nil, ErrLoginTaken
		}
		return nil, err
	}

	_ = db.LogEvent(ctx, "user_registered", nil, &newID, clientHash, "login="+login+", role="+roleCode)
	return db.GetUserByID(ctx, newID)
}

func (db *DB) AuthenticateUser(ctx context.Context, login, password, clientHash string) (*models.User, error) {
	u, err := db.GetUserByLogin(ctx, login)
	if errors.Is(err, ErrNotFound) {
		_ = db.LogEvent(ctx, "login_failed", nil, nil, clientHash, "Неизвестный логин: "+strings.ToLower(strings.TrimSpace(login)))
		return nil, ErrWrongPassword
	}
	if err != nil {
		return nil, err
	}

	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) != nil {
		uid := u.ID
		_ = db.LogEvent(ctx, "login_failed", nil, &uid, clientHash, "Неверный пароль для "+u.Login)
		return nil, ErrWrongPassword
	}

	if !u.IsActive {
		uid := u.ID
		_ = db.LogEvent(ctx, "login_failed", nil, &uid, clientHash, "Попытка входа в заблокированный аккаунт "+u.Login)
		return nil, ErrUserBlocked
	}

	_, err = db.ExecContext(ctx, `UPDATE users SET last_login_at = NOW() WHERE id = $1;`, u.ID)
	if err != nil {
		return nil, err
	}

	uid := u.ID
	_ = db.LogEvent(ctx, "user_login", nil, &uid, clientHash, "Успешный вход в систему")
	return db.GetUserByID(ctx, u.ID)
}

// User Personal Cabinet (/api/v1/my/*)

func scanSecretMeta(scanner interface{ Scan(dest ...any) error }) (models.SecretMeta, error) {
	var (
		m          models.SecretMeta
		createdAt  time.Time
		expiresAt  time.Time
		closedAt   sql.NullTime
		ownerLogin sql.NullString
	)
	err := scanner.Scan(
		&m.Slug,
		&m.Label,
		&m.Status,
		&m.StatusName,
		&m.TTLLabel,
		&m.HasPassword,
		&m.HasAttachment,
		&m.PayloadSize,
		&m.FailedAttempts,
		&createdAt,
		&expiresAt,
		&closedAt,
		&ownerLogin,
	)
	if err != nil {
		return m, err
	}
	m.CreatedAt = formatTime(createdAt)
	m.ExpiresAt = formatTime(expiresAt)
	m.ClosedAt = formatNullTime(closedAt)
	m.OwnerLogin = formatNullString(ownerLogin)
	return m, nil
}

func (db *DB) ListUserSecrets(ctx context.Context, userID int, statusFilter, queryFilter string) (*models.MySecretsResponse, error) {
	_, _ = db.ExpireOverdueSecrets(ctx)

	var stats models.StatusCounts
	rowsStats, err := db.QueryContext(ctx, `
		SELECT st.code, COUNT(*)
		FROM secrets s
		JOIN secret_statuses st ON st.id = s.status_id
		WHERE s.owner_id = $1
		GROUP BY st.code;
	`, userID)
	if err != nil {
		return nil, err
	}
	for rowsStats.Next() {
		var code string
		var cnt int
		if err := rowsStats.Scan(&code, &cnt); err != nil {
			rowsStats.Close()
			return nil, err
		}
		stats.Total += cnt
		switch code {
		case "active":
			stats.Active = cnt
		case "read":
			stats.Read = cnt
		case "burned":
			stats.Burned = cnt
		case "expired":
			stats.Expired = cnt
		case "locked":
			stats.Locked = cnt
		}
	}
	rowsStats.Close()

	args := []any{userID}
	where := []string{"s.owner_id = $1"}

	if statusFilter != "" {
		args = append(args, statusFilter)
		where = append(where, fmt.Sprintf("st.code = $%d", len(args)))
	}
	if queryFilter != "" {
		args = append(args, "%"+queryFilter+"%")
		where = append(where, fmt.Sprintf("(s.slug ILIKE $%d OR s.label ILIKE $%d)", len(args), len(args)))
	}

	sqlQuery := fmt.Sprintf(`
		SELECT s.slug, s.label, st.code, st.name, tp.label,
		       s.has_password, s.has_attachment, s.payload_size, s.failed_attempts,
		       s.created_at, s.expires_at, s.closed_at, u.login
		FROM secrets s
		JOIN secret_statuses st ON st.id = s.status_id
		JOIN ttl_policies tp ON tp.id = s.ttl_policy_id
		LEFT JOIN users u ON u.id = s.owner_id
		WHERE %s
		ORDER BY s.created_at DESC, s.id DESC;
	`, strings.Join(where, " AND "))

	rows, err := db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]models.SecretMeta, 0)
	for rows.Next() {
		m, err := scanSecretMeta(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &models.MySecretsResponse{
		Items: items,
		Stats: stats,
	}, nil
}

func scanEvent(scanner interface{ Scan(dest ...any) error }) (models.Event, error) {
	var (
		e         models.Event
		createdAt time.Time
		slug      sql.NullString
		userLogin sql.NullString
	)
	err := scanner.Scan(
		&e.ID,
		&createdAt,
		&e.Type,
		&e.TypeName,
		&e.Severity,
		&slug,
		&userLogin,
		&e.ClientHash,
		&e.Details,
	)
	if err != nil {
		return e, err
	}
	e.CreatedAt = formatTime(createdAt)
	e.Slug = formatNullString(slug)
	e.UserLogin = formatNullString(userLogin)
	e.ClientHash = strings.TrimSpace(e.ClientHash)
	return e, nil
}

func (db *DB) GetSecretEventsForUser(ctx context.Context, slug string, userID int, isAdmin bool) ([]models.Event, error) {
	var secretID int64
	var ownerID sql.NullInt64
	err := db.QueryRowContext(ctx, `SELECT id, owner_id FROM secrets WHERE slug = $1;`, slug).Scan(&secretID, &ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !isAdmin && (!ownerID.Valid || int(ownerID.Int64) != userID) {
		return nil, ErrNotFound
	}

	rows, err := db.QueryContext(ctx, `
		SELECT ae.id, ae.created_at, et.code, et.name, et.severity,
		       s.slug, u.login, ae.client_hash, ae.details
		FROM access_events ae
		JOIN event_types et ON et.id = ae.event_type_id
		LEFT JOIN secrets s ON s.id = ae.secret_id
		LEFT JOIN users u ON u.id = ae.user_id
		WHERE ae.secret_id = $1
		ORDER BY ae.created_at DESC, ae.id DESC;
	`, secretID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := make([]models.Event, 0)
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

// Admin Panel

func (db *DB) GetAdminStats(ctx context.Context) (*models.AdminStatsResponse, error) {
	_, _ = db.ExpireOverdueSecrets(ctx)

	var resp models.AdminStatsResponse

	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_active THEN 1 ELSE 0 END), 0)
		FROM users;
	`).Scan(&resp.UsersTotal, &resp.UsersActive)
	if err != nil {
		return nil, err
	}

	rowsStatus, err := db.QueryContext(ctx, `
		SELECT st.code, COUNT(s.id)
		FROM secret_statuses st
		LEFT JOIN secrets s ON s.status_id = st.id
		GROUP BY st.code;
	`)
	if err != nil {
		return nil, err
	}
	for rowsStatus.Next() {
		var code string
		var cnt int
		if err := rowsStatus.Scan(&code, &cnt); err != nil {
			rowsStatus.Close()
			return nil, err
		}
		resp.SecretsTotal += cnt
		switch code {
		case "active":
			resp.ByStatus.Active = cnt
		case "read":
			resp.ByStatus.Read = cnt
		case "burned":
			resp.ByStatus.Burned = cnt
		case "expired":
			resp.ByStatus.Expired = cnt
		case "locked":
			resp.ByStatus.Locked = cnt
		}
	}
	rowsStatus.Close()

	rowsDaily, err := db.QueryContext(ctx, `
		WITH days AS (
			SELECT generate_series(
				(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date - INTERVAL '13 days',
				(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date,
				INTERVAL '1 day'
			)::date AS day
		),
		created_counts AS (
			SELECT (created_at AT TIME ZONE 'UTC')::date AS day, COUNT(*) AS cnt
			FROM secrets
			WHERE created_at >= (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date - INTERVAL '13 days'
			GROUP BY 1
		),
		opened_counts AS (
			SELECT (ae.created_at AT TIME ZONE 'UTC')::date AS day, COUNT(*) AS cnt
			FROM access_events ae
			JOIN event_types et ON et.id = ae.event_type_id
			WHERE et.code = 'secret_opened'
			  AND ae.created_at >= (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date - INTERVAL '13 days'
			GROUP BY 1
		)
		SELECT to_char(d.day, 'YYYY-MM-DD'),
		       COALESCE(c.cnt, 0),
		       COALESCE(o.cnt, 0)
		FROM days d
		LEFT JOIN created_counts c ON c.day = d.day
		LEFT JOIN opened_counts o ON o.day = d.day
		ORDER BY d.day ASC;
	`)
	if err != nil {
		return nil, err
	}
	resp.Daily = make([]models.DailyStat, 0, 14)
	for rowsDaily.Next() {
		var ds models.DailyStat
		if err := rowsDaily.Scan(&ds.Date, &ds.Created, &ds.Opened); err != nil {
			rowsDaily.Close()
			return nil, err
		}
		resp.Daily = append(resp.Daily, ds)
	}
	rowsDaily.Close()

	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN et.severity IN ('warning', 'critical') THEN 1 ELSE 0 END), 0)
		FROM access_events ae
		JOIN event_types et ON et.id = ae.event_type_id
		WHERE ae.created_at >= NOW() - INTERVAL '24 hours';
	`).Scan(&resp.Events24h, &resp.Warnings24h)
	if err != nil {
		return nil, err
	}

	return &resp, nil
}

func (db *DB) ListAdminSecrets(ctx context.Context, f models.AdminSecretsFilter) ([]models.SecretMeta, int, error) {
	_, _ = db.ExpireOverdueSecrets(ctx)

	args := make([]any, 0)
	where := []string{"1=1"}

	if f.Status != "" {
		args = append(args, f.Status)
		where = append(where, fmt.Sprintf("st.code = $%d", len(args)))
	}
	if f.Owner != "" {
		args = append(args, "%"+f.Owner+"%")
		where = append(where, fmt.Sprintf("u.login ILIKE $%d", len(args)))
	}
	if f.Query != "" {
		args = append(args, "%"+f.Query+"%")
		where = append(where, fmt.Sprintf("(s.slug ILIKE $%d OR s.label ILIKE $%d)", len(args), len(args)))
	}
	if f.From != nil {
		args = append(args, f.From.UTC())
		where = append(where, fmt.Sprintf("s.created_at >= $%d", len(args)))
	}
	if f.To != nil {
		args = append(args, f.To.UTC())
		where = append(where, fmt.Sprintf("s.created_at <= $%d", len(args)))
	}
	if f.HasPassword != nil {
		args = append(args, *f.HasPassword)
		where = append(where, fmt.Sprintf("s.has_password = $%d", len(args)))
	}

	whereClause := strings.Join(where, " AND ")

	var total int
	countSQL := fmt.Sprintf(`
		SELECT COUNT(*)
		FROM secrets s
		JOIN secret_statuses st ON st.id = s.status_id
		JOIN ttl_policies tp ON tp.id = s.ttl_policy_id
		LEFT JOIN users u ON u.id = s.owner_id
		WHERE %s;
	`, whereClause)
	if err := db.QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 10000 {
		limit = 10000
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	args = append(args, limit, offset)
	listSQL := fmt.Sprintf(`
		SELECT s.slug, s.label, st.code, st.name, tp.label,
		       s.has_password, s.has_attachment, s.payload_size, s.failed_attempts,
		       s.created_at, s.expires_at, s.closed_at, u.login
		FROM secrets s
		JOIN secret_statuses st ON st.id = s.status_id
		JOIN ttl_policies tp ON tp.id = s.ttl_policy_id
		LEFT JOIN users u ON u.id = s.owner_id
		WHERE %s
		ORDER BY s.created_at DESC, s.id DESC
		LIMIT $%d OFFSET $%d;
	`, whereClause, len(args)-1, len(args))

	rows, err := db.QueryContext(ctx, listSQL, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]models.SecretMeta, 0)
	for rows.Next() {
		m, err := scanSecretMeta(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, m)
	}
	return items, total, rows.Err()
}

func (db *DB) ListAdminUsers(ctx context.Context, query string) ([]models.AdminUser, error) {
	args := make([]any, 0)
	where := "1=1"
	if strings.TrimSpace(query) != "" {
		args = append(args, "%"+strings.TrimSpace(query)+"%")
		where = "(u.login ILIKE $1 OR u.display_name ILIKE $1)"
	}

	sqlQuery := fmt.Sprintf(`
		SELECT u.id, u.login, u.display_name, r.code, r.name, u.is_active,
		       u.created_at, u.last_login_at, COUNT(s.id) AS secrets_count
		FROM users u
		JOIN roles r ON r.id = u.role_id
		LEFT JOIN secrets s ON s.owner_id = u.id
		WHERE %s
		GROUP BY u.id, r.code, r.name
		ORDER BY u.id ASC;
	`, where)

	rows, err := db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	users := make([]models.AdminUser, 0)
	for rows.Next() {
		var (
			au          models.AdminUser
			createdAt   time.Time
			lastLoginAt sql.NullTime
		)
		if err := rows.Scan(
			&au.ID,
			&au.Login,
			&au.DisplayName,
			&au.Role,
			&au.RoleName,
			&au.IsActive,
			&createdAt,
			&lastLoginAt,
			&au.SecretsCount,
		); err != nil {
			return nil, err
		}
		au.CreatedAt = formatTime(createdAt)
		au.LastLoginAt = formatNullTime(lastLoginAt)
		users = append(users, au)
	}
	return users, rows.Err()
}

func (db *DB) AdminUpdateUser(ctx context.Context, targetID, actorID int, req models.AdminUpdateUserRequest, clientHash string) (*models.User, error) {
	existing, err := db.GetUserByID(ctx, targetID)
	if err != nil {
		return nil, err
	}

	if targetID == actorID {
		if req.IsActive != nil && !*req.IsActive {
			return nil, ErrSelfProtect
		}
		if req.Role != nil && *req.Role != existing.Role {
			return nil, ErrSelfProtect
		}
	}

	newDisplayName := existing.DisplayName
	if req.DisplayName != nil {
		dn := strings.TrimSpace(*req.DisplayName)
		if dn == "" || len([]rune(dn)) > 64 {
			return nil, ErrInvalidInput
		}
		newDisplayName = dn
	}

	newRole := existing.Role
	if req.Role != nil {
		r := strings.TrimSpace(*req.Role)
		if r != "admin" && r != "user" {
			return nil, ErrInvalidInput
		}
		newRole = r
	}

	newIsActive := existing.IsActive
	if req.IsActive != nil {
		newIsActive = *req.IsActive
	}

	if req.Password != nil && *req.Password != "" {
		pwd := *req.Password
		if len(pwd) < 8 || len(pwd) > 72 {
			return nil, ErrInvalidInput
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pwd), 10)
		if err != nil {
			return nil, err
		}
		_, err = db.ExecContext(ctx, `
			UPDATE users
			SET display_name = $1,
			    role_id = (SELECT id FROM roles WHERE code = $2),
			    is_active = $3,
			    password_hash = $4
			WHERE id = $5;
		`, newDisplayName, newRole, newIsActive, string(hash), targetID)
		if err != nil {
			return nil, err
		}
	} else {
		_, err = db.ExecContext(ctx, `
			UPDATE users
			SET display_name = $1,
			    role_id = (SELECT id FROM roles WHERE code = $2),
			    is_active = $3
			WHERE id = $4;
		`, newDisplayName, newRole, newIsActive, targetID)
		if err != nil {
			return nil, err
		}
	}

	details := fmt.Sprintf("user=%s, role=%s, active=%t", existing.Login, newRole, newIsActive)
	_ = db.LogEvent(ctx, "user_updated", nil, &actorID, clientHash, details)
	return db.GetUserByID(ctx, targetID)
}

func (db *DB) AdminDeleteUser(ctx context.Context, targetID, actorID int, clientHash string) error {
	if targetID == actorID {
		return ErrSelfProtect
	}
	existing, err := db.GetUserByID(ctx, targetID)
	if err != nil {
		return err
	}

	res, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = $1;`, targetID)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}

	_ = db.LogEvent(ctx, "user_updated", nil, &actorID, clientHash, "Удалён пользователь "+existing.Login)
	return nil
}

// Admin Policies

func (db *DB) ListAdminPolicies(ctx context.Context) ([]models.AdminPolicy, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT tp.id, tp.label, tp.minutes, tp.is_default, tp.is_active, COUNT(s.id) AS usage_count
		FROM ttl_policies tp
		LEFT JOIN secrets s ON s.ttl_policy_id = tp.id
		GROUP BY tp.id
		ORDER BY tp.minutes ASC;
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]models.AdminPolicy, 0)
	for rows.Next() {
		var ap models.AdminPolicy
		if err := rows.Scan(&ap.ID, &ap.Label, &ap.Minutes, &ap.IsDefault, &ap.IsActive, &ap.UsageCount); err != nil {
			return nil, err
		}
		items = append(items, ap)
	}
	return items, rows.Err()
}

func (db *DB) GetAdminPolicyByID(ctx context.Context, id int) (*models.AdminPolicy, error) {
	var ap models.AdminPolicy
	err := db.QueryRowContext(ctx, `
		SELECT tp.id, tp.label, tp.minutes, tp.is_default, tp.is_active, COUNT(s.id) AS usage_count
		FROM ttl_policies tp
		LEFT JOIN secrets s ON s.ttl_policy_id = tp.id
		WHERE tp.id = $1
		GROUP BY tp.id;
	`, id).Scan(&ap.ID, &ap.Label, &ap.Minutes, &ap.IsDefault, &ap.IsActive, &ap.UsageCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ap, nil
}

func (db *DB) CreateAdminPolicy(ctx context.Context, req models.AdminCreatePolicyRequest, actorID int, clientHash string) (*models.AdminPolicy, error) {
	label := strings.TrimSpace(req.Label)
	if label == "" || len([]rune(label)) > 32 {
		return nil, ErrInvalidInput
	}
	if req.Minutes < 5 || req.Minutes > 43200 {
		return nil, ErrInvalidInput
	}
	isActive := true
	if req.IsActive != nil {
		isActive = *req.IsActive
	}
	if req.IsDefault && !isActive {
		return nil, ErrDefaultPolicyConflict
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if req.IsDefault {
		if _, err := tx.ExecContext(ctx, `UPDATE ttl_policies SET is_default = FALSE WHERE is_default = TRUE;`); err != nil {
			return nil, err
		}
	}

	var newID int
	err = tx.QueryRowContext(ctx, `
		INSERT INTO ttl_policies (label, minutes, is_default, is_active)
		VALUES ($1, $2, $3, $4)
		RETURNING id;
	`, label, req.Minutes, req.IsDefault, isActive).Scan(&newID)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return nil, ErrDuplicateMinutes
		}
		return nil, err
	}

	details := fmt.Sprintf("Создана политика '%s' (%d мин)", label, req.Minutes)
	if err := logEventTx(ctx, tx, "policy_changed", nil, &actorID, clientHash, details); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return db.GetAdminPolicyByID(ctx, newID)
}

func (db *DB) UpdateAdminPolicy(ctx context.Context, id int, req models.AdminUpdatePolicyRequest, actorID int, clientHash string) (*models.AdminPolicy, error) {
	existing, err := db.GetAdminPolicyByID(ctx, id)
	if err != nil {
		return nil, err
	}

	newLabel := existing.Label
	if req.Label != nil {
		l := strings.TrimSpace(*req.Label)
		if l == "" || len([]rune(l)) > 32 {
			return nil, ErrInvalidInput
		}
		newLabel = l
	}

	newMinutes := existing.Minutes
	if req.Minutes != nil {
		if *req.Minutes < 5 || *req.Minutes > 43200 {
			return nil, ErrInvalidInput
		}
		newMinutes = *req.Minutes
	}

	newIsDefault := existing.IsDefault
	if req.IsDefault != nil {
		newIsDefault = *req.IsDefault
	}

	newIsActive := existing.IsActive
	if req.IsActive != nil {
		newIsActive = *req.IsActive
	}

	// Cannot deactivate default policy, and cannot unset default flag directly without setting another default
	if newIsDefault && !newIsActive {
		return nil, ErrDefaultPolicyConflict
	}
	if existing.IsDefault && !newIsDefault {
		return nil, ErrDefaultPolicyConflict
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if newIsDefault && !existing.IsDefault {
		if _, err := tx.ExecContext(ctx, `UPDATE ttl_policies SET is_default = FALSE WHERE is_default = TRUE AND id <> $1;`, id); err != nil {
			return nil, err
		}
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE ttl_policies
		SET label = $1, minutes = $2, is_default = $3, is_active = $4
		WHERE id = $5;
	`, newLabel, newMinutes, newIsDefault, newIsActive, id)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return nil, ErrDuplicateMinutes
		}
		return nil, err
	}

	details := fmt.Sprintf("Обновлена политика '%s' (%d мин, default=%t, active=%t)", newLabel, newMinutes, newIsDefault, newIsActive)
	if err := logEventTx(ctx, tx, "policy_changed", nil, &actorID, clientHash, details); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return db.GetAdminPolicyByID(ctx, id)
}

func (db *DB) DeleteAdminPolicy(ctx context.Context, id, actorID int, clientHash string) error {
	existing, err := db.GetAdminPolicyByID(ctx, id)
	if err != nil {
		return err
	}
	if existing.IsDefault || existing.UsageCount > 0 {
		return ErrPolicyInUse
	}

	res, err := db.ExecContext(ctx, `DELETE FROM ttl_policies WHERE id = $1;`, id)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23503" {
			return ErrPolicyInUse
		}
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}

	details := fmt.Sprintf("Удалена политика '%s' (%d мин)", existing.Label, existing.Minutes)
	_ = db.LogEvent(ctx, "policy_changed", nil, &actorID, clientHash, details)
	return nil
}

// Admin Events & Dictionaries

func (db *DB) ListAdminEvents(ctx context.Context, f models.AdminEventsFilter) ([]models.Event, int, error) {
	args := make([]any, 0)
	where := []string{"1=1"}

	if f.Type != "" {
		args = append(args, f.Type)
		where = append(where, fmt.Sprintf("et.code = $%d", len(args)))
	}
	if f.User != "" {
		args = append(args, "%"+f.User+"%")
		where = append(where, fmt.Sprintf("u.login ILIKE $%d", len(args)))
	}
	if f.Slug != "" {
		args = append(args, "%"+f.Slug+"%")
		where = append(where, fmt.Sprintf("s.slug ILIKE $%d", len(args)))
	}
	if f.Severity != "" {
		args = append(args, f.Severity)
		where = append(where, fmt.Sprintf("et.severity = $%d", len(args)))
	}
	if f.From != nil {
		args = append(args, f.From.UTC())
		where = append(where, fmt.Sprintf("ae.created_at >= $%d", len(args)))
	}
	if f.To != nil {
		args = append(args, f.To.UTC())
		where = append(where, fmt.Sprintf("ae.created_at <= $%d", len(args)))
	}

	whereClause := strings.Join(where, " AND ")

	var total int
	countSQL := fmt.Sprintf(`
		SELECT COUNT(*)
		FROM access_events ae
		JOIN event_types et ON et.id = ae.event_type_id
		LEFT JOIN secrets s ON s.id = ae.secret_id
		LEFT JOIN users u ON u.id = ae.user_id
		WHERE %s;
	`, whereClause)
	if err := db.QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 10000 {
		limit = 10000
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	args = append(args, limit, offset)
	listSQL := fmt.Sprintf(`
		SELECT ae.id, ae.created_at, et.code, et.name, et.severity,
		       s.slug, u.login, ae.client_hash, ae.details
		FROM access_events ae
		JOIN event_types et ON et.id = ae.event_type_id
		LEFT JOIN secrets s ON s.id = ae.secret_id
		LEFT JOIN users u ON u.id = ae.user_id
		WHERE %s
		ORDER BY ae.created_at DESC, ae.id DESC
		LIMIT $%d OFFSET $%d;
	`, whereClause, len(args)-1, len(args))

	rows, err := db.QueryContext(ctx, listSQL, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]models.Event, 0)
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, ev)
	}
	return items, total, rows.Err()
}

func (db *DB) GetDictionaries(ctx context.Context) (*models.DictionariesResponse, error) {
	resp := &models.DictionariesResponse{
		Roles:      make([]models.RoleDict, 0),
		Statuses:   make([]models.StatusDict, 0),
		EventTypes: make([]models.EventTypeDict, 0),
	}

	rowsRoles, err := db.QueryContext(ctx, `SELECT code, name, description FROM roles ORDER BY id ASC;`)
	if err != nil {
		return nil, err
	}
	for rowsRoles.Next() {
		var r models.RoleDict
		if err := rowsRoles.Scan(&r.Code, &r.Name, &r.Description); err != nil {
			rowsRoles.Close()
			return nil, err
		}
		resp.Roles = append(resp.Roles, r)
	}
	rowsRoles.Close()

	rowsStatuses, err := db.QueryContext(ctx, `SELECT code, name FROM secret_statuses ORDER BY id ASC;`)
	if err != nil {
		return nil, err
	}
	for rowsStatuses.Next() {
		var st models.StatusDict
		if err := rowsStatuses.Scan(&st.Code, &st.Name); err != nil {
			rowsStatuses.Close()
			return nil, err
		}
		resp.Statuses = append(resp.Statuses, st)
	}
	rowsStatuses.Close()

	rowsEvents, err := db.QueryContext(ctx, `SELECT code, name, severity FROM event_types ORDER BY id ASC;`)
	if err != nil {
		return nil, err
	}
	for rowsEvents.Next() {
		var et models.EventTypeDict
		if err := rowsEvents.Scan(&et.Code, &et.Name, &et.Severity); err != nil {
			rowsEvents.Close()
			return nil, err
		}
		resp.EventTypes = append(resp.EventTypes, et)
	}
	rowsEvents.Close()

	return resp, nil
}

func (db *DB) BuildReportData(ctx context.Context, from, to *time.Time) (*models.ReportData, error) {
	stats, err := db.GetAdminStats(ctx)
	if err != nil {
		return nil, err
	}

	secrets, _, err := db.ListAdminSecrets(ctx, models.AdminSecretsFilter{
		From:  from,
		To:    to,
		Limit: 5000,
	})
	if err != nil {
		return nil, err
	}

	users, err := db.ListAdminUsers(ctx, "")
	if err != nil {
		return nil, err
	}

	events, _, err := db.ListAdminEvents(ctx, models.AdminEventsFilter{
		From:  from,
		To:    to,
		Limit: 5000,
	})
	if err != nil {
		return nil, err
	}

	return &models.ReportData{
		GeneratedAt: time.Now().UTC(),
		From:        from,
		To:          to,
		Stats:       *stats,
		Secrets:     secrets,
		Users:       users,
		Events:      events,
	}, nil
}
