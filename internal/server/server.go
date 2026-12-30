package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"net/http"
	"time"

	"one-time-secret/internal/database"
	"one-time-secret/internal/models"
)

//go:embed web/*
var webFS embed.FS

const MaxPayloadBytes = 4194304 // 4 MiB

type SecretStore interface {
	GetActivePolicies(ctx context.Context) ([]models.Policy, error)
	ResolvePolicy(ctx context.Context, policyID, ttlMinutes int) (*models.Policy, error)
	CreateSecret(ctx context.Context, params database.CreateSecretParams) (int64, error)
	GetSecretStatus(ctx context.Context, slug string) (*models.SecretStatusResponse, error)
	ConsumeSecret(ctx context.Context, slug, password string, userID *int, clientHash string) (string, int, error)
	BurnSecret(ctx context.Context, slug string, ownerOnlyID *int, actorUserID *int, clientHash, reason string) error

	GetUserByID(ctx context.Context, id int) (*models.User, error)
	RegisterUser(ctx context.Context, login, displayName, password, roleCode, clientHash string, updateLastLogin bool) (*models.User, error)
	AuthenticateUser(ctx context.Context, login, password, clientHash string) (*models.User, error)

	ListUserSecrets(ctx context.Context, userID int, statusFilter, queryFilter string) (*models.MySecretsResponse, error)
	GetSecretEventsForUser(ctx context.Context, slug string, userID int, isAdmin bool) ([]models.Event, error)

	GetAdminStats(ctx context.Context) (*models.AdminStatsResponse, error)
	ListAdminSecrets(ctx context.Context, f models.AdminSecretsFilter) ([]models.SecretMeta, int, error)
	ListAdminUsers(ctx context.Context, query string) ([]models.AdminUser, error)
	AdminUpdateUser(ctx context.Context, targetID, actorID int, req models.AdminUpdateUserRequest, clientHash string) (*models.User, error)
	AdminDeleteUser(ctx context.Context, targetID, actorID int, clientHash string) error

	ListAdminPolicies(ctx context.Context) ([]models.AdminPolicy, error)
	CreateAdminPolicy(ctx context.Context, req models.AdminCreatePolicyRequest, actorID int, clientHash string) (*models.AdminPolicy, error)
	UpdateAdminPolicy(ctx context.Context, id int, req models.AdminUpdatePolicyRequest, actorID int, clientHash string) (*models.AdminPolicy, error)
	DeleteAdminPolicy(ctx context.Context, id, actorID int, clientHash string) error

	ListAdminEvents(ctx context.Context, f models.AdminEventsFilter) ([]models.Event, int, error)
	GetDictionaries(ctx context.Context) (*models.DictionariesResponse, error)
	BuildReportData(ctx context.Context, from, to *time.Time) (*models.ReportData, error)
}

type Server struct {
	mux        *http.ServeMux
	handler    http.Handler
	db         SecretStore
	cryptoKey  []byte
	sessionKey []byte
	limiter    *rateLimiter
}

func New(db SecretStore, key ...[]byte) *Server {
	var cryptoKey []byte
	if len(key) > 0 && len(key[0]) == 32 {
		cryptoKey = key[0]
	} else {
		panic("server.New: expected a configured 32-byte key")
	}

	mac := hmac.New(sha256.New, cryptoKey)
	mac.Write([]byte("secretik-2.0-session-hmac-key"))
	sessionKey := mac.Sum(nil)

	s := &Server{
		mux:        http.NewServeMux(),
		db:         db,
		cryptoKey:  cryptoKey,
		sessionKey: sessionKey,
		limiter:    newRateLimiter(300, time.Minute),
	}
	s.routes()
	s.handler = securityHeadersMiddleware(originCheckMiddleware(s.mux))
	return s
}

func (s *Server) Mux() *http.ServeMux {
	return s.mux
}

func (s *Server) Handler() http.Handler {
	return s.handler
}
