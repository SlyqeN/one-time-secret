package models

import "time"

type ErrorResponse struct {
	Error        string `json:"error"`
	Message      string `json:"message"`
	AttemptsLeft *int   `json:"attempts_left,omitempty"`
}

type User struct {
	ID          int     `json:"id"`
	Login       string  `json:"login"`
	DisplayName string  `json:"display_name"`
	Role        string  `json:"role"`
	RoleName    string  `json:"role_name"`
	IsActive    bool    `json:"is_active"`
	CreatedAt   string  `json:"created_at"`
	LastLoginAt *string `json:"last_login_at"`
}

type UserWithPassword struct {
	User
	RoleID       int
	PasswordHash string
}

type AdminUser struct {
	User
	SecretsCount int `json:"secrets_count"`
}

type Policy struct {
	ID        int    `json:"id"`
	Label     string `json:"label"`
	Minutes   int    `json:"minutes"`
	IsDefault bool   `json:"is_default"`
	IsActive  bool   `json:"is_active"`
}

type AdminPolicy struct {
	Policy
	UsageCount int `json:"usage_count"`
}

type SecretMeta struct {
	Slug           string  `json:"slug"`
	Label          string  `json:"label"`
	Status         string  `json:"status"`
	StatusName     string  `json:"status_name"`
	TTLLabel       string  `json:"ttl_label"`
	HasPassword    bool    `json:"has_password"`
	HasAttachment  bool    `json:"has_attachment"`
	PayloadSize    int     `json:"payload_size"`
	FailedAttempts int     `json:"failed_attempts"`
	CreatedAt      string  `json:"created_at"`
	ExpiresAt      string  `json:"expires_at"`
	ClosedAt       *string `json:"closed_at"`
	OwnerLogin     *string `json:"owner_login"`
}

type Event struct {
	ID         int64   `json:"id"`
	CreatedAt  string  `json:"created_at"`
	Type       string  `json:"type"`
	TypeName   string  `json:"type_name"`
	Severity   string  `json:"severity"`
	Slug       *string `json:"slug"`
	UserLogin  *string `json:"user_login"`
	ClientHash string  `json:"client_hash"`
	Details    string  `json:"details"`
}

type RoleDict struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type StatusDict struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

type EventTypeDict struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
}

type DictionariesResponse struct {
	Roles      []RoleDict      `json:"roles"`
	Statuses   []StatusDict    `json:"statuses"`
	EventTypes []EventTypeDict `json:"event_types"`
}

type ConfigResponse struct {
	Policies        []Policy `json:"policies"`
	User            *User    `json:"user"`
	MaxPayloadBytes int      `json:"max_payload_bytes"`
}

type CreateSecretRequest struct {
	Data          string `json:"data"`
	Password      string `json:"password,omitempty"`
	TTLPolicyID   int    `json:"ttl_policy_id,omitempty"`
	TTL           int    `json:"ttl,omitempty"`
	Label         string `json:"label,omitempty"`
	HasAttachment bool   `json:"has_attachment,omitempty"`
}

type CreateSecretResponse struct {
	Slug      string `json:"slug"`
	ExpiresAt string `json:"expires_at"`
}

type SecretStatusResponse struct {
	HasPassword bool   `json:"has_password"`
	ExpiresAt   string `json:"expires_at"`
}

type SecretResponse struct {
	Data string `json:"data"`
}

type GetSecretRequest struct {
	Password string `json:"password,omitempty"`
}

type RegisterRequest struct {
	Login       string `json:"login"`
	DisplayName string `json:"display_name"`
	Password    string `json:"password"`
}

type LoginRequest struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type AuthResponse struct {
	User User `json:"user"`
}

type StatusCounts struct {
	Total   int `json:"total"`
	Active  int `json:"active"`
	Read    int `json:"read"`
	Burned  int `json:"burned"`
	Expired int `json:"expired"`
	Locked  int `json:"locked"`
}

type ByStatusCounts struct {
	Active  int `json:"active"`
	Read    int `json:"read"`
	Burned  int `json:"burned"`
	Expired int `json:"expired"`
	Locked  int `json:"locked"`
}

type MySecretsResponse struct {
	Items []SecretMeta `json:"items"`
	Stats StatusCounts `json:"stats"`
}

type DailyStat struct {
	Date    string `json:"date"`
	Created int    `json:"created"`
	Opened  int    `json:"opened"`
}

type AdminStatsResponse struct {
	UsersTotal   int            `json:"users_total"`
	UsersActive  int            `json:"users_active"`
	SecretsTotal int            `json:"secrets_total"`
	ByStatus     ByStatusCounts `json:"by_status"`
	Daily        []DailyStat    `json:"daily"`
	Events24h    int            `json:"events_24h"`
	Warnings24h  int            `json:"warnings_24h"`
}

type AdminSecretsFilter struct {
	Status      string
	Owner       string
	Query       string
	From        *time.Time
	To          *time.Time
	HasPassword *bool
	Limit       int
	Offset      int
}

type AdminEventsFilter struct {
	Type     string
	User     string
	Slug     string
	Severity string
	From     *time.Time
	To       *time.Time
	Limit    int
	Offset   int
}

type AdminCreateUserRequest struct {
	Login       string `json:"login"`
	DisplayName string `json:"display_name"`
	Password    string `json:"password"`
	Role        string `json:"role"`
}

type AdminUpdateUserRequest struct {
	DisplayName *string `json:"display_name,omitempty"`
	Role        *string `json:"role,omitempty"`
	IsActive    *bool   `json:"is_active,omitempty"`
	Password    *string `json:"password,omitempty"`
}

type AdminCreatePolicyRequest struct {
	Label     string `json:"label"`
	Minutes   int    `json:"minutes"`
	IsDefault bool   `json:"is_default"`
	IsActive  *bool  `json:"is_active,omitempty"`
}

type AdminUpdatePolicyRequest struct {
	Label     *string `json:"label,omitempty"`
	Minutes   *int    `json:"minutes,omitempty"`
	IsDefault *bool   `json:"is_default,omitempty"`
	IsActive  *bool   `json:"is_active,omitempty"`
}

type ReportData struct {
	GeneratedAt time.Time
	From        *time.Time
	To          *time.Time
	Stats       AdminStatsResponse
	Secrets     []SecretMeta
	Users       []AdminUser
	Events      []Event
}
