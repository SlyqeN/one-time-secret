package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"os"
	"strconv"
)

type Config struct {
	Port          int
	DatabaseURL   string
	EncryptionKey []byte
	AdminLogin    string
	AdminPassword string
}

func Load() Config {
	portStr := os.Getenv("PORT")
	if portStr == "" {
		portStr = os.Getenv("APP_PORT")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		port = 8888
	}

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		slog.Error("DATABASE_URL is required")
		os.Exit(1)
	}

	adminLogin := os.Getenv("ADMIN_LOGIN")
	if adminLogin == "" {
		adminLogin = "admin"
	}

	adminPassword := os.Getenv("ADMIN_PASSWORD")
	if adminPassword == "" {
		slog.Error("ADMIN_PASSWORD is required")
		os.Exit(1)
	}

	rawKey := os.Getenv("MASTER_ENCRYPTION_KEY")
	if rawKey == "" {
		rawKey = os.Getenv("SECRET_KEY")
	}

	var encKey []byte
	if rawKey != "" {
		if len(rawKey) == 64 {
			if decoded, err := hex.DecodeString(rawKey); err == nil && len(decoded) == 32 {
				encKey = decoded
			}
		}
		if len(encKey) == 0 {
			if len(rawKey) == 32 {
				encKey = []byte(rawKey)
			} else {
				sum := sha256.Sum256([]byte(rawKey))
				encKey = sum[:]
				slog.Info("MASTER_ENCRYPTION_KEY нормализован до 256-битного ключа через SHA-256.")
			}
		}
	}

	if len(encKey) == 0 {
		encKey = make([]byte, 32)
		if _, err := rand.Read(encKey); err != nil {
			slog.Error("Unable to initialize the session key", "error", err)
			os.Exit(1)
		} else {
			slog.Info("MASTER_ENCRYPTION_KEY не задан. Сгенерирован 256-битный случайный ключ для текущей сессии.")
		}
	}

	return Config{
		Port:          port,
		DatabaseURL:   databaseURL,
		EncryptionKey: encKey,
		AdminLogin:    adminLogin,
		AdminPassword: adminPassword,
	}
}
