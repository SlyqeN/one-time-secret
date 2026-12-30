package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"one-time-secret/internal/config"
	"one-time-secret/internal/database"
	"one-time-secret/internal/server"
)

func main() {
	slog.Info("Старт приложения One-Time Secret...")

	cfg := config.Load()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var db *database.DB
	var err error
	for attempt := 1; attempt <= 10; attempt++ {
		db, err = database.New(cfg.DatabaseURL)
		if err == nil {
			break
		}
		slog.Warn("Ожидание готовности PostgreSQL...", "attempt", attempt, "error", err)
		select {
		case <-ctx.Done():
			os.Exit(1)
		case <-time.After(1500 * time.Millisecond):
		}
	}
	if err != nil {
		slog.Error("Критическая ошибка инициализации БД", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	db.SetAdminCredentials(cfg.AdminLogin, cfg.AdminPassword)
	if err := db.InitSchema(ctx); err != nil {
		slog.Error("Ошибка создания схемы БД", "error", err)
		os.Exit(1)
	}

	// Фоновый воркер очистки истёкших секретов
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := db.DeleteExpired(context.Background()); err != nil {
					slog.Error("Ошибка очистки просроченных секретов", "error", err)
				}
			}
		}
	}()

	srv := server.New(db, cfg.EncryptionKey)

	httpServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// Запуск HTTP сервера в горутине
	go func() {
		slog.Info("Сервер успешно запущен", "port", cfg.Port)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("Сервер аварийно завершил работу", "error", err)
			os.Exit(1)
		}
	}()

	// Ожидание сигнала завершения
	<-ctx.Done()
	slog.Info("Получен сигнал завершения. Плавная остановка (graceful shutdown)...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		slog.Error("Ошибка при плавной остановке сервера", "error", err)
	} else {
		slog.Info("Сервер корректно остановлен.")
	}
}
