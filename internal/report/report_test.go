package report

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"one-time-secret/internal/models"
)

func sampleReportData() *models.ReportData {
	owner := "admin"
	slug := "aB3dE9"
	return &models.ReportData{
		GeneratedAt: time.Now().UTC(),
		Stats: models.AdminStatsResponse{
			UsersTotal:   2,
			UsersActive:  2,
			SecretsTotal: 5,
			ByStatus: models.ByStatusCounts{
				Active: 1,
				Read:   2,
				Burned: 1,
				Locked: 1,
			},
			Daily: []models.DailyStat{
				{Date: "2026-11-05", Created: 5, Opened: 2},
			},
			Events24h:   10,
			Warnings24h: 2,
		},
		Secrets: []models.SecretMeta{
			{
				Slug:        slug,
				Label:       "Тестовая заметка",
				Status:      "active",
				StatusName:  "Ожидает получателя",
				TTLLabel:    "1 час",
				HasPassword: true,
				PayloadSize: 256,
				CreatedAt:   "2026-11-05T10:00:00Z",
				ExpiresAt:   "2026-11-05T11:00:00Z",
				OwnerLogin:  &owner,
			},
		},
		Users: []models.AdminUser{
			{
				User: models.User{
					ID:          1,
					Login:       "admin",
					DisplayName: "Администратор",
					Role:        "admin",
					RoleName:    "Администратор",
					IsActive:    true,
					CreatedAt:   "2026-11-05T09:00:00Z",
				},
				SecretsCount: 5,
			},
		},
		Events: []models.Event{
			{
				ID:         1,
				CreatedAt:  "2026-11-05T10:00:00Z",
				Type:       "secret_created",
				TypeName:   "Секрет создан",
				Severity:   "info",
				Slug:       &slug,
				UserLogin:  &owner,
				ClientHash: "a1b2c3d4e5f6",
				Details:    "size=256B",
			},
		},
	}
}

func TestBuildXLSX(t *testing.T) {
	data := sampleReportData()
	xlsxBytes, err := BuildXLSX(data)
	if err != nil {
		t.Fatalf("BuildXLSX failed: %v", err)
	}
	if len(xlsxBytes) < 100 {
		t.Fatalf("expected non-empty xlsx bytes, got %d", len(xlsxBytes))
	}

	zr, err := zip.NewReader(bytes.NewReader(xlsxBytes), int64(len(xlsxBytes)))
	if err != nil {
		t.Fatalf("invalid zip archive: %v", err)
	}

	files := make(map[string]string)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("failed opening %s: %v", f.Name, err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = string(b)
	}

	wb, ok := files["xl/workbook.xml"]
	if !ok {
		t.Fatal("missing xl/workbook.xml")
	}
	for _, sheetName := range []string{"Сводка", "Секреты", "Пользователи", "Журнал"} {
		if !strings.Contains(wb, sheetName) {
			t.Fatalf("expected workbook.xml to contain sheet %q", sheetName)
		}
	}

	if !strings.Contains(files["xl/worksheets/sheet2.xml"], "Тестовая заметка") {
		t.Fatal("expected sheet2.xml to contain secret label")
	}
}

func TestBuildCSV(t *testing.T) {
	data := sampleReportData()
	for _, entity := range []string{"secrets", "users", "events"} {
		csvBytes, err := BuildCSV(entity, data)
		if err != nil {
			t.Fatalf("BuildCSV(%s) failed: %v", entity, err)
		}
		if len(csvBytes) < 3 || csvBytes[0] != 0xEF || csvBytes[1] != 0xBB || csvBytes[2] != 0xBF {
			t.Fatalf("expected UTF-8 BOM for %s", entity)
		}
		if !strings.Contains(string(csvBytes), ";") {
			t.Fatalf("expected semicolon separator in CSV for %s", entity)
		}
	}
}
