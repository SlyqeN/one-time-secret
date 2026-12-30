package report

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"

	"one-time-secret/internal/models"
)

type cellValue struct {
	text     string
	isNumber bool
	styleID  int
}

func strCell(val string, style int) cellValue {
	return cellValue{text: val, isNumber: false, styleID: style}
}

func numCell(val int, style int) cellValue {
	return cellValue{text: strconv.Itoa(val), isNumber: true, styleID: style}
}

func num64Cell(val int64, style int) cellValue {
	return cellValue{text: strconv.FormatInt(val, 10), isNumber: true, styleID: style}
}

func colName(index int) string {
	name := ""
	for index >= 0 {
		name = string(rune('A'+(index%26))) + name
		index = index/26 - 1
	}
	return name
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	cleaned := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' || r >= 0x20 {
			return r
		}
		return -1
	}, s)
	_ = xml.EscapeText(&b, []byte(cleaned))
	return b.String()
}

func buildWorksheetXML(rows [][]cellValue, colWidths []int) string {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	sb.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)

	if len(colWidths) > 0 {
		sb.WriteString(`<cols>`)
		for i, w := range colWidths {
			colIdx := i + 1
			fmt.Fprintf(&sb, `<col min="%d" max="%d" width="%d" customWidth="1"/>`, colIdx, colIdx, w)
		}
		sb.WriteString(`</cols>`)
	}

	sb.WriteString(`<sheetData>`)
	for rIdx, row := range rows {
		rowNum := rIdx + 1
		fmt.Fprintf(&sb, `<row r="%d">`, rowNum)
		for cIdx, cell := range row {
			ref := fmt.Sprintf("%s%d", colName(cIdx), rowNum)
			if cell.isNumber {
				fmt.Fprintf(&sb, `<c r="%s" s="%d"><v>%s</v></c>`, ref, cell.styleID, xmlEscape(cell.text))
			} else {
				fmt.Fprintf(&sb, `<c r="%s" t="inlineStr" s="%d"><is><t xml:space="preserve">%s</t></is></c>`, ref, cell.styleID, xmlEscape(cell.text))
			}
		}
		sb.WriteString(`</row>`)
	}
	sb.WriteString(`</sheetData>`)
	sb.WriteString(`</worksheet>`)
	return sb.String()
}

func derefStr(s *string, fallback string) string {
	if s == nil || *s == "" {
		return fallback
	}
	return *s
}

func boolRu(b bool) string {
	if b {
		return "Да"
	}
	return "Нет"
}

func BuildXLSX(data *models.ReportData) ([]byte, error) {
	if data == nil {
		return nil, fmt.Errorf("report data is nil")
	}

	genTime := data.GeneratedAt
	if genTime.IsZero() {
		genTime = time.Now().UTC()
	}

	periodStr := "За всё время"
	if data.From != nil && data.To != nil {
		periodStr = fmt.Sprintf("%s — %s", data.From.Format("2006-01-02"), data.To.Format("2006-01-02"))
	} else if data.From != nil {
		periodStr = fmt.Sprintf("С %s", data.From.Format("2006-01-02"))
	} else if data.To != nil {
		periodStr = fmt.Sprintf("По %s", data.To.Format("2006-01-02"))
	}

	// Sheet 1: Сводка
	summaryRows := [][]cellValue{
		{strCell("Secretik 2.0 — Сводный отчёт системы защищённой передачи данных", 2), strCell("", 2)},
		{strCell("Дата формирования (UTC)", 1), strCell(genTime.Format(time.RFC3339), 0)},
		{strCell("Отчётный период", 1), strCell(periodStr, 0)},
		{strCell("", 0), strCell("", 0)},
		{strCell("Показатель", 1), strCell("Значение", 1)},
		{strCell("Пользователей всего", 0), numCell(data.Stats.UsersTotal, 0)},
		{strCell("Активных пользователей", 0), numCell(data.Stats.UsersActive, 0)},
		{strCell("Секретов всего", 0), numCell(data.Stats.SecretsTotal, 0)},
		{strCell("Ожидают получателя (active)", 0), numCell(data.Stats.ByStatus.Active, 0)},
		{strCell("Прочитаны (read)", 0), numCell(data.Stats.ByStatus.Read, 0)},
		{strCell("Уничтожены вручную (burned)", 0), numCell(data.Stats.ByStatus.Burned, 0)},
		{strCell("Истёк срок хранения (expired)", 0), numCell(data.Stats.ByStatus.Expired, 0)},
		{strCell("Заблокированы после подбора пароля (locked)", 0), numCell(data.Stats.ByStatus.Locked, 0)},
		{strCell("Событий за 24 часа", 0), numCell(data.Stats.Events24h, 0)},
		{strCell("Предупреждений/инцидентов за 24 часа", 0), numCell(data.Stats.Warnings24h, 0)},
		{strCell("", 0), strCell("", 0)},
		{strCell("Динамика за 14 дней (Дата)", 1), strCell("Создано", 1), strCell("Прочитано", 1)},
	}
	for _, d := range data.Stats.Daily {
		summaryRows = append(summaryRows, []cellValue{
			strCell(d.Date, 0),
			numCell(d.Created, 0),
			numCell(d.Opened, 0),
		})
	}

	// Sheet 2: Секреты
	secretRows := [][]cellValue{
		{
			strCell("Код (Slug)", 1),
			strCell("Метка", 1),
			strCell("Статус (код)", 1),
			strCell("Статус", 1),
			strCell("Владелец", 1),
			strCell("Срок хранения", 1),
			strCell("Пароль", 1),
			strCell("Вложение", 1),
			strCell("Размер (байт)", 1),
			strCell("Ошибок пароля", 1),
			strCell("Создан (UTC)", 1),
			strCell("Истекает (UTC)", 1),
			strCell("Закрыт (UTC)", 1),
		},
	}
	for _, s := range data.Secrets {
		secretRows = append(secretRows, []cellValue{
			strCell(s.Slug, 0),
			strCell(s.Label, 0),
			strCell(s.Status, 0),
			strCell(s.StatusName, 0),
			strCell(derefStr(s.OwnerLogin, "Гость"), 0),
			strCell(s.TTLLabel, 0),
			strCell(boolRu(s.HasPassword), 0),
			strCell(boolRu(s.HasAttachment), 0),
			numCell(s.PayloadSize, 0),
			numCell(s.FailedAttempts, 0),
			strCell(s.CreatedAt, 0),
			strCell(s.ExpiresAt, 0),
			strCell(derefStr(s.ClosedAt, "—"), 0),
		})
	}

	// Sheet 3: Пользователи
	userRows := [][]cellValue{
		{
			strCell("ID", 1),
			strCell("Логин", 1),
			strCell("Имя", 1),
			strCell("Роль (код)", 1),
			strCell("Роль", 1),
			strCell("Активен", 1),
			strCell("Секретов создано", 1),
			strCell("Дата регистрации (UTC)", 1),
			strCell("Последний вход (UTC)", 1),
		},
	}
	for _, u := range data.Users {
		userRows = append(userRows, []cellValue{
			numCell(u.ID, 0),
			strCell(u.Login, 0),
			strCell(u.DisplayName, 0),
			strCell(u.Role, 0),
			strCell(u.RoleName, 0),
			strCell(boolRu(u.IsActive), 0),
			numCell(u.SecretsCount, 0),
			strCell(u.CreatedAt, 0),
			strCell(derefStr(u.LastLoginAt, "—"), 0),
		})
	}

	// Sheet 4: Журнал
	eventRows := [][]cellValue{
		{
			strCell("ID", 1),
			strCell("Время (UTC)", 1),
			strCell("Тип (код)", 1),
			strCell("Событие", 1),
			strCell("Важность", 1),
			strCell("Секрет (Slug)", 1),
			strCell("Пользователь", 1),
			strCell("Хэш клиента", 1),
			strCell("Подробности", 1),
		},
	}
	for _, ev := range data.Events {
		eventRows = append(eventRows, []cellValue{
			num64Cell(ev.ID, 0),
			strCell(ev.CreatedAt, 0),
			strCell(ev.Type, 0),
			strCell(ev.TypeName, 0),
			strCell(ev.Severity, 0),
			strCell(derefStr(ev.Slug, "—"), 0),
			strCell(derefStr(ev.UserLogin, "—"), 0),
			strCell(ev.ClientHash, 0),
			strCell(ev.Details, 0),
		})
	}

	files := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
			`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>` +
			`<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
			`<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
			`<Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
			`<Override PartName="/xl/worksheets/sheet4.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
			`</Types>`,

		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
			`</Relationships>`,

		"xl/workbook.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<sheets>` +
			`<sheet name="Сводка" sheetId="1" r:id="rId1"/>` +
			`<sheet name="Секреты" sheetId="2" r:id="rId2"/>` +
			`<sheet name="Пользователи" sheetId="3" r:id="rId3"/>` +
			`<sheet name="Журнал" sheetId="4" r:id="rId4"/>` +
			`</sheets>` +
			`</workbook>`,

		"xl/_rels/workbook.xml.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>` +
			`<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>` +
			`<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>` +
			`<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet4.xml"/>` +
			`<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>` +
			`</Relationships>`,

		"xl/styles.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
			`<fonts count="3">` +
			`<font><sz val="11"/><name val="Calibri"/></font>` +
			`<font><b/><sz val="11"/><name val="Calibri"/></font>` +
			`<font><b/><sz val="13"/><name val="Calibri"/></font>` +
			`</fonts>` +
			`<fills count="3">` +
			`<fill><patternFill patternType="none"/></fill>` +
			`<fill><patternFill patternType="gray125"/></fill>` +
			`<fill><patternFill patternType="solid"><fgColor rgb="FFE8EEF5"/></patternFill></fill>` +
			`</fills>` +
			`<borders count="2">` +
			`<border><left/><right/><top/><bottom/><diagonal/></border>` +
			`<border><left style="thin"/><right style="thin"/><top style="thin"/><bottom style="thin"/><diagonal/></border>` +
			`</borders>` +
			`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
			`<cellXfs count="3">` +
			`<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"/>` +
			`<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/>` +
			`<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>` +
			`</cellXfs>` +
			`</styleSheet>`,

		"xl/worksheets/sheet1.xml": buildWorksheetXML(summaryRows, []int{42, 24, 18}),
		"xl/worksheets/sheet2.xml": buildWorksheetXML(secretRows, []int{14, 24, 14, 24, 16, 16, 10, 12, 14, 14, 24, 24, 24}),
		"xl/worksheets/sheet3.xml": buildWorksheetXML(userRows, []int{8, 18, 24, 14, 20, 12, 18, 24, 24}),
		"xl/worksheets/sheet4.xml": buildWorksheetXML(eventRows, []int{10, 24, 20, 32, 14, 16, 18, 16, 36}),
	}

	orderedNames := []string{
		"[Content_Types].xml",
		"_rels/.rels",
		"xl/workbook.xml",
		"xl/_rels/workbook.xml.rels",
		"xl/styles.xml",
		"xl/worksheets/sheet1.xml",
		"xl/worksheets/sheet2.xml",
		"xl/worksheets/sheet3.xml",
		"xl/worksheets/sheet4.xml",
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range orderedNames {
		fw, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := fw.Write([]byte(files[name])); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func BuildCSV(entity string, data *models.ReportData) ([]byte, error) {
	if data == nil {
		return nil, fmt.Errorf("report data is nil")
	}
	if entity == "" {
		entity = "secrets"
	}

	var buf bytes.Buffer
	// UTF-8 BOM for Microsoft Excel compatibility
	buf.Write([]byte{0xEF, 0xBB, 0xBF})

	w := csv.NewWriter(&buf)
	w.Comma = ';'

	switch entity {
	case "secrets":
		_ = w.Write([]string{
			"Slug", "Метка", "Статус (код)", "Статус", "Владелец",
			"Срок хранения", "Пароль", "Вложение", "Размер (байт)",
			"Ошибок пароля", "Создан", "Истекает", "Закрыт",
		})
		for _, s := range data.Secrets {
			_ = w.Write([]string{
				s.Slug,
				s.Label,
				s.Status,
				s.StatusName,
				derefStr(s.OwnerLogin, "Гость"),
				s.TTLLabel,
				boolRu(s.HasPassword),
				boolRu(s.HasAttachment),
				strconv.Itoa(s.PayloadSize),
				strconv.Itoa(s.FailedAttempts),
				s.CreatedAt,
				s.ExpiresAt,
				derefStr(s.ClosedAt, ""),
			})
		}

	case "users":
		_ = w.Write([]string{
			"ID", "Логин", "Имя", "Роль (код)", "Роль",
			"Активен", "Секретов создано", "Создан", "Последний вход",
		})
		for _, u := range data.Users {
			_ = w.Write([]string{
				strconv.Itoa(u.ID),
				u.Login,
				u.DisplayName,
				u.Role,
				u.RoleName,
				boolRu(u.IsActive),
				strconv.Itoa(u.SecretsCount),
				u.CreatedAt,
				derefStr(u.LastLoginAt, ""),
			})
		}

	case "events":
		_ = w.Write([]string{
			"ID", "Время", "Тип (код)", "Событие", "Важность",
			"Секрет (Slug)", "Пользователь", "Хэш клиента", "Подробности",
		})
		for _, ev := range data.Events {
			_ = w.Write([]string{
				strconv.FormatInt(ev.ID, 10),
				ev.CreatedAt,
				ev.Type,
				ev.TypeName,
				ev.Severity,
				derefStr(ev.Slug, ""),
				derefStr(ev.UserLogin, ""),
				ev.ClientHash,
				ev.Details,
			})
		}

	default:
		return nil, fmt.Errorf("unknown entity: %s", entity)
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
