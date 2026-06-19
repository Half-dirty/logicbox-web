package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"

	_ "github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"
)

func Open(ctx context.Context, dsn string) (*sql.DB, error) {
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func ApplySchema(ctx context.Context, db *sql.DB, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat schema %s: %w", path, err)
	}
	if !info.IsDir() {
		return applySQLFile(ctx, db, path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return fmt.Errorf("read migrations dir %s: %w", path, err)
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		files = append(files, filepath.Join(path, entry.Name()))
	}
	sort.Strings(files)
	for _, file := range files {
		if err := applySQLFile(ctx, db, file); err != nil {
			return err
		}
	}
	return nil
}

func applySQLFile(ctx context.Context, db *sql.DB, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read schema %s: %w", path, err)
	}
	if _, err := db.ExecContext(ctx, string(b)); err != nil {
		return fmt.Errorf("apply schema %s: %w", path, err)
	}
	return nil
}

func SeedDemo(ctx context.Context, db *sql.DB, uploadDir string) error {
	roles := []struct {
		Name        string
		Title       string
		Description string
		Permissions string
	}{
		{"admin", "Администратор", "Управление пользователями, ролями, доступами и локальными клиентами", `{"admin":true}`},
		{"engineer", "Инженер", "Работа с закрепленными объектами, контроллерами, файлами, диагностикой и конфигурациями", `{"objects":"write","configs":"upload"}`},
		{"lead_engineer", "Ведущий инженер", "Контроль актуальности конфигураций и полноты данных по закрепленным объектам", `{"objects":"write","configs":"verify"}`},
		{"observer", "Наблюдатель", "Просмотр данных без права изменения", `{"objects":"read"}`},
	}
	for _, r := range roles {
		if err := ensureRole(ctx, db, r.Name, r.Title, r.Description, r.Permissions); err != nil {
			return err
		}
	}

	users := []struct {
		Role  string
		Name  string
		Login string
		Email string
		Pass  string
	}{
		{"admin", "Администратор системы", "admin", "admin@example.local", "admin123"},
		{"engineer", "Александр Игоревич Котов", "engineer01", "engineer01@example.local", "engineer123"},
		{"engineer", "Мария Андреевна Соколова", "engineer02", "engineer02@example.local", "engineer123"},
		{"engineer", "Дмитрий Павлович Орлов", "engineer03", "engineer03@example.local", "engineer123"},
		{"engineer", "Елена Сергеевна Морозова", "engineer04", "engineer04@example.local", "engineer123"},
		{"engineer", "Роман Викторович Волков", "engineer05", "engineer05@example.local", "engineer123"},
		{"engineer", "Антон Михайлович Лебедев", "engineer06", "engineer06@example.local", "engineer123"},
		{"engineer", "Сергей Олегович Николаев", "engineer07", "engineer07@example.local", "engineer123"},
		{"engineer", "Артём Денисович Фёдоров", "engineer08", "engineer08@example.local", "engineer123"},
		{"engineer", "Ольга Игоревна Захарова", "engineer09", "engineer09@example.local", "engineer123"},
		{"engineer", "Кузнецов Никита Владимирович", "engineer10", "engineer10@example.local", "engineer123"},
		{"lead_engineer", "Петров Иван Алексеевич", "lead01", "lead01@example.local", "lead123"},
		{"lead_engineer", "Васильев Андрей Романович", "lead02", "lead02@example.local", "lead123"},
		{"lead_engineer", "Смирнова Наталья Евгеньевна", "lead03", "lead03@example.local", "lead123"},
		{"lead_engineer", "Григорьев Максим Олегович", "lead04", "lead04@example.local", "lead123"},
		{"lead_engineer", "Кириллова Анна Дмитриевна", "lead05", "lead05@example.local", "lead123"},
		{"observer", "Иванов Илья Сергеевич", "observer01", "observer01@example.local", "observer123"},
		{"observer", "Семенова Дарья Павловна", "observer02", "observer02@example.local", "observer123"},
		{"observer", "Михайлов Алексей Владимирович", "observer03", "observer03@example.local", "observer123"},
	}
	for _, u := range users {
		if err := ensureUser(ctx, db, u.Role, u.Name, u.Login, u.Email, u.Pass); err != nil {
			return err
		}
	}

	objects := []struct {
		Parent      string
		Name        string
		Type        string
		Location    string
		Description string
	}{
		{"", "Метрополитен Москвы", "organization", "Москва", "Организация-заказчик, для которой ведется учет объектов АСУТП"},
		{"", "НПЦ-ИТ Электропривод", "organization", "Москва", "Инженерная организация, выполняющая разработку и сопровождение решений на LogicBox"},
		{"Метрополитен Москвы", "Станция Варшавская", "site", "Москва, станция Варшавская", "Эксплуатационный участок станции метро"},
		{"Метрополитен Москвы", "Электродепо Южное", "site", "Москва", "Участок электродепо с вентиляционным оборудованием"},
		{"НПЦ-ИТ Электропривод", "Испытательный участок АСУТП", "site", "Производственная площадка", "Участок для проверки шкафов управления перед вводом в эксплуатацию"},
		{"НПЦ-ИТ Электропривод", "Учебная лаборатория LogicBox", "site", "Московский Политех", "Учебно-демонстрационный участок для проверки веб-системы и стендов LogicBox"},
		{"Станция Варшавская", "Вентиляционная система станции", "stand", "Венткамера станции Варшавская", "Стенд вентиляционного оборудования станции"},
		{"Станция Варшавская", "Насосная станция дренажа", "stand", "Дренажная камера станции Варшавская", "Стенд контроля и диагностики дренажного оборудования"},
		{"Электродепо Южное", "Вентиляция депо", "stand", "Электродепо Южное", "Стенд вентиляции производственных помещений депо"},
		{"Учебная лаборатория LogicBox", "Стенд LogicBox", "stand", "Лабораторный стенд", "Учебный стенд для проверки интерфейсов и импорта данных"},
		{"Вентиляционная система станции", "ШУ ВОМ-1", "cabinet", "Венткамера 1", "Шкаф управления вентилятором особой мощности №1"},
		{"Вентиляционная система станции", "ШУ ВОМ-2", "cabinet", "Венткамера 2", "Шкаф управления вентилятором особой мощности №2"},
		{"Насосная станция дренажа", "ШУ Дренаж-1", "cabinet", "Дренажная камера", "Шкаф управления насосной группой дренажа"},
		{"Вентиляция депо", "ШУ ВД-1", "cabinet", "Машинный зал депо", "Шкаф управления вентиляцией депо"},
		{"Стенд LogicBox", "Шкаф учебного стенда", "cabinet", "Лаборатория", "Шкаф учебного стенда LogicBox"},
	}
	for _, o := range objects {
		if _, err := ensureObject(ctx, db, o.Parent, o.Name, o.Type, o.Location, o.Description); err != nil {
			return err
		}
	}

	controllers := []struct {
		Cabinet   string
		Name      string
		IP        string
		MAC       string
		Serial    string
		Firmware  string
		Inventory string
		Status    string
		CreatedBy string
		Comment   string
	}{
		{"ШУ ВОМ-1", "LB-VOM1-MAIN", "10.10.1.11", "00:11:22:10:01:11", "LB241-VOM1-001", "1.8.2", "METRO-VOM1-PLC1", "active", "engineer01", "Основной контроллер шкафа ШУ ВОМ-1"},
		{"ШУ ВОМ-1", "LB-VOM1-RES", "10.10.1.12", "00:11:22:10:01:12", "LB241-VOM1-002", "1.8.2", "METRO-VOM1-PLC2", "inactive", "engineer01", "Резервный контроллер шкафа ШУ ВОМ-1"},
		{"ШУ ВОМ-2", "LB-VOM2-MAIN", "10.10.2.11", "00:11:22:10:02:11", "LB241-VOM2-001", "1.8.1", "METRO-VOM2-PLC1", "active", "engineer02", "Основной контроллер шкафа ШУ ВОМ-2"},
		{"ШУ ВОМ-2", "LB-VOM2-RES", "10.10.2.12", "00:11:22:10:02:12", "LB241-VOM2-002", "1.8.1", "METRO-VOM2-PLC2", "inactive", "engineer02", "Резервный контроллер шкафа ШУ ВОМ-2"},
		{"ШУ Дренаж-1", "LB-DRN1-MAIN", "10.10.3.11", "00:11:22:10:03:11", "LB241-DRN1-001", "1.7.9", "METRO-DRN1-PLC1", "active", "engineer05", "Контроллер насосной группы дренажа"},
		{"ШУ Дренаж-1", "LB-DRN1-IO", "10.10.3.12", "00:11:22:10:03:12", "LB241-DRN1-002", "1.7.9", "METRO-DRN1-PLC2", "active", "engineer05", "Контроллер вспомогательных сигналов дренажного шкафа"},
		{"ШУ ВД-1", "LB-DEPOT-VENT-1", "10.20.1.11", "00:11:22:20:01:11", "LB241-DEPOT-001", "1.8.0", "DEPOT-VENT-PLC1", "active", "engineer06", "Контроллер приточной вентиляции депо"},
		{"ШУ ВД-1", "LB-DEPOT-VENT-2", "10.20.1.12", "00:11:22:20:01:12", "LB241-DEPOT-002", "1.8.0", "DEPOT-VENT-PLC2", "active", "engineer07", "Контроллер вытяжной вентиляции депо"},
		{"Шкаф учебного стенда", "LB-LAB-241", "192.168.30.10", "00:11:22:30:00:10", "LB241-LAB-001", "1.9.0", "LAB-LOGICBOX-001", "active", "engineer10", "Контроллер учебного стенда LogicBox"},
	}
	for _, c := range controllers {
		if err := ensureController(ctx, db, c.Cabinet, c.Name, c.IP, c.MAC, c.Serial, c.Firmware, c.Inventory, c.Status, c.CreatedBy, c.Comment); err != nil {
			return err
		}
	}

	accessRules := []struct {
		Login  string
		Object string
		Level  string
	}{
		{"engineer01", "Станция Варшавская", "write"},
		{"engineer02", "Вентиляционная система станции", "write"},
		{"engineer03", "ШУ ВОМ-1", "write"},
		{"engineer04", "ШУ ВОМ-2", "write"},
		{"engineer05", "Насосная станция дренажа", "write"},
		{"engineer06", "Электродепо Южное", "write"},
		{"engineer07", "Вентиляция депо", "write"},
		{"engineer08", "Испытательный участок АСУТП", "write"},
		{"engineer09", "НПЦ-ИТ Электропривод", "read"},
		{"engineer10", "Учебная лаборатория LogicBox", "write"},
		{"lead01", "Метрополитен Москвы", "write"},
		{"lead02", "Станция Варшавская", "write"},
		{"lead03", "Электродепо Южное", "write"},
		{"lead04", "НПЦ-ИТ Электропривод", "write"},
		{"lead05", "Учебная лаборатория LogicBox", "write"},
		{"observer01", "Метрополитен Москвы", "read"},
		{"observer02", "НПЦ-ИТ Электропривод", "read"},
		{"observer03", "Станция Варшавская", "read"},
	}
	for _, a := range accessRules {
		if err := ensureAccess(ctx, db, a.Login, a.Object, a.Level, "admin"); err != nil {
			return err
		}
	}

	syncClients := []struct {
		Cabinet     string
		Name        string
		Description string
		Token       string
		User        string
	}{
		{"ШУ ВОМ-1", "notebook-metro-vom1", "Ноутбук инженера для сбора данных по шкафу ШУ ВОМ-1", "demo-token", "engineer01"},
		{"ШУ Дренаж-1", "notebook-drainage", "Ноутбук инженера для синхронизации дренажного шкафа", "drainage-token", "engineer05"},
		{"Шкаф учебного стенда", "notebook-lab-logicbox", "Лабораторный ноутбук для демонстрационного стенда LogicBox", "lab-token", "engineer10"},
	}
	for _, sc := range syncClients {
		if err := ensureSyncClient(ctx, db, sc.Cabinet, sc.Name, sc.Description, sc.Token, sc.User); err != nil {
			return err
		}
	}

	var diagnosticsCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM diagnostic_records`).Scan(&diagnosticsCount); err != nil {
		return err
	}
	if diagnosticsCount == 0 {
		if err := seedSyncAndDiagnostics(ctx, db); err != nil {
			return err
		}
	}

	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(uploadDir, ".gitkeep")); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(filepath.Join(uploadDir, ".gitkeep"), []byte(""), 0644); err != nil {
			log.Printf("write .gitkeep: %v", err)
		}
	}
	return nil
}

func ensureRole(ctx context.Context, db *sql.DB, name, title, description, permissions string) error {
	_, err := db.ExecContext(ctx, `
INSERT INTO roles (name, title, description, permissions)
VALUES ($1,$2,$3,$4::jsonb)
ON CONFLICT (name) DO UPDATE SET title=EXCLUDED.title, description=EXCLUDED.description, permissions=EXCLUDED.permissions`,
		name, title, description, permissions)
	return err
}

func ensureUser(ctx context.Context, db *sql.DB, roleName, fullName, login, email, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `
INSERT INTO users (role_id, full_name, login, email, password_hash, status)
SELECT r.id, $1, $2, $3, $4, 'active'
FROM roles r WHERE r.name=$5
ON CONFLICT (login) DO UPDATE SET role_id=EXCLUDED.role_id, full_name=EXCLUDED.full_name, email=EXCLUDED.email, status='active'`,
		fullName, login, email, string(hash), roleName)
	return err
}

func ensureObject(ctx context.Context, db *sql.DB, parentName, name, typ, location, description string) (int64, error) {
	if id, err := objectIDByName(ctx, db, name); err == nil {
		_, updErr := db.ExecContext(ctx, `UPDATE exploitation_objects SET type=$1, location=$2, description=$3, status='active' WHERE id=$4`, typ, location, description, id)
		return id, updErr
	} else if err != sql.ErrNoRows {
		return 0, err
	}

	var parentID any
	if parentName != "" {
		pid, err := objectIDByName(ctx, db, parentName)
		if err != nil {
			return 0, err
		}
		parentID = pid
	}

	var id int64
	err := db.QueryRowContext(ctx, `
INSERT INTO exploitation_objects (parent_id, name, type, location, description, status)
VALUES ($1,$2,$3,$4,$5,'active')
RETURNING id`, parentID, name, typ, location, description).Scan(&id)
	return id, err
}

func objectIDByName(ctx context.Context, db *sql.DB, name string) (int64, error) {
	var id int64
	err := db.QueryRowContext(ctx, `SELECT id FROM exploitation_objects WHERE name=$1 ORDER BY id LIMIT 1`, name).Scan(&id)
	return id, err
}

func userIDByLogin(ctx context.Context, db *sql.DB, login string) (int64, error) {
	var id int64
	err := db.QueryRowContext(ctx, `SELECT id FROM users WHERE login=$1`, login).Scan(&id)
	return id, err
}

func ensureController(ctx context.Context, db *sql.DB, cabinetName, name, ip, mac, serial, firmware, inventory, status, createdByLogin, description string) error {
	objectID, err := objectIDByName(ctx, db, cabinetName)
	if err != nil {
		return err
	}
	userID, err := userIDByLogin(ctx, db, createdByLogin)
	if err != nil {
		return err
	}
	var id int64
	err = db.QueryRowContext(ctx, `
UPDATE controllers
SET ip_address=$3,
    mac_address=$4,
    serial_number=$5,
    firmware_version=$6,
    inventory_number=$7,
    status=$8,
    description=$9,
    updated_at=now()
WHERE object_id=$1
  AND name=$2
  AND is_deleted=false
  AND status<>'archived'
RETURNING id`, objectID, name, ip, mac, serial, firmware, inventory, status, description).Scan(&id)
	if err == nil {
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	_, err = db.ExecContext(ctx, `
INSERT INTO controllers (object_id, name, ip_address, mac_address, model, serial_number, firmware_version, inventory_number, status, description, created_by_user_id)
VALUES ($1,$2,$3,$4,'LogicBox 241',$5,$6,$7,$8,$9,$10)`,
		objectID, name, ip, mac, serial, firmware, inventory, status, description, userID)
	return err
}

func ensureAccess(ctx context.Context, db *sql.DB, login, objectName, level, grantedByLogin string) error {
	userID, err := userIDByLogin(ctx, db, login)
	if err != nil {
		return err
	}
	objectID, err := objectIDByName(ctx, db, objectName)
	if err != nil {
		return err
	}
	grantedByID, err := userIDByLogin(ctx, db, grantedByLogin)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `
INSERT INTO user_object_access (user_id, object_id, access_level, granted_by_user_id)
VALUES ($1,$2,$3,$4)
ON CONFLICT (user_id, object_id) DO UPDATE SET access_level=EXCLUDED.access_level, granted_by_user_id=EXCLUDED.granted_by_user_id`,
		userID, objectID, level, grantedByID)
	return err
}

func ensureSyncClient(ctx context.Context, db *sql.DB, cabinetName, name, description, token, responsibleLogin string) error {
	objectID, err := objectIDByName(ctx, db, cabinetName)
	if err != nil {
		return err
	}
	userID, err := userIDByLogin(ctx, db, responsibleLogin)
	if err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(token), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	var id int64
	err = db.QueryRowContext(ctx, `
UPDATE sync_clients
SET description=$3,
    api_token_hash=$4,
    responsible_user_id=$5,
    status='active'
WHERE object_id=$1
  AND name=$2
RETURNING id`, objectID, name, description, string(hash), userID).Scan(&id)
	if err == nil {
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	_, err = db.ExecContext(ctx, `
INSERT INTO sync_clients (object_id, name, description, api_token_hash, responsible_user_id, status)
VALUES ($1,$2,$3,$4,$5,'active')`,
		objectID, name, description, string(hash), userID)
	return err
}

func seedSyncAndDiagnostics(ctx context.Context, db *sql.DB) error {
	clients := []string{"notebook-metro-vom1", "notebook-drainage", "notebook-lab-logicbox"}
	for _, clientName := range clients {
		var clientID, objectID, userID int64
		if err := db.QueryRowContext(ctx, `SELECT id, object_id, coalesce(responsible_user_id,0) FROM sync_clients WHERE name=$1`, clientName).Scan(&clientID, &objectID, &userID); err != nil {
			return err
		}
		var sessionID int64
		if err := db.QueryRowContext(ctx, `
INSERT INTO sync_sessions (sync_client_id, object_id, started_by_user_id, started_at, finished_at, status, source_ip, controllers_count, configurations_count, diagnostics_count, files_count, raw_summary)
VALUES ($1,$2,$3,now() - interval '6 hours', now() - interval '6 hours' + interval '2 minutes', 'success', '192.168.100.10', 0, 0, 0, 0, $4::jsonb)
RETURNING id`, clientID, objectID, nullInt64(userID), `{"source":"demo-seed"}`).Scan(&sessionID); err != nil {
			return err
		}

		rows, err := db.QueryContext(ctx, `SELECT id, name FROM controllers WHERE object_id=$1 ORDER BY name`, objectID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var controllerID int64
			var controllerName string
			if err := rows.Scan(&controllerID, &controllerName); err != nil {
				rows.Close()
				return err
			}
			if _, err := db.ExecContext(ctx, `INSERT INTO diagnostic_records (controller_id, sync_session_id, happened_at, level, event_type, code, message, raw_payload) VALUES ($1,$2,now() - interval '6 hours','info','sync','DISCOVERED',$3,$4::jsonb)`, controllerID, sessionID, "Контроллер "+controllerName+" обнаружен локальным клиентом", `{"demo":true}`); err != nil {
				rows.Close()
				return err
			}
			if _, err := db.ExecContext(ctx, `INSERT INTO diagnostic_records (controller_id, sync_session_id, happened_at, level, event_type, code, message, raw_payload) VALUES ($1,$2,now() - interval '5 hours 50 minutes','warning','maintenance','CONFIG_EMPTY','Для контроллера пока не загружена актуальная конфигурация',$3::jsonb)`, controllerID, sessionID, `{"demo":true}`); err != nil {
				rows.Close()
				return err
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		var controllersCount, diagnosticsCount int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM controllers WHERE object_id=$1`, objectID).Scan(&controllersCount); err != nil {
			return err
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM diagnostic_records WHERE sync_session_id=$1`, sessionID).Scan(&diagnosticsCount); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `UPDATE sync_sessions SET controllers_count=$1, diagnostics_count=$2 WHERE id=$3`, controllersCount, diagnosticsCount, sessionID); err != nil {
			return err
		}
	}
	return nil
}

func nullInt64(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}
