package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Half-dirty/logicbox-plc-webapp/internal/config"
	"github.com/Half-dirty/logicbox-plc-webapp/internal/storage"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/session"
	"golang.org/x/crypto/bcrypt"
)

type Server struct {
	DB      *sql.DB
	Cfg     config.Config
	Store   *session.Store
	Storage *storage.LocalStorage
}

type User struct {
	ID        int64
	FullName  string
	Login     string
	Email     string
	RoleName  string
	RoleTitle string
	Status    string
}

type Row map[string]string

type Pagination struct {
	Page       int
	PerPage    int
	Total      int
	TotalPages int
	Start      int
	End        int
	HasPrev    bool
	HasNext    bool
	PrevURL    string
	NextURL    string
}

func New(db *sql.DB, cfg config.Config, store *session.Store) *Server {
	return &Server{DB: db, Cfg: cfg, Store: store, Storage: storage.NewLocal(cfg.UploadDir, cfg.MaxUploadSizeMB)}
}

func (s *Server) Register(app *fiber.App) {
	app.Use(recover.New())
	app.Use(logger.New())
	app.Static("/static", "./web/static")
	app.Get("/health", func(c *fiber.Ctx) error { return c.JSON(fiber.Map{"status": "ok"}) })
	app.Use(s.csrfGuard)

	app.Get("/login", s.showLogin)
	app.Post("/login", s.login)
	app.Post("/logout", s.logout)
	app.Get("/", func(c *fiber.Ctx) error { return c.Redirect("/dashboard") })

	private := app.Group("", s.requireAuth)
	private.Get("/dashboard", s.dashboard)
	private.Get("/analytics", s.analyticsDashboard)
	private.Get("/objects", s.objectsList)
	private.Get("/objects/new", s.objectsNew)
	private.Post("/objects", s.objectsCreate)
	private.Get("/objects/:id", s.objectCard)
	private.Get("/objects/:id/edit", s.objectEdit)
	private.Post("/objects/:id", s.objectUpdate)
	private.Post("/objects/:id/detach", s.objectDetach)
	private.Post("/objects/:id/delete", s.objectDelete)

	private.Get("/controllers", s.controllersList)
	private.Get("/controllers/new", s.controllersNew)
	private.Post("/controllers", s.controllersCreate)
	private.Get("/controllers/:id", s.controllerCard)
	private.Get("/controllers/:id/edit", s.controllerEdit)
	private.Post("/controllers/:id", s.controllerUpdate)
	private.Post("/controllers/:id/archive", s.controllerArchive)
	private.Post("/controllers/:id/delete", s.controllerDelete)
	private.Get("/controllers/:id/configurations/upload", s.configUploadForm)
	private.Post("/controllers/:id/configurations", s.configUpload)

	private.Get("/configurations", s.configurationsList)
	private.Get("/configurations/:id", s.configurationCard)
	private.Post("/configurations/:id/set-current", s.configurationSetCurrent)
	private.Post("/configurations/:id/delete", s.configurationDelete)
	private.Post("/configurations/:id/verify", s.configurationVerify)
	private.Post("/configurations/:id/unverify", s.configurationUnverify)

	private.Get("/diagnostics", s.diagnosticsList)
	private.Get("/attachments", s.attachmentsList)
	private.Get("/archive", s.archiveList)
	private.Get("/archive/:id", s.archiveControllerCard)
	private.Post("/archive/:id/unarchive", s.controllerUnarchive)
	private.Post("/archive/files/:id/delete", s.archiveAttachmentDelete)
	private.Post("/attachments/upload", s.attachmentUpload)
	private.Get("/attachments/:id/download", s.attachmentDownload)

	private.Get("/sync/sessions", s.syncSessionsList)
	private.Get("/sync/sessions/:id", s.syncSessionCard)

	admin := private.Group("/admin", s.requireRole("admin"))
	admin.Get("/users", s.adminUsers)
	admin.Get("/users/new", s.adminUserNew)
	admin.Post("/users", s.adminUserCreate)
	admin.Get("/users/:id/edit", s.adminUserEdit)
	admin.Post("/users/:id", s.adminUserUpdate)
	admin.Post("/users/:id/delete", s.adminUserDelete)
	admin.Get("/access", s.adminAccess)
	admin.Post("/access", s.adminAccessCreate)
	admin.Get("/sync-clients", s.adminSyncClients)
	admin.Post("/sync-clients", s.adminSyncClientCreate)
	admin.Get("/audit", s.adminAudit)

	api := app.Group("/api/v1")
	api.Post("/sync/import", s.apiSyncImport)
}

func (s *Server) csrfToken(c *fiber.Ctx) string {
	sess, err := s.Store.Get(c)
	if err != nil {
		return ""
	}
	if token, ok := sess.Get("csrf_token").(string); ok && len(token) >= 32 {
		return token
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	sess.Set("csrf_token", token)
	_ = sess.Save()
	return token
}

func (s *Server) csrfGuard(c *fiber.Ctx) error {
	method := strings.ToUpper(c.Method())
	if method != fiber.MethodPost && method != fiber.MethodPut && method != fiber.MethodPatch && method != fiber.MethodDelete {
		return c.Next()
	}
	if strings.HasPrefix(c.Path(), "/api/v1/") {
		return c.Next()
	}
	sess, err := s.Store.Get(c)
	if err != nil {
		return err
	}
	expected, _ := sess.Get("csrf_token").(string)
	provided := c.FormValue("_csrf")
	if provided == "" {
		provided = c.Get("X-CSRF-Token")
	}
	if expected == "" || provided == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) != 1 {
		return s.forbidden(c, "Проверка защитного токена формы не пройдена. Обновите страницу и повторите действие.")
	}
	return c.Next()
}

func (s *Server) showLogin(c *fiber.Ctx) error {
	return c.Render("auth/login", fiber.Map{"Title": "Вход", "Error": c.Query("error"), "CSRFToken": s.csrfToken(c)})
}

func (s *Server) login(c *fiber.Ctx) error {
	login := strings.TrimSpace(c.FormValue("login"))
	password := c.FormValue("password")
	var id int64
	var hash string
	var status string
	err := s.DB.QueryRowContext(c.Context(), `SELECT id, password_hash, status FROM users WHERE login=$1 OR email=$1`, login).Scan(&id, &hash, &status)
	if err != nil || status != "active" || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return c.Status(http.StatusUnauthorized).Render("auth/login", fiber.Map{"Title": "Вход", "Error": "Неверный логин или пароль"})
	}
	sess, err := s.Store.Get(c)
	if err != nil {
		return err
	}
	sess.Set("user_id", id)
	if err := sess.Save(); err != nil {
		return err
	}
	_, _ = s.DB.ExecContext(c.Context(), `UPDATE users SET last_login_at=now() WHERE id=$1`, id)
	s.audit(c.Context(), &User{ID: id}, "login", "users", id, "Вход в систему", nil)
	return c.Redirect("/dashboard")
}

func (s *Server) logout(c *fiber.Ctx) error {
	u := s.mustUser(c)
	if u != nil {
		s.audit(c.Context(), u, "logout", "users", u.ID, "Выход из системы", nil)
	}
	sess, _ := s.Store.Get(c)
	_ = sess.Destroy()
	return c.Redirect("/login")
}

func (s *Server) requireAuth(c *fiber.Ctx) error {
	u, err := s.currentUser(c)
	if err != nil || u == nil {
		return c.Redirect("/login")
	}
	if u.Status != "active" {
		sess, _ := s.Store.Get(c)
		_ = sess.Destroy()
		return c.Redirect("/login")
	}
	c.Locals("user", u)
	return c.Next()
}

func (s *Server) requireRole(roles ...string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		u := s.mustUser(c)
		if u == nil {
			return c.Redirect("/login")
		}
		for _, r := range roles {
			if u.RoleName == r {
				return c.Next()
			}
		}
		return s.forbidden(c, "У вашей роли нет прав на выполнение этого действия")
	}
}

func (s *Server) currentUser(c *fiber.Ctx) (*User, error) {
	if v := c.Locals("user"); v != nil {
		if u, ok := v.(*User); ok {
			return u, nil
		}
	}
	sess, err := s.Store.Get(c)
	if err != nil {
		return nil, err
	}
	v := sess.Get("user_id")
	if v == nil {
		return nil, nil
	}
	id, ok := toInt64(v)
	if !ok {
		return nil, nil
	}
	var u User
	err = s.DB.QueryRowContext(c.Context(), `
SELECT u.id, u.full_name, u.login, u.email, u.status, r.name, r.title
FROM users u JOIN roles r ON r.id=u.role_id WHERE u.id=$1`, id).
		Scan(&u.ID, &u.FullName, &u.Login, &u.Email, &u.Status, &u.RoleName, &u.RoleTitle)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Server) mustUser(c *fiber.Ctx) *User {
	u, _ := s.currentUser(c)
	return u
}

func (s *Server) viewData(c *fiber.Ctx, title, active string, data fiber.Map) fiber.Map {
	u := s.mustUser(c)
	base := fiber.Map{
		"Title":     title,
		"Active":    active,
		"User":      u,
		"IsAdmin":   u != nil && u.RoleName == "admin",
		"IsLead":    u != nil && u.RoleName == "lead_engineer",
		"CanWrite":  u != nil && (u.RoleName == "admin" || u.RoleName == "engineer" || u.RoleName == "lead_engineer"),
		"CSRFToken": s.csrfToken(c),
	}
	for k, v := range data {
		base[k] = v
	}
	return base
}

func (s *Server) render(c *fiber.Ctx, tmpl, title, active string, data fiber.Map) error {
	return c.Render(tmpl, s.viewData(c, title, active, data), "layouts/main")
}

func (s *Server) forbidden(c *fiber.Ctx, message string) error {
	if message == "" {
		message = "У вашей роли нет прав на выполнение этого действия."
	}
	return c.Status(http.StatusForbidden).Render("errors/403", s.viewData(c, "Доступ запрещён", "", fiber.Map{
		"Message": message,
		"BackURL": backURL(c),
	}), "layouts/main")
}

func backURL(c *fiber.Ctx) string {
	ref := strings.TrimSpace(c.Get("Referer"))
	if ref == "" {
		return "/dashboard"
	}
	u, err := url.Parse(ref)
	if err != nil {
		return "/dashboard"
	}
	if u.IsAbs() {
		return u.RequestURI()
	}
	if strings.HasPrefix(ref, "/") {
		return ref
	}
	return "/dashboard"
}

func (s *Server) countRows(ctx context.Context, q string, args ...any) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

func (s *Server) paginate(c *fiber.Ctx, total, perPage int) (int, int, Pagination) {
	page, _ := strconv.Atoi(c.Query("page", "1"))
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 10
	}
	totalPages := (total + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	offset := (page - 1) * perPage
	start := 0
	end := 0
	if total > 0 {
		start = offset + 1
		end = offset + perPage
		if end > total {
			end = total
		}
	}
	p := Pagination{
		Page:       page,
		PerPage:    perPage,
		Total:      total,
		TotalPages: totalPages,
		Start:      start,
		End:        end,
		HasPrev:    page > 1,
		HasNext:    page < totalPages,
	}
	if p.HasPrev {
		p.PrevURL = pageURL(c, page-1)
	}
	if p.HasNext {
		p.NextURL = pageURL(c, page+1)
	}
	return perPage, offset, p
}

func pageURL(c *fiber.Ctx, page int) string {
	values := url.Values{}
	for k, v := range c.Queries() {
		if k == "page" || v == "" {
			continue
		}
		values.Set(k, v)
	}
	values.Set("page", strconv.Itoa(page))
	encoded := values.Encode()
	if encoded == "" {
		return c.Path()
	}
	return c.Path() + "?" + encoded
}

func toInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case int:
		return int64(t), true
	case int64:
		return t, true
	case float64:
		return int64(t), true
	case string:
		n, err := strconv.ParseInt(t, 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func (s *Server) accessibleObjectWhere(u *User, alias string) (string, []any) {
	if u.RoleName == "admin" {
		return "1=1", nil
	}
	return fmt.Sprintf(`EXISTS (
		WITH RECURSIVE allowed_objects(id) AS (
			SELECT a.object_id
			FROM user_object_access a
			WHERE a.user_id=$1 AND (a.expires_at IS NULL OR a.expires_at > now())
			UNION ALL
			SELECT child.id
			FROM exploitation_objects child
			JOIN allowed_objects parent ON child.parent_id=parent.id
		)
		SELECT 1 FROM allowed_objects allowed WHERE allowed.id=%s.id
	)`, alias), []any{u.ID}
}

func (s *Server) canAccessObject(ctx context.Context, u *User, objectID int64, write bool) bool {
	if u == nil {
		return false
	}
	if u.RoleName == "admin" {
		return true
	}
	if write && u.RoleName == "observer" {
		return false
	}
	levelCondition := ""
	if write {
		levelCondition = "AND a.access_level IN ('write','verify')"
	}
	var ok bool
	err := s.DB.QueryRowContext(ctx, fmt.Sprintf(`
	WITH RECURSIVE object_ancestors(id, parent_id) AS (
		SELECT id, parent_id FROM exploitation_objects WHERE id=$2
		UNION ALL
		SELECT parent.id, parent.parent_id
		FROM exploitation_objects parent
		JOIN object_ancestors child ON child.parent_id=parent.id
	)
	SELECT EXISTS (
		SELECT 1
		FROM object_ancestors oa
		JOIN user_object_access a ON a.object_id=oa.id
		WHERE a.user_id=$1 AND (a.expires_at IS NULL OR a.expires_at > now()) %s
	)`, levelCondition), u.ID, objectID).Scan(&ok)
	return err == nil && ok
}

func (s *Server) canAccessController(ctx context.Context, u *User, controllerID int64, write bool) bool {
	if u == nil {
		return false
	}
	if u.RoleName == "admin" {
		return true
	}
	var objectID sql.NullInt64
	if err := s.DB.QueryRowContext(ctx, `SELECT coalesce(object_id, archived_from_object_id) FROM controllers WHERE id=$1 AND is_deleted=false`, controllerID).Scan(&objectID); err != nil {
		return false
	}
	if !objectID.Valid || objectID.Int64 <= 0 {
		return false
	}
	return s.canAccessObject(ctx, u, objectID.Int64, write)
}

func (s *Server) isActiveController(ctx context.Context, controllerID int64) bool {
	var ok bool
	err := s.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM controllers WHERE id=$1 AND is_deleted=false AND status<>'archived' AND object_id IS NOT NULL)`, controllerID).Scan(&ok)
	return err == nil && ok
}

func (s *Server) queryRows(ctx context.Context, q string, args ...any) ([]Row, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var result []Row
	for rows.Next() {
		vals := make([]sql.NullString, len(cols))
		dest := make([]any, len(cols))
		for i := range vals {
			dest[i] = &vals[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		r := Row{}
		for i, col := range cols {
			if vals[i].Valid {
				r[col] = vals[i].String
			} else {
				r[col] = ""
			}
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

func (s *Server) audit(ctx context.Context, u *User, action, entityType string, entityID int64, comment string, meta any) {
	uid := sql.NullInt64{}
	if u != nil && u.ID > 0 {
		uid = sql.NullInt64{Int64: u.ID, Valid: true}
	}
	b := []byte(`{}`)
	if meta != nil {
		if bb, err := json.Marshal(meta); err == nil {
			b = bb
		}
	}
	_, _ = s.DB.ExecContext(ctx, `INSERT INTO audit_events (event_key, user_id, action, entity_type, entity_id, comment, metadata) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)`,
		action, uid, action, entityType, sql.NullInt64{Int64: entityID, Valid: entityID > 0}, comment, string(b))
}

func parseID(c *fiber.Ctx, name string) (int64, error) {
	return strconv.ParseInt(c.Params(name), 10, 64)
}

func nullIfEmpty(v string) any {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	return v
}

func (s *Server) isManagedStoragePath(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	rootAbs, err := filepath.Abs(s.Cfg.UploadDir)
	if err != nil {
		return false
	}
	pathAbs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rootAbs = filepath.Clean(rootAbs)
	pathAbs = filepath.Clean(pathAbs)
	return pathAbs == rootAbs || strings.HasPrefix(pathAbs, rootAbs+string(os.PathSeparator))
}

func (s *Server) validateStoredFilePaths(files []Row) error {
	for _, f := range files {
		path := strings.TrimSpace(f["storage_path"])
		if path == "" {
			continue
		}
		if !s.isManagedStoragePath(path) {
			return fmt.Errorf("обнаружен небезопасный путь к файлу в БД: %s", path)
		}
	}
	return nil
}

func (s *Server) removeStoredFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	if !s.isManagedStoragePath(path) {
		return fmt.Errorf("отказано в удалении файла вне каталога загрузок")
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func statusBadge(status string) string {
	switch status {
	case "active", "success", "ok":
		return "ok"
	case "error", "failed", "blocked":
		return "err"
	case "created", "warning":
		return "warn"
	default:
		return "info"
	}
}

var _ = statusBadge

type ObjectTypeOption struct {
	Value       string
	Title       string
	Description string
	ParentType  string
}

func objectTypeOptions() []ObjectTypeOption {
	return []ObjectTypeOption{
		{Value: "organization", Title: "Организация", Description: "Общее обозначение компании или заказчика, с которым ведётся работа.", ParentType: ""},
		{Value: "site", Title: "Участок", Description: "Площадка или участок внутри организации. Может содержать стенды.", ParentType: "organization"},
		{Value: "stand", Title: "Стенд", Description: "Система или стенд внутри участка. Может содержать шкафы.", ParentType: "site"},
		{Value: "cabinet", Title: "Шкаф", Description: "Шкаф управления. Только к шкафу можно привязать ПЛК.", ParentType: "stand"},
	}
}

func normalizeObjectType(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "organization", "организация":
		return "organization"
	case "site", "участок":
		return "site"
	case "stand", "стенд":
		return "stand"
	case "cabinet", "шкаф", "шу":
		return "cabinet"
	default:
		return ""
	}
}

func objectTypeTitle(t string) string {
	switch normalizeObjectType(t) {
	case "organization":
		return "Организация"
	case "site":
		return "Участок"
	case "stand":
		return "Стенд"
	case "cabinet":
		return "Шкаф"
	default:
		if strings.TrimSpace(t) == "" {
			return "Не указан"
		}
		return t
	}
}

func expectedParentType(childType string) string {
	switch normalizeObjectType(childType) {
	case "site":
		return "organization"
	case "stand":
		return "site"
	case "cabinet":
		return "stand"
	default:
		return ""
	}
}

func isAllowedChildType(parentType, childType string) bool {
	parentType = normalizeObjectType(parentType)
	childType = normalizeObjectType(childType)
	switch parentType {
	case "organization":
		return childType == "site"
	case "site":
		return childType == "stand"
	case "stand":
		return childType == "cabinet"
	default:
		return false
	}
}

func childTypeForParentType(parentType string) string {
	switch normalizeObjectType(parentType) {
	case "organization":
		return "site"
	case "site":
		return "stand"
	case "stand":
		return "cabinet"
	default:
		return ""
	}
}

func normalizeControllerFormStatus(status string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "active":
		return "active", nil
	case "inactive":
		return "inactive", nil
	default:
		return "", fmt.Errorf("некорректный статус ПЛК. Через форму разрешены только active или inactive")
	}
}

func normalizeUserStatus(status string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "active":
		return "active", nil
	case "blocked":
		return "blocked", nil
	default:
		return "", fmt.Errorf("некорректный статус пользователя")
	}
}

func normalizeAccessLevel(level string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "read", "write", "verify":
		return strings.ToLower(strings.TrimSpace(level)), nil
	default:
		return "", fmt.Errorf("некорректный уровень доступа")
	}
}

func objectTypeSQL(alias string) string {
	return fmt.Sprintf(`CASE lower(%s.type)
		WHEN 'organization' THEN 'Организация'
		WHEN 'site' THEN 'Участок'
		WHEN 'stand' THEN 'Стенд'
		WHEN 'cabinet' THEN 'Шкаф'
		WHEN 'организация' THEN 'Организация'
		WHEN 'участок' THEN 'Участок'
		WHEN 'стенд' THEN 'Стенд'
		WHEN 'шкаф' THEN 'Шкаф'
		ELSE %s.type END`, alias, alias)
}

func objectTypeOrderSQL(alias string) string {
	return fmt.Sprintf(`CASE lower(%s.type)
		WHEN 'organization' THEN 1 WHEN 'организация' THEN 1
		WHEN 'site' THEN 2 WHEN 'участок' THEN 2
		WHEN 'stand' THEN 3 WHEN 'стенд' THEN 3
		WHEN 'cabinet' THEN 4 WHEN 'шкаф' THEN 4
		ELSE 9 END`, alias)
}

func objectPathSQL(alias string) string {
	return fmt.Sprintf(`concat_ws(' / ', gp.name, pp.name, p.name, %s.name)`, alias)
}

func (s *Server) objectParentOptions(ctx context.Context, u *User, currentID int64) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	if currentID > 0 {
		args = append(args, currentID)
		where += fmt.Sprintf(` AND NOT EXISTS (
			WITH RECURSIVE blocked(id) AS (
				SELECT $%d::bigint
				UNION ALL
				SELECT child.id FROM exploitation_objects child JOIN blocked b ON child.parent_id=b.id
			)
			SELECT 1 FROM blocked WHERE blocked.id=o.id
		)`, len(args))
	}
	return s.queryRows(ctx, fmt.Sprintf(`
SELECT o.id::text, o.name, o.type, %s AS type_title, %s AS object_path
FROM exploitation_objects o
LEFT JOIN exploitation_objects p ON p.id=o.parent_id
LEFT JOIN exploitation_objects pp ON pp.id=p.parent_id
LEFT JOIN exploitation_objects gp ON gp.id=pp.parent_id
WHERE %s AND o.status NOT IN ('archived','detached')
ORDER BY %s, object_path`, objectTypeSQL("o"), objectPathSQL("o"), where, objectTypeOrderSQL("o")), args...)
}

func (s *Server) cabinetOptions(ctx context.Context, u *User) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	return s.queryRows(ctx, fmt.Sprintf(`
SELECT o.id::text, %s AS name, o.name AS short_name
FROM exploitation_objects o
LEFT JOIN exploitation_objects p ON p.id=o.parent_id
LEFT JOIN exploitation_objects pp ON pp.id=p.parent_id
LEFT JOIN exploitation_objects gp ON gp.id=pp.parent_id
WHERE %s AND lower(o.type) IN ('cabinet','шкаф') AND o.status NOT IN ('archived','detached')
ORDER BY name`, objectPathSQL("o"), where), args...)
}

func (s *Server) objectOptions(ctx context.Context, u *User) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	return s.queryRows(ctx, fmt.Sprintf(`
SELECT o.id::text, %s AS name, o.name AS short_name, %s AS type_title
FROM exploitation_objects o
LEFT JOIN exploitation_objects p ON p.id=o.parent_id
LEFT JOIN exploitation_objects pp ON pp.id=p.parent_id
LEFT JOIN exploitation_objects gp ON gp.id=pp.parent_id
WHERE %s AND o.status NOT IN ('archived','detached')
ORDER BY %s, name`, objectPathSQL("o"), objectTypeSQL("o"), where, objectTypeOrderSQL("o")), args...)
}

func (s *Server) isCabinetObject(ctx context.Context, objectID int64) bool {
	var typ string
	if err := s.DB.QueryRowContext(ctx, `SELECT type FROM exploitation_objects WHERE id=$1`, objectID).Scan(&typ); err != nil {
		return false
	}
	return normalizeObjectType(typ) == "cabinet"
}

func (s *Server) isAvailableCabinetObject(ctx context.Context, objectID int64) bool {
	var typ string
	var status string
	if err := s.DB.QueryRowContext(ctx, `SELECT type, status FROM exploitation_objects WHERE id=$1`, objectID).Scan(&typ, &status); err != nil {
		return false
	}
	return normalizeObjectType(typ) == "cabinet" && status != "archived" && status != "detached"
}

func (s *Server) canChangeObjectType(ctx context.Context, objectID int64) (bool, string, error) {
	if objectID <= 0 {
		return true, "", nil
	}
	var parentID sql.NullInt64
	if err := s.DB.QueryRowContext(ctx, `SELECT parent_id FROM exploitation_objects WHERE id=$1`, objectID).Scan(&parentID); err != nil {
		return false, "объект не найден", err
	}
	if parentID.Valid {
		return false, "тип нельзя изменить: объект уже привязан к родительскому объекту. Создайте новый объект нужного типа или сначала измените структуру иерархии.", nil
	}
	var childrenCount int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM exploitation_objects WHERE parent_id=$1`, objectID).Scan(&childrenCount); err != nil {
		return false, "не удалось проверить дочерние объекты", err
	}
	if childrenCount > 0 {
		return false, "тип нельзя изменить: у объекта уже есть дочерние объекты. Изменение типа нарушит иерархию организация → участок → стенд → шкаф.", nil
	}
	var controllersCount int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM controllers WHERE object_id=$1 AND is_deleted=false AND status<>'archived'`, objectID).Scan(&controllersCount); err != nil {
		return false, "не удалось проверить связанные ПЛК", err
	}
	if controllersCount > 0 {
		return false, "тип нельзя изменить: к объекту уже привязаны ПЛК. ПЛК допускаются только у объектов типа «Шкаф».", nil
	}
	var clientsCount int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sync_clients WHERE object_id=$1`, objectID).Scan(&clientsCount); err != nil {
		return false, "не удалось проверить локальные клиенты", err
	}
	if clientsCount > 0 {
		return false, "тип нельзя изменить: к объекту уже привязаны локальные клиенты синхронизации.", nil
	}
	return true, "", nil
}

func (s *Server) validateObjectPlacement(ctx context.Context, u *User, objectID int64, typ string, parentID any) (string, any, error) {
	typ = normalizeObjectType(typ)
	if typ == "" {
		return "", nil, fmt.Errorf("выберите корректный тип объекта: организация, участок, стенд или шкаф")
	}
	parent, hasParent := parentID.(int64)
	if !hasParent || parent <= 0 {
		if typ == "organization" {
			return typ, nil, nil
		}
		return "", nil, fmt.Errorf("для типа «%s» нужно выбрать родительский объект", objectTypeTitle(typ))
	}
	if typ == "organization" {
		return "", nil, fmt.Errorf("организация является верхним уровнем и не должна иметь родительский объект")
	}
	if objectID > 0 && parent == objectID {
		return "", nil, fmt.Errorf("объект не может быть родителем самого себя")
	}
	if !s.canAccessObject(ctx, u, parent, true) {
		return "", nil, fmt.Errorf("нет прав на выбранный родительский объект")
	}
	var parentType string
	var parentStatus string
	if err := s.DB.QueryRowContext(ctx, `SELECT type, status FROM exploitation_objects WHERE id=$1`, parent).Scan(&parentType, &parentStatus); err != nil {
		return "", nil, fmt.Errorf("родительский объект не найден")
	}
	if parentStatus == "archived" || parentStatus == "detached" {
		return "", nil, fmt.Errorf("выбранный родительский объект недоступен для добавления дочерних объектов")
	}
	expected := expectedParentType(typ)
	if normalizeObjectType(parentType) != expected {
		return "", nil, fmt.Errorf("для типа «%s» родителем должен быть объект типа «%s»", objectTypeTitle(typ), objectTypeTitle(expected))
	}
	if objectID > 0 {
		var currentType string
		if err := s.DB.QueryRowContext(ctx, `SELECT type FROM exploitation_objects WHERE id=$1`, objectID).Scan(&currentType); err != nil {
			return "", nil, fmt.Errorf("объект не найден")
		}
		if normalizeObjectType(currentType) != typ {
			allowed, reason, err := s.canChangeObjectType(ctx, objectID)
			if err != nil {
				return "", nil, err
			}
			if !allowed {
				return "", nil, fmt.Errorf("%s", reason)
			}
		}
		var cycle bool
		if err := s.DB.QueryRowContext(ctx, `
WITH RECURSIVE descendants(id) AS (
	SELECT id FROM exploitation_objects WHERE parent_id=$1
	UNION ALL
	SELECT child.id FROM exploitation_objects child JOIN descendants d ON child.parent_id=d.id
)
SELECT EXISTS (SELECT 1 FROM descendants WHERE id=$2)`, objectID, parent).Scan(&cycle); err != nil {
			return "", nil, err
		}
		if cycle {
			return "", nil, fmt.Errorf("нельзя выбрать дочерний объект как родительский")
		}
		if typ != "cabinet" {
			var cnt int
			_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM controllers WHERE object_id=$1 AND is_deleted=false AND status<>'archived'`, objectID).Scan(&cnt)
			if cnt > 0 {
				return "", nil, fmt.Errorf("у объекта есть ПЛК, поэтому его тип нельзя изменить на «%s»; ПЛК допускаются только у шкафа", objectTypeTitle(typ))
			}
			_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sync_clients WHERE object_id=$1`, objectID).Scan(&cnt)
			if cnt > 0 {
				return "", nil, fmt.Errorf("у объекта есть локальные клиенты, поэтому его тип нельзя изменить на «%s»", objectTypeTitle(typ))
			}
		}
		children, err := s.queryRows(ctx, `SELECT type FROM exploitation_objects WHERE parent_id=$1`, objectID)
		if err != nil {
			return "", nil, err
		}
		for _, child := range children {
			if !isAllowedChildType(typ, child["type"]) {
				return "", nil, fmt.Errorf("тип «%s» несовместим с уже существующим дочерним объектом типа «%s»", objectTypeTitle(typ), objectTypeTitle(child["type"]))
			}
		}
	}
	return typ, parent, nil
}

func (s *Server) renderObjectForm(c *fiber.Ctx, title string, obj Row, parents []Row, action string, errText string) error {
	canChangeType := obj["type_locked"] != "true"
	typeLockReason := obj["type_lock_reason"]
	if id, err := strconv.ParseInt(obj["id"], 10, 64); err == nil && id > 0 {
		allowed, reason, checkErr := s.canChangeObjectType(c.Context(), id)
		if checkErr == nil {
			canChangeType = allowed
			typeLockReason = reason
		}
	}
	return s.render(c, "objects/form", title, "objects", fiber.Map{
		"Parents":          parents,
		"Action":           action,
		"Object":           obj,
		"ObjectTypes":      objectTypeOptions(),
		"Error":            errText,
		"CanChangeType":    canChangeType,
		"TypeLockReason":   typeLockReason,
		"ParentLocked":     obj["parent_locked"] == "true",
		"ParentLockReason": obj["parent_lock_reason"],
	})
}

func (s *Server) childCreationContext(ctx context.Context, u *User, parentID int64) (Row, string, error) {
	if parentID <= 0 {
		return nil, "", fmt.Errorf("родительский объект не указан")
	}
	if !s.canAccessObject(ctx, u, parentID, true) {
		return nil, "", fmt.Errorf("нет прав на выбранный родительский объект")
	}
	parent, err := s.oneRow(ctx, fmt.Sprintf(`
SELECT o.id::text, o.name, o.type, %s AS type_title, o.status, %s AS object_path
FROM exploitation_objects o
LEFT JOIN exploitation_objects p ON p.id=o.parent_id
LEFT JOIN exploitation_objects pp ON pp.id=p.parent_id
LEFT JOIN exploitation_objects gp ON gp.id=pp.parent_id
WHERE o.id=$1`, objectTypeSQL("o"), objectPathSQL("o")), parentID)
	if err != nil {
		return nil, "", fmt.Errorf("родительский объект не найден")
	}
	if parent["status"] == "archived" || parent["status"] == "detached" {
		return nil, "", fmt.Errorf("нельзя создавать дочерние объекты внутри архивного или отвязанного объекта")
	}
	childType := childTypeForParentType(parent["type"])
	if childType == "" {
		return nil, "", fmt.Errorf("для объекта типа «%s» дочерние объекты не предусмотрены", objectTypeTitle(parent["type"]))
	}
	return parent, childType, nil
}

func (s *Server) objectCreateAction(parentID int64) string {
	if parentID > 0 {
		return fmt.Sprintf("/objects?parent_id=%d", parentID)
	}
	return "/objects"
}

func (s *Server) dashboard(c *fiber.Ctx) error {
	u := s.mustUser(c)
	where, args := s.accessibleObjectWhere(u, "o")
	stats := Row{}
	var n int
	_ = s.DB.QueryRowContext(c.Context(), `SELECT COUNT(*) FROM exploitation_objects o WHERE `+where, args...).Scan(&n)
	stats["objects_count"] = strconv.Itoa(n)
	_ = s.DB.QueryRowContext(c.Context(), `SELECT COUNT(*) FROM controllers c LEFT JOIN exploitation_objects o ON o.id=c.object_id WHERE c.is_deleted=false AND c.status<>'archived' AND `+where, args...).Scan(&n)
	stats["controllers_count"] = strconv.Itoa(n)
	_ = s.DB.QueryRowContext(c.Context(), `SELECT COUNT(*) FROM diagnostic_records d JOIN controllers c ON c.id=d.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE d.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND `+where, args...).Scan(&n)
	stats["diagnostics_count"] = strconv.Itoa(n)
	_ = s.DB.QueryRowContext(c.Context(), `SELECT COUNT(*) FROM configurations cfg JOIN controllers c ON c.id=cfg.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND `+where, args...).Scan(&n)
	stats["configs_count"] = strconv.Itoa(n)
	lastDiagnostics, _ := s.queryRows(c.Context(), `
SELECT d.id::text, to_char(d.happened_at, 'DD.MM.YYYY HH24:MI') AS happened_at, d.level, d.message, c.name AS controller_name, o.name AS object_name
FROM diagnostic_records d JOIN controllers c ON c.id=d.controller_id JOIN exploitation_objects o ON o.id=c.object_id
WHERE d.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND `+where+` ORDER BY d.happened_at DESC LIMIT 6`, args...)
	lastSessions, _ := s.queryRows(c.Context(), `
SELECT s.id::text, to_char(s.started_at, 'DD.MM.YYYY HH24:MI') AS started_at, s.status, o.name AS object_name, coalesce(sc.name,'ручной импорт') AS client_name
FROM sync_sessions s JOIN exploitation_objects o ON o.id=s.object_id LEFT JOIN sync_clients sc ON sc.id=s.sync_client_id
WHERE `+where+` ORDER BY s.started_at DESC LIMIT 5`, args...)
	return s.render(c, "dashboard/index", "Панель", "dashboard", fiber.Map{"Stats": stats, "Diagnostics": lastDiagnostics, "Sessions": lastSessions})
}

func (s *Server) objectsList(c *fiber.Ctx) error {
	u := s.mustUser(c)
	where, args := s.accessibleObjectWhere(u, "o")
	search := strings.TrimSpace(c.Query("q"))
	if search != "" {
		args = append(args, "%"+search+"%")
		where += fmt.Sprintf(" AND (o.name ILIKE $%d OR o.location ILIKE $%d OR o.description ILIKE $%d)", len(args), len(args), len(args))
	}
	typeFilter := normalizeObjectType(c.Query("type"))
	if typeFilter != "" {
		args = append(args, typeFilter)
		where += fmt.Sprintf(" AND lower(o.type)=$%d", len(args))
	}
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) FROM exploitation_objects o WHERE `+where, args...)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	args = append(args, limit, offset)
	rows, err := s.queryRows(c.Context(), fmt.Sprintf(`
SELECT o.id::text, o.name, o.type, %s AS type_title, o.location, o.status, coalesce(p.name,'') AS parent_name,
       %s AS object_path,
       (SELECT COUNT(*)::text FROM exploitation_objects child WHERE child.parent_id=o.id) AS children_count,
       (WITH RECURSIVE tree(id) AS (
          SELECT o.id
          UNION ALL
          SELECT child.id FROM exploitation_objects child JOIN tree t ON child.parent_id=t.id
        ) SELECT COUNT(*)::text FROM controllers c WHERE c.object_id IN (SELECT id FROM tree) AND c.is_deleted=false AND c.status<>'archived') AS controllers_count,
       (SELECT COUNT(*)::text FROM user_object_access a WHERE a.object_id=o.id) AS users_count
FROM exploitation_objects o
LEFT JOIN exploitation_objects p ON p.id=o.parent_id
LEFT JOIN exploitation_objects pp ON pp.id=p.parent_id
LEFT JOIN exploitation_objects gp ON gp.id=pp.parent_id
WHERE `+where+fmt.Sprintf(` ORDER BY %s, object_path LIMIT $%d OFFSET $%d`, objectTypeOrderSQL("o"), len(args)-1, len(args)), objectTypeSQL("o"), objectPathSQL("o")), args...)
	if err != nil {
		return err
	}
	return s.render(c, "objects/list", "Объекты эксплуатации", "objects", fiber.Map{"Rows": rows, "Query": search, "Type": typeFilter, "ObjectTypes": objectTypeOptions(), "Pagination": pagination})
}

func (s *Server) objectsNew(c *fiber.Ctx) error {
	u := s.mustUser(c)
	parentID, _ := strconv.ParseInt(c.Query("parent_id"), 10, 64)
	if parentID > 0 {
		parent, childType, err := s.childCreationContext(c.Context(), u, parentID)
		if err != nil {
			return s.forbidden(c, err.Error())
		}
		obj := Row{
			"status":             "active",
			"type":               childType,
			"parent_id":          parent["id"],
			"type_locked":        "true",
			"type_lock_reason":   fmt.Sprintf("Тип выбран автоматически: внутри объекта «%s» можно создать только объект типа «%s».", parent["type_title"], objectTypeTitle(childType)),
			"parent_locked":      "true",
			"parent_lock_reason": fmt.Sprintf("Родитель выбран из карточки объекта: %s.", parent["object_path"]),
		}
		return s.renderObjectForm(c, "Новый объект: "+objectTypeTitle(childType), obj, []Row{parent}, s.objectCreateAction(parentID), "")
	}
	parents, _ := s.objectParentOptions(c.Context(), u, 0)
	return s.renderObjectForm(c, "Новый объект", Row{"status": "active", "type": "organization"}, parents, "/objects", "")
}

func (s *Server) objectsCreate(c *fiber.Ctx) error {
	u := s.mustUser(c)
	parentIDFromQuery, _ := strconv.ParseInt(c.Query("parent_id"), 10, 64)
	parentID := nullInt(c.FormValue("parent_id"))
	typeValue := c.FormValue("type")
	parents, _ := s.objectParentOptions(c.Context(), u, 0)
	action := "/objects"
	obj := Row{"name": c.FormValue("name"), "type": typeValue, "parent_id": c.FormValue("parent_id"), "location": c.FormValue("location"), "description": c.FormValue("description")}
	if parentIDFromQuery > 0 {
		parent, childType, err := s.childCreationContext(c.Context(), u, parentIDFromQuery)
		if err != nil {
			return s.forbidden(c, err.Error())
		}
		parentID = parentIDFromQuery
		typeValue = childType
		parents = []Row{parent}
		action = s.objectCreateAction(parentIDFromQuery)
		obj["type"] = childType
		obj["parent_id"] = parent["id"]
		obj["type_locked"] = "true"
		obj["type_lock_reason"] = fmt.Sprintf("Тип выбран автоматически: внутри объекта «%s» можно создать только объект типа «%s».", parent["type_title"], objectTypeTitle(childType))
		obj["parent_locked"] = "true"
		obj["parent_lock_reason"] = fmt.Sprintf("Родитель выбран из карточки объекта: %s.", parent["object_path"])
	}
	status := "active"
	typ, normalizedParentID, err := s.validateObjectPlacement(c.Context(), u, 0, typeValue, parentID)
	if err != nil {
		c.Status(http.StatusBadRequest)
		obj["type"] = typOrOriginal(typ, typeValue)
		return s.renderObjectForm(c, "Новый объект", obj, parents, action, err.Error())
	}
	if typ == "organization" && u.RoleName != "admin" {
		c.Status(http.StatusForbidden)
		obj["type"] = typ
		return s.renderObjectForm(c, "Новый объект", obj, parents, action, "создавать организации может только администратор")
	}
	var id int64
	err = s.DB.QueryRowContext(c.Context(), `
INSERT INTO exploitation_objects (parent_id, name, type, location, description, status)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, normalizedParentID, strings.TrimSpace(c.FormValue("name")), typ, strings.TrimSpace(c.FormValue("location")), c.FormValue("description"), status).Scan(&id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "create_object", "exploitation_objects", id, "Создан объект эксплуатации", fiber.Map{"type": typ, "parent_id": normalizedParentID})
	return c.Redirect(fmt.Sprintf("/objects/%d", id))
}

func typOrOriginal(normalized, original string) string {
	if normalized != "" {
		return normalized
	}
	return original
}

func (s *Server) objectCard(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessObject(c.Context(), u, id, false) {
		return s.forbidden(c, "Доступ запрещён")
	}
	obj, err := s.oneRow(c.Context(), fmt.Sprintf(`
SELECT o.id::text, coalesce(o.parent_id::text,'') AS parent_id, o.name, o.type, %s AS type_title,
       o.location, o.description, o.status, coalesce(p.name,'') AS parent_name, coalesce(p.id::text,'') AS parent_id_text,
       %s AS object_path,
       (WITH RECURSIVE tree(id) AS (
          SELECT o.id
          UNION ALL
          SELECT child.id FROM exploitation_objects child JOIN tree t ON child.parent_id=t.id
        ) SELECT COUNT(*)::text FROM controllers c WHERE c.object_id IN (SELECT id FROM tree) AND c.is_deleted=false AND c.status<>'archived') AS controllers_count,
       (SELECT COUNT(*)::text FROM exploitation_objects child WHERE child.parent_id=o.id) AS children_count
FROM exploitation_objects o
LEFT JOIN exploitation_objects p ON p.id=o.parent_id
LEFT JOIN exploitation_objects pp ON pp.id=p.parent_id
LEFT JOIN exploitation_objects gp ON gp.id=pp.parent_id
WHERE o.id=$1`, objectTypeSQL("o"), objectPathSQL("o")), id)
	if err != nil {
		return err
	}
	children, _ := s.queryRows(c.Context(), fmt.Sprintf(`
SELECT child.id::text, child.name, child.type, %s AS type_title, child.location, child.status,
       (WITH RECURSIVE tree(id) AS (
          SELECT child.id
          UNION ALL
          SELECT sub.id FROM exploitation_objects sub JOIN tree t ON sub.parent_id=t.id
        ) SELECT COUNT(*)::text FROM controllers c WHERE c.object_id IN (SELECT id FROM tree) AND c.is_deleted=false AND c.status<>'archived') AS controllers_count
FROM exploitation_objects child
WHERE child.parent_id=$1
ORDER BY %s, child.name`, objectTypeSQL("child"), objectTypeOrderSQL("child")), id)
	controllers, _ := s.queryRows(c.Context(), `
WITH RECURSIVE tree(id) AS (
	SELECT id FROM exploitation_objects WHERE id=$1
	UNION ALL
	SELECT child.id FROM exploitation_objects child JOIN tree t ON child.parent_id=t.id
)
SELECT c.id::text, c.name, coalesce(c.ip_address::text,'') AS ip_address, c.model, c.status,
       cab.name AS cabinet_name, cab.id::text AS cabinet_id,
       concat_ws(' / ', org.name, site.name, stand.name, cab.name) AS object_path
FROM controllers c
JOIN exploitation_objects cab ON cab.id=c.object_id
LEFT JOIN exploitation_objects stand ON stand.id=cab.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
WHERE c.object_id IN (SELECT id FROM tree) AND c.is_deleted=false AND c.status<>'archived'
ORDER BY object_path, c.name`, id)
	deleteState, _ := s.objectSafetyState(c.Context(), id)
	childType := childTypeForParentType(obj["type"])
	canAddChild := childType != "" && obj["status"] != "archived" && obj["status"] != "detached"
	return s.render(c, "objects/card", obj["name"], "objects", fiber.Map{
		"CanWrite":            s.canAccessObject(c.Context(), u, id, true),
		"Object":              obj,
		"Children":            children,
		"Controllers":         controllers,
		"CanAttachController": normalizeObjectType(obj["type"]) == "cabinet" && obj["status"] != "archived" && obj["status"] != "detached",
		"DeleteState":         deleteState,
		"CanAddChild":         canAddChild,
		"ChildTypeTitle":      objectTypeTitle(childType),
	})
}

func (s *Server) objectEdit(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessObject(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	obj, err := s.oneRow(c.Context(), `SELECT id::text, coalesce(parent_id::text,'') AS parent_id, name, type, location, description, status FROM exploitation_objects WHERE id=$1`, id)
	if err != nil {
		return err
	}
	obj["type"] = normalizeObjectType(obj["type"])
	parents, _ := s.objectParentOptions(c.Context(), u, id)
	return s.renderObjectForm(c, "Редактирование объекта", obj, parents, fmt.Sprintf("/objects/%d", id), "")
}

func (s *Server) objectUpdate(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessObject(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	parentID := nullInt(c.FormValue("parent_id"))
	parents, _ := s.objectParentOptions(c.Context(), u, id)
	formObj := Row{"id": strconv.FormatInt(id, 10), "name": c.FormValue("name"), "type": c.FormValue("type"), "parent_id": c.FormValue("parent_id"), "location": c.FormValue("location"), "description": c.FormValue("description")}
	typ, normalizedParentID, err := s.validateObjectPlacement(c.Context(), u, id, c.FormValue("type"), parentID)
	if err != nil {
		c.Status(http.StatusBadRequest)
		formObj["type"] = typOrOriginal(typ, c.FormValue("type"))
		return s.renderObjectForm(c, "Редактирование объекта", formObj, parents, fmt.Sprintf("/objects/%d", id), err.Error())
	}
	_, err = s.DB.ExecContext(c.Context(), `UPDATE exploitation_objects SET parent_id=$1, name=$2, type=$3, location=$4, description=$5 WHERE id=$6`, normalizedParentID, strings.TrimSpace(c.FormValue("name")), typ, strings.TrimSpace(c.FormValue("location")), c.FormValue("description"), id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "update_object", "exploitation_objects", id, "Обновлен объект эксплуатации", fiber.Map{"type": typ})
	return c.Redirect(fmt.Sprintf("/objects/%d", id))
}

func (s *Server) objectSafetyState(ctx context.Context, objectID int64) (Row, error) {
	row, err := s.oneRow(ctx, `
SELECT o.id::text,
       coalesce(o.parent_id::text,'') AS parent_id,
       o.status,
       (SELECT COUNT(*)::text FROM exploitation_objects child WHERE child.parent_id=o.id) AS children_count,
       (SELECT COUNT(*)::text FROM controllers c WHERE c.object_id=o.id AND c.is_deleted=false AND c.status<>'archived') AS direct_controllers_count,
       (SELECT COUNT(*)::text FROM sync_clients sc WHERE sc.object_id=o.id) AS sync_clients_count,
       (SELECT COUNT(*)::text FROM sync_sessions ss WHERE ss.object_id=o.id) AS sync_sessions_count
FROM exploitation_objects o
WHERE o.id=$1`, objectID)
	if err != nil {
		return nil, err
	}
	children := atoiDefault(row["children_count"])
	controllers := atoiDefault(row["direct_controllers_count"])
	clients := atoiDefault(row["sync_clients_count"])
	sessions := atoiDefault(row["sync_sessions_count"])
	hasParent := strings.TrimSpace(row["parent_id"]) != ""
	empty := children == 0 && controllers == 0 && clients == 0 && sessions == 0

	var reasons []string
	if children > 0 {
		reasons = append(reasons, fmt.Sprintf("дочерние объекты: %d", children))
	}
	if controllers > 0 {
		reasons = append(reasons, fmt.Sprintf("ПЛК, привязанные напрямую: %d", controllers))
	}
	if clients > 0 {
		reasons = append(reasons, fmt.Sprintf("локальные клиенты: %d", clients))
	}
	if sessions > 0 {
		reasons = append(reasons, fmt.Sprintf("сессии синхронизации: %d", sessions))
	}
	if !empty && len(reasons) == 0 {
		reasons = append(reasons, "есть связанные данные")
	}
	if hasParent && empty {
		reasons = append(reasons, "перед удалением нужно отвязать объект от родителя")
	}
	row["is_empty"] = boolString(empty)
	row["has_parent"] = boolString(hasParent)
	row["can_detach"] = boolString(hasParent && empty)
	row["can_delete"] = boolString(!hasParent && empty)
	row["delete_reason"] = strings.Join(reasons, "; ")
	if row["delete_reason"] == "" {
		row["delete_reason"] = "объект пустой и не связан с родителем"
	}
	return row, nil
}

func (s *Server) objectDetach(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessObject(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	state, err := s.objectSafetyState(c.Context(), id)
	if err != nil {
		return err
	}
	if state["can_detach"] != "true" {
		return s.forbidden(c, "Объект нельзя отвязать: "+state["delete_reason"])
	}
	_, err = s.DB.ExecContext(c.Context(), `UPDATE exploitation_objects SET parent_id=NULL, status='detached' WHERE id=$1`, id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "detach_object", "exploitation_objects", id, "Объект отвязан от родителя перед удалением", nil)
	return c.Redirect(fmt.Sprintf("/objects/%d", id))
}

func (s *Server) objectDelete(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessObject(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	state, err := s.objectSafetyState(c.Context(), id)
	if err != nil {
		return err
	}
	if state["can_delete"] != "true" {
		return s.forbidden(c, "Объект нельзя удалить: "+state["delete_reason"])
	}
	_, err = s.DB.ExecContext(c.Context(), `DELETE FROM exploitation_objects WHERE id=$1`, id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "delete_object", "exploitation_objects", id, "Удалён пустой объект эксплуатации", nil)
	return c.Redirect("/objects")
}

func atoiDefault(v string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(v))
	return n
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func (s *Server) controllersList(c *fiber.Ctx) error {
	u := s.mustUser(c)
	where, args := s.accessibleObjectWhere(u, "o")
	q := strings.TrimSpace(c.Query("q"))
	if q != "" {
		args = append(args, "%"+q+"%")
		where += fmt.Sprintf(" AND (c.name ILIKE $%d OR c.model ILIKE $%d OR c.serial_number ILIKE $%d OR c.ip_address::text ILIKE $%d OR o.name ILIKE $%d)", len(args), len(args), len(args), len(args), len(args))
	}
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) FROM controllers c LEFT JOIN exploitation_objects o ON o.id=c.object_id WHERE c.is_deleted=false AND c.status<>'archived' AND `+where, args...)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	args = append(args, limit, offset)
	rows, err := s.queryRows(c.Context(), `
SELECT c.id::text, c.name,
       o.name AS object_name,
       coalesce(NULLIF(concat_ws(' / ', org.name, site.name, stand.name, o.name),''),'Свободный ПЛК') AS object_path,
       coalesce(c.ip_address::text,'') AS ip_address, c.model, c.firmware_version, c.status, coalesce(to_char(c.updated_at,'DD.MM.YYYY HH24:MI'),'') AS updated_at
FROM controllers c
LEFT JOIN exploitation_objects o ON o.id=c.object_id
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
WHERE c.is_deleted=false AND c.status<>'archived' AND `+where+fmt.Sprintf(` ORDER BY object_path, c.name LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	return s.render(c, "controllers/list", "Контроллеры", "controllers", fiber.Map{"Rows": rows, "Query": q, "Pagination": pagination})
}

func (s *Server) controllerLockedObjectOption(ctx context.Context, u *User, objectID int64) (Row, error) {
	if objectID <= 0 {
		return nil, fmt.Errorf("шкаф не указан")
	}
	if !s.canAccessObject(ctx, u, objectID, true) {
		return nil, fmt.Errorf("нет прав на выбранный шкаф")
	}
	if !s.isCabinetObject(ctx, objectID) {
		return nil, fmt.Errorf("ПЛК можно привязать только к объекту типа «Шкаф»")
	}
	row, err := s.oneRow(ctx, fmt.Sprintf(`
SELECT o.id::text, %s AS name, o.name AS short_name, o.status
FROM exploitation_objects o
LEFT JOIN exploitation_objects p ON p.id=o.parent_id
LEFT JOIN exploitation_objects pp ON pp.id=p.parent_id
LEFT JOIN exploitation_objects gp ON gp.id=pp.parent_id
WHERE o.id=$1`, objectPathSQL("o")), objectID)
	if err != nil {
		return nil, fmt.Errorf("шкаф не найден")
	}
	if row["status"] == "archived" || row["status"] == "detached" {
		return nil, fmt.Errorf("нельзя привязать ПЛК к архивному или отвязанному шкафу")
	}
	return row, nil
}

func (s *Server) controllersNew(c *fiber.Ctx) error {
	u := s.mustUser(c)
	objectID, _ := strconv.ParseInt(c.Query("object_id"), 10, 64)
	controller := Row{"status": "active", "model": "LogicBox 241"}
	action := "/controllers"
	objects, _ := s.cabinetOptions(c.Context(), u)
	objectLocked := false
	objectLockReason := ""
	if objectID > 0 {
		lockedObject, err := s.controllerLockedObjectOption(c.Context(), u, objectID)
		if err != nil {
			return s.forbidden(c, err.Error())
		}
		objects = []Row{lockedObject}
		controller["object_id"] = lockedObject["id"]
		action = fmt.Sprintf("/controllers?object_id=%d", objectID)
		objectLocked = true
		objectLockReason = "Шкаф выбран из карточки объекта. Изменить привязку можно после создания ПЛК через редактирование."
	}
	return s.render(c, "controllers/form", "Новый контроллер", "controllers", fiber.Map{"Objects": objects, "Action": action, "Controller": controller, "OnlyCabinets": true, "ObjectLocked": objectLocked, "ObjectLockReason": objectLockReason})
}

func (s *Server) controllersCreate(c *fiber.Ctx) error {
	u := s.mustUser(c)
	lockedObjectID, _ := strconv.ParseInt(c.Query("object_id"), 10, 64)
	objectID, _ := strconv.ParseInt(c.FormValue("object_id"), 10, 64)
	if lockedObjectID > 0 {
		objectID = lockedObjectID
	}
	if !s.canAccessObject(c.Context(), u, objectID, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	if !s.isAvailableCabinetObject(c.Context(), objectID) {
		return s.forbidden(c, "ПЛК можно привязать только к объекту типа «Шкаф».")
	}
	status, statusErr := normalizeControllerFormStatus(c.FormValue("status"))
	if statusErr != nil {
		return s.forbidden(c, statusErr.Error())
	}
	var id int64
	err := s.DB.QueryRowContext(c.Context(), `
INSERT INTO controllers (object_id, name, ip_address, mac_address, model, serial_number, firmware_version, inventory_number, status, description, created_by_user_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`, objectID, strings.TrimSpace(c.FormValue("name")), nullIfEmpty(c.FormValue("ip_address")), nullIfEmpty(c.FormValue("mac_address")), strings.TrimSpace(c.FormValue("model")), strings.TrimSpace(c.FormValue("serial_number")), strings.TrimSpace(c.FormValue("firmware_version")), strings.TrimSpace(c.FormValue("inventory_number")), status, c.FormValue("description"), u.ID).Scan(&id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "create_controller", "controllers", id, "Создан контроллер", fiber.Map{"object_id": objectID})
	return c.Redirect(fmt.Sprintf("/controllers/%d", id))
}

func (s *Server) controllerCard(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessController(c.Context(), u, id, false) {
		return s.forbidden(c, "Доступ запрещён")
	}
	ctrl, err := s.oneRow(c.Context(), `
SELECT c.id::text, c.name, c.model, c.status, c.description, coalesce(c.ip_address::text,'') AS ip_address,
       coalesce(c.mac_address::text,'') AS mac_address, c.serial_number, c.firmware_version, c.inventory_number,
       coalesce(o.id::text,'') AS object_id, coalesce(o.name,'') AS object_name,
       coalesce(NULLIF(concat_ws(' / ', org.name, site.name, stand.name, o.name),''),'Свободный ПЛК') AS object_path
FROM controllers c
LEFT JOIN exploitation_objects o ON o.id=c.object_id
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
WHERE c.id=$1 AND c.is_deleted=false AND c.status<>'archived'`, id)
	if err != nil {
		return err
	}
	configs, _ := s.queryRows(c.Context(), `SELECT id::text, version_label, source, is_current::text, is_verified::text, to_char(captured_at,'DD.MM.YYYY HH24:MI') AS captured_at FROM configurations WHERE controller_id=$1 AND is_deleted=false ORDER BY captured_at DESC LIMIT 8`, id)
	diag, _ := s.queryRows(c.Context(), `SELECT id::text, level, event_type, message, to_char(happened_at,'DD.MM.YYYY HH24:MI') AS happened_at FROM diagnostic_records WHERE controller_id=$1 AND is_deleted=false ORDER BY happened_at DESC LIMIT 8`, id)
	files, _ := s.queryRows(c.Context(), `SELECT id::text, file_name, mime_type, size_bytes::text, to_char(created_at,'DD.MM.YYYY HH24:MI') AS created_at FROM attachments WHERE controller_id=$1 AND is_deleted=false ORDER BY created_at DESC LIMIT 8`, id)
	deleteState, _ := s.controllerSafetyState(c.Context(), id)
	return s.render(c, "controllers/card", ctrl["name"], "controllers", fiber.Map{"CanWrite": s.canAccessController(c.Context(), u, id, true), "Controller": ctrl, "Configs": configs, "Diagnostics": diag, "Files": files, "DeleteState": deleteState})
}

func (s *Server) controllerEdit(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessController(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	ctrl, err := s.oneRow(c.Context(), `SELECT id::text, coalesce(object_id::text,'') AS object_id, name, coalesce(ip_address::text,'') AS ip_address, coalesce(mac_address::text,'') AS mac_address, model, serial_number, firmware_version, inventory_number, status, description FROM controllers WHERE id=$1 AND is_deleted=false AND status<>'archived'`, id)
	if err != nil {
		return err
	}
	objects, _ := s.cabinetOptions(c.Context(), u)
	return s.render(c, "controllers/form", "Редактирование контроллера", "controllers", fiber.Map{"Controller": ctrl, "Objects": objects, "Action": fmt.Sprintf("/controllers/%d", id), "OnlyCabinets": true})
}

func (s *Server) controllerUpdate(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessController(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	objectID, _ := strconv.ParseInt(c.FormValue("object_id"), 10, 64)
	if !s.canAccessObject(c.Context(), u, objectID, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	if !s.isAvailableCabinetObject(c.Context(), objectID) {
		return s.forbidden(c, "ПЛК можно привязать только к объекту типа «Шкаф».")
	}
	status, statusErr := normalizeControllerFormStatus(c.FormValue("status"))
	if statusErr != nil {
		return s.forbidden(c, statusErr.Error())
	}
	_, err = s.DB.ExecContext(c.Context(), `UPDATE controllers SET object_id=$1, name=$2, ip_address=$3, mac_address=$4, model=$5, serial_number=$6, firmware_version=$7, inventory_number=$8, status=$9, description=$10 WHERE id=$11 AND is_deleted=false AND status<>'archived'`, objectID, strings.TrimSpace(c.FormValue("name")), nullIfEmpty(c.FormValue("ip_address")), nullIfEmpty(c.FormValue("mac_address")), strings.TrimSpace(c.FormValue("model")), strings.TrimSpace(c.FormValue("serial_number")), strings.TrimSpace(c.FormValue("firmware_version")), strings.TrimSpace(c.FormValue("inventory_number")), status, c.FormValue("description"), id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "update_controller", "controllers", id, "Обновлен контроллер", nil)
	return c.Redirect(fmt.Sprintf("/controllers/%d", id))
}

func (s *Server) controllerSafetyState(ctx context.Context, controllerID int64) (Row, error) {
	row, err := s.oneRow(ctx, `
SELECT c.id::text, c.status,
       (SELECT COUNT(*)::text FROM configurations cfg WHERE cfg.controller_id=c.id AND cfg.is_deleted=false) AS configurations_count,
       (SELECT COUNT(*)::text FROM diagnostic_records d WHERE d.controller_id=c.id AND d.is_deleted=false) AS diagnostics_count,
       (SELECT COUNT(*)::text FROM attachments a WHERE a.controller_id=c.id AND a.is_deleted=false) AS direct_files_count
FROM controllers c
WHERE c.id=$1 AND c.is_deleted=false`, controllerID)
	if err != nil {
		return nil, err
	}
	configs := atoiDefault(row["configurations_count"])
	diagnostics := atoiDefault(row["diagnostics_count"])
	files := atoiDefault(row["direct_files_count"])
	total := configs + diagnostics + files
	status := strings.TrimSpace(row["status"])
	row["has_history"] = boolString(total > 0)
	row["can_archive"] = boolString(total > 0 && status != "archived")
	row["can_delete"] = boolString(total == 0 || status == "archived")
	if total == 0 {
		row["delete_reason"] = "ПЛК не имеет конфигураций, диагностики и файлов, поэтому его можно сразу удалить. В БД он будет скрыт флагом is_deleted."
	} else if status == "archived" {
		row["delete_reason"] = "ПЛК уже в архиве. При удалении все привязанные файлы будут удалены с диска, а сам ПЛК будет скрыт флагом is_deleted."
	} else {
		row["delete_reason"] = fmt.Sprintf("Удаление заблокировано: конфигурации: %d; диагностика: %d; файлы: %d. Сначала архивируйте ПЛК.", configs, diagnostics, files)
	}
	return row, nil
}

func (s *Server) controllerArchive(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessController(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	state, err := s.controllerSafetyState(c.Context(), id)
	if err != nil {
		return err
	}
	if state["can_archive"] != "true" {
		return s.forbidden(c, "ПЛК не требует архивирования перед удалением")
	}
	_, err = s.DB.ExecContext(c.Context(), `UPDATE controllers SET status='archived', archived_at=now(), archived_from_object_id=coalesce(archived_from_object_id, object_id) WHERE id=$1 AND is_deleted=false`, id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "archive_controller", "controllers", id, "ПЛК переведён в архив перед удалением", nil)
	return c.Redirect(fmt.Sprintf("/archive/%d", id))
}

func (s *Server) controllerDelete(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessController(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	state, err := s.controllerSafetyState(c.Context(), id)
	if err != nil {
		return err
	}
	if state["can_delete"] != "true" {
		return s.forbidden(c, state["delete_reason"])
	}
	files, err := s.queryRows(c.Context(), `
SELECT DISTINCT a.storage_path
FROM attachments a
LEFT JOIN configurations cfg ON cfg.id=a.configuration_id
LEFT JOIN diagnostic_records d ON d.id=a.diagnostic_record_id
WHERE a.is_deleted=false AND (a.controller_id=$1 OR cfg.controller_id=$1 OR d.controller_id=$1)`, id)
	if err != nil {
		return err
	}
	if err := s.validateStoredFilePaths(files); err != nil {
		return s.forbidden(c, err.Error())
	}
	tx, err := s.DB.BeginTx(c.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(c.Context(), `UPDATE controllers SET is_deleted=true, deleted_at=now(), status='deleted' WHERE id=$1 AND is_deleted=false`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(c.Context(), `UPDATE configurations SET is_deleted=true, deleted_at=now() WHERE controller_id=$1`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(c.Context(), `UPDATE diagnostic_records SET is_deleted=true, deleted_at=now() WHERE controller_id=$1`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(c.Context(), `UPDATE attachments SET is_deleted=true, deleted_at=now() WHERE controller_id=$1`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(c.Context(), `UPDATE attachments SET is_deleted=true, deleted_at=now() WHERE configuration_id IN (SELECT cfg.id FROM configurations cfg WHERE cfg.controller_id=$1)`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(c.Context(), `UPDATE attachments SET is_deleted=true, deleted_at=now() WHERE diagnostic_record_id IN (SELECT d.id FROM diagnostic_records d WHERE d.controller_id=$1)`, id); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	for _, f := range files {
		_ = s.removeStoredFile(f["storage_path"])
	}
	s.audit(c.Context(), u, "soft_delete_controller", "controllers", id, "ПЛК помечен удалённым вместе с привязанными файлами", nil)
	if state["status"] == "archived" {
		return c.Redirect("/archive")
	}
	return c.Redirect("/controllers")
}

func nullInt(v string) any {
	v = strings.TrimSpace(v)
	if v == "" || v == "0" {
		return nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return nil
	}
	return n
}

func (s *Server) oneRow(ctx context.Context, q string, args ...any) (Row, error) {
	rows, err := s.queryRows(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, sql.ErrNoRows
	}
	return rows[0], nil
}

func (s *Server) configUploadForm(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessController(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	ctrl, err := s.oneRow(c.Context(), `SELECT id::text, name FROM controllers WHERE id=$1 AND is_deleted=false AND status<>'archived'`, id)
	if err != nil {
		return err
	}
	return s.render(c, "configurations/upload", "Загрузка конфигурации", "controllers", fiber.Map{"Controller": ctrl})
}

func (s *Server) configUpload(c *fiber.Ctx) error {
	controllerID, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessController(c.Context(), u, controllerID, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	if !s.isActiveController(c.Context(), controllerID) {
		return s.forbidden(c, "Нельзя загружать данные в архивный, удалённый или свободный ПЛК")
	}
	fh, err := c.FormFile("file")
	if err != nil {
		return err
	}
	saved, err := s.Storage.Save(fh, "configurations")
	if err != nil {
		return c.Status(400).SendString(err.Error())
	}
	tx, err := s.DB.BeginTx(c.Context(), nil)
	if err != nil {
		_ = s.removeStoredFile(saved.StoragePath)
		return err
	}
	defer tx.Rollback()
	if c.FormValue("is_current") == "on" {
		if _, err = tx.ExecContext(c.Context(), `UPDATE configurations SET is_current=false WHERE controller_id=$1 AND is_deleted=false`, controllerID); err != nil {
			_ = s.removeStoredFile(saved.StoragePath)
			return err
		}
	}
	var configID int64
	err = tx.QueryRowContext(c.Context(), `
INSERT INTO configurations (controller_id, uploaded_by_user_id, version_label, captured_at, source, is_current, checksum, comment)
VALUES ($1,$2,$3,now(),'manual',$4,$5,$6) RETURNING id`, controllerID, u.ID, strings.TrimSpace(c.FormValue("version_label")), c.FormValue("is_current") == "on", saved.Checksum, c.FormValue("comment")).Scan(&configID)
	if err != nil {
		_ = s.removeStoredFile(saved.StoragePath)
		return err
	}
	_, err = tx.ExecContext(c.Context(), `
INSERT INTO attachments (controller_id, configuration_id, uploaded_by_user_id, file_name, mime_type, size_bytes, storage_path, checksum, description)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, controllerID, configID, u.ID, saved.OriginalName, saved.MimeType, saved.SizeBytes, saved.StoragePath, saved.Checksum, "Файл конфигурации")
	if err != nil {
		_ = s.removeStoredFile(saved.StoragePath)
		return err
	}
	if err = tx.Commit(); err != nil {
		_ = s.removeStoredFile(saved.StoragePath)
		return err
	}
	s.audit(c.Context(), u, "upload_configuration", "configurations", configID, "Загружена конфигурация", fiber.Map{"file": saved.OriginalName})
	return c.Redirect(fmt.Sprintf("/controllers/%d", controllerID))
}

func (s *Server) configurationsList(c *fiber.Ctx) error {
	u := s.mustUser(c)
	where, args := s.accessibleObjectWhere(u, "o")
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) FROM configurations cfg JOIN controllers c ON c.id=cfg.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND `+where, args...)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	args = append(args, limit, offset)
	rows, err := s.queryRows(c.Context(), `
SELECT cfg.id::text, cfg.version_label, cfg.source, cfg.is_current::text, cfg.is_verified::text, to_char(cfg.captured_at,'DD.MM.YYYY HH24:MI') AS captured_at, c.name AS controller_name, o.name AS object_name, coalesce(up.full_name,'') AS uploaded_by
FROM configurations cfg
JOIN controllers c ON c.id=cfg.controller_id
JOIN exploitation_objects o ON o.id=c.object_id
LEFT JOIN users up ON up.id=cfg.uploaded_by_user_id
WHERE cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND `+where+fmt.Sprintf(` ORDER BY cfg.captured_at DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	return s.render(c, "configurations/list", "Конфигурации", "configurations", fiber.Map{"Rows": rows, "Pagination": pagination})
}

func (s *Server) configurationCard(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	row, err := s.oneRow(c.Context(), `
SELECT cfg.id::text, cfg.controller_id::text, cfg.version_label, cfg.source, cfg.is_current::text, cfg.is_verified::text, cfg.comment, cfg.checksum,
       to_char(cfg.captured_at,'DD.MM.YYYY HH24:MI') AS captured_at,
       c.name AS controller_name, c.status AS controller_status,
       coalesce(o.id::text,'') AS object_id,
       coalesce(NULLIF(concat_ws(' / ', org.name, site.name, stand.name, o.name),''),'Исходный шкаф удалён') AS object_name,
       coalesce(up.full_name,'') AS uploaded_by, coalesce(ver.full_name,'') AS verified_by
FROM configurations cfg
JOIN controllers c ON c.id=cfg.controller_id
LEFT JOIN exploitation_objects o ON o.id=coalesce(c.object_id, c.archived_from_object_id)
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
LEFT JOIN users up ON up.id=cfg.uploaded_by_user_id
LEFT JOIN users ver ON ver.id=cfg.verified_by_user_id
WHERE cfg.id=$1 AND cfg.is_deleted=false AND c.is_deleted=false`, id)
	if err != nil {
		return err
	}
	controllerID, _ := strconv.ParseInt(row["controller_id"], 10, 64)
	if !s.canAccessController(c.Context(), u, controllerID, false) {
		return s.forbidden(c, "Доступ запрещён")
	}
	files, _ := s.queryRows(c.Context(), `SELECT id::text, file_name, mime_type, size_bytes::text, to_char(created_at,'DD.MM.YYYY HH24:MI') AS created_at FROM attachments WHERE configuration_id=$1 AND is_deleted=false ORDER BY created_at DESC, id DESC`, id)
	isArchived := row["controller_status"] == "archived"
	active := "configurations"
	if isArchived {
		active = "archive"
	}
	return s.render(c, "configurations/card", "Конфигурация", active, fiber.Map{"CanWrite": s.canAccessController(c.Context(), u, controllerID, true), "Config": row, "Files": files, "IsArchived": isArchived})
}

func (s *Server) configurationAccessInfo(ctx context.Context, configID int64) (int64, int64, bool, error) {
	var controllerID int64
	var objectID int64
	var isVerified bool
	err := s.DB.QueryRowContext(ctx, `
SELECT cfg.controller_id, c.object_id, cfg.is_verified
FROM configurations cfg
JOIN controllers c ON c.id=cfg.controller_id
WHERE cfg.id=$1 AND cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived'`, configID).Scan(&controllerID, &objectID, &isVerified)
	return controllerID, objectID, isVerified, err
}

func (s *Server) configurationSetCurrent(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	controllerID, objectID, _, err := s.configurationAccessInfo(c.Context(), id)
	if err != nil {
		return err
	}
	if !s.canAccessObject(c.Context(), u, objectID, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	tx, err := s.DB.BeginTx(c.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(c.Context(), `UPDATE configurations SET is_current=false WHERE controller_id=$1 AND is_deleted=false`, controllerID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(c.Context(), `UPDATE configurations SET is_current=true WHERE id=$1 AND is_deleted=false`, id); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.audit(c.Context(), u, "set_current_configuration", "configurations", id, "Конфигурация назначена текущей", nil)
	return c.Redirect(fmt.Sprintf("/configurations/%d", id))
}

func (s *Server) configurationDelete(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	controllerID, objectID, isVerified, err := s.configurationAccessInfo(c.Context(), id)
	if err != nil {
		return err
	}
	if !s.canAccessObject(c.Context(), u, objectID, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	if isVerified && !(u.RoleName == "admin" || u.RoleName == "lead_engineer") {
		return s.forbidden(c, "Подтверждённую конфигурацию может удалить только ведущий инженер или администратор")
	}
	files, err := s.queryRows(c.Context(), `SELECT storage_path FROM attachments WHERE configuration_id=$1 AND is_deleted=false`, id)
	if err != nil {
		return err
	}
	if err := s.validateStoredFilePaths(files); err != nil {
		return s.forbidden(c, err.Error())
	}
	tx, err := s.DB.BeginTx(c.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(c.Context(), `UPDATE configurations SET is_deleted=true, deleted_at=now() WHERE id=$1`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(c.Context(), `UPDATE attachments SET is_deleted=true, deleted_at=now() WHERE configuration_id=$1`, id); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	for _, f := range files {
		_ = s.removeStoredFile(f["storage_path"])
	}
	s.audit(c.Context(), u, "delete_configuration", "configurations", id, "Конфигурация удалена", fiber.Map{"controller_id": controllerID})
	return c.Redirect(fmt.Sprintf("/controllers/%d", controllerID))
}

func (s *Server) configurationVerify(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !(u.RoleName == "admin" || u.RoleName == "lead_engineer") {
		return s.forbidden(c, "Подтверждать конфигурации может только ведущий инженер или администратор")
	}
	row, err := s.oneRow(c.Context(), `SELECT c.object_id::text FROM configurations cfg JOIN controllers c ON c.id=cfg.controller_id WHERE cfg.id=$1 AND cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived'`, id)
	if err != nil {
		return err
	}
	objectID, _ := strconv.ParseInt(row["object_id"], 10, 64)
	if !s.canAccessObject(c.Context(), u, objectID, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	_, err = s.DB.ExecContext(c.Context(), `UPDATE configurations SET is_verified=true, verified_by_user_id=$1, verified_at=now() WHERE id=$2`, u.ID, id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "verify_configuration", "configurations", id, "Подтверждена актуальность конфигурации", nil)
	return c.Redirect(fmt.Sprintf("/configurations/%d", id))
}

func (s *Server) configurationUnverify(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !(u.RoleName == "admin" || u.RoleName == "lead_engineer") {
		return s.forbidden(c, "Снимать подтверждение конфигурации может только ведущий инженер или администратор")
	}
	row, err := s.oneRow(c.Context(), `SELECT c.object_id::text FROM configurations cfg JOIN controllers c ON c.id=cfg.controller_id WHERE cfg.id=$1 AND cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived'`, id)
	if err != nil {
		return err
	}
	objectID, _ := strconv.ParseInt(row["object_id"], 10, 64)
	if !s.canAccessObject(c.Context(), u, objectID, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	_, err = s.DB.ExecContext(c.Context(), `UPDATE configurations SET is_verified=false, verified_by_user_id=NULL, verified_at=NULL WHERE id=$1`, id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "unverify_configuration", "configurations", id, "Снято подтверждение конфигурации", nil)
	return c.Redirect(fmt.Sprintf("/configurations/%d", id))
}

func (s *Server) diagnosticsList(c *fiber.Ctx) error {
	u := s.mustUser(c)
	where, args := s.accessibleObjectWhere(u, "o")
	level := strings.TrimSpace(c.Query("level"))
	if level != "" {
		args = append(args, level)
		where += fmt.Sprintf(" AND d.level=$%d", len(args))
	}
	q := strings.TrimSpace(c.Query("q"))
	if q != "" {
		args = append(args, "%"+q+"%")
		where += fmt.Sprintf(" AND (d.message ILIKE $%d OR d.event_type ILIKE $%d OR d.code ILIKE $%d)", len(args), len(args), len(args))
	}
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) FROM diagnostic_records d JOIN controllers c ON c.id=d.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE d.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND `+where, args...)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	args = append(args, limit, offset)
	rows, err := s.queryRows(c.Context(), `
SELECT d.id::text, to_char(d.happened_at,'DD.MM.YYYY HH24:MI') AS happened_at, d.level, d.event_type, d.code, d.message, c.name AS controller_name, o.name AS object_name
FROM diagnostic_records d JOIN controllers c ON c.id=d.controller_id JOIN exploitation_objects o ON o.id=c.object_id
WHERE d.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND `+where+fmt.Sprintf(` ORDER BY d.happened_at DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	return s.render(c, "diagnostics/list", "Диагностические записи", "diagnostics", fiber.Map{"Rows": rows, "Level": level, "Query": q, "Pagination": pagination})
}

func (s *Server) archiveList(c *fiber.Ctx) error {
	u := s.mustUser(c)
	where, args := s.accessibleObjectWhere(u, "o")
	q := strings.TrimSpace(c.Query("q"))
	if q != "" {
		args = append(args, "%"+q+"%")
		where += fmt.Sprintf(" AND (c.name ILIKE $%d OR c.model ILIKE $%d OR coalesce(c.serial_number,'') ILIKE $%d OR coalesce(o.name,'') ILIKE $%d)", len(args), len(args), len(args), len(args))
	}
	baseFrom := `
FROM controllers c
LEFT JOIN exploitation_objects o ON o.id=coalesce(c.object_id, c.archived_from_object_id)
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
WHERE c.status='archived' AND c.is_deleted=false AND ` + where
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) `+baseFrom, args...)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	args = append(args, limit, offset)
	rows, err := s.queryRows(c.Context(), `
SELECT c.id::text,
       c.name,
       c.model,
       c.status,
       coalesce(c.ip_address::text,'') AS ip_address,
       coalesce(to_char(c.archived_at,'DD.MM.YYYY HH24:MI'),'') AS archived_at,
       coalesce(NULLIF(concat_ws(' / ', org.name, site.name, stand.name, o.name),''),'Свободный ПЛК: исходный шкаф удалён') AS object_path,
       (SELECT COUNT(*)::text FROM configurations cfg WHERE cfg.controller_id=c.id AND cfg.is_deleted=false) AS configurations_count,
       (SELECT COUNT(*)::text FROM diagnostic_records d WHERE d.controller_id=c.id AND d.is_deleted=false) AS diagnostics_count,
       (SELECT COUNT(*)::text FROM attachments a WHERE a.controller_id=c.id AND a.is_deleted=false) AS direct_files_count,
       (SELECT COUNT(*)::text FROM attachments a JOIN configurations cfg ON cfg.id=a.configuration_id WHERE cfg.controller_id=c.id AND a.is_deleted=false AND cfg.is_deleted=false) AS configuration_files_count,
       (SELECT COUNT(*)::text FROM attachments a JOIN diagnostic_records d ON d.id=a.diagnostic_record_id WHERE d.controller_id=c.id AND a.is_deleted=false AND d.is_deleted=false) AS diagnostic_files_count
`+baseFrom+fmt.Sprintf(` ORDER BY c.archived_at DESC NULLS LAST, c.updated_at DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	for _, r := range rows {
		r["files_count"] = strconv.Itoa(atoiDefault(r["direct_files_count"]) + atoiDefault(r["configuration_files_count"]) + atoiDefault(r["diagnostic_files_count"]))
	}
	return s.render(c, "archive/list", "Архив ПЛК", "archive", fiber.Map{
		"Rows":       rows,
		"Query":      q,
		"Pagination": pagination,
	})
}

func (s *Server) archiveControllerCard(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessController(c.Context(), u, id, false) {
		return s.forbidden(c, "Доступ запрещён")
	}
	ctrl, err := s.oneRow(c.Context(), `
SELECT c.id::text, c.name, c.model, c.status, c.description, coalesce(c.ip_address::text,'') AS ip_address,
       coalesce(c.mac_address::text,'') AS mac_address, c.serial_number, c.firmware_version, c.inventory_number,
       coalesce(c.object_id::text,'') AS object_id,
       coalesce(c.archived_from_object_id::text,'') AS archived_from_object_id,
       coalesce(to_char(c.archived_at,'DD.MM.YYYY HH24:MI'),'') AS archived_at,
       coalesce(NULLIF(concat_ws(' / ', org.name, site.name, stand.name, o.name),''),'Свободный ПЛК: исходный шкаф удалён') AS object_path
FROM controllers c
LEFT JOIN exploitation_objects o ON o.id=coalesce(c.object_id, c.archived_from_object_id)
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
WHERE c.id=$1 AND c.status='archived' AND c.is_deleted=false`, id)
	if err != nil {
		return err
	}
	configs, _ := s.queryRows(c.Context(), `SELECT id::text, version_label, source, is_current::text, is_verified::text, to_char(captured_at,'DD.MM.YYYY HH24:MI') AS captured_at FROM configurations WHERE controller_id=$1 AND is_deleted=false ORDER BY captured_at DESC`, id)
	diag, _ := s.queryRows(c.Context(), `SELECT id::text, level, event_type, message, to_char(happened_at,'DD.MM.YYYY HH24:MI') AS happened_at FROM diagnostic_records WHERE controller_id=$1 AND is_deleted=false ORDER BY happened_at DESC LIMIT 20`, id)
	files, _ := s.queryRows(c.Context(), `
SELECT a.id::text, a.file_name, a.mime_type, a.size_bytes::text, a.description, a.checksum, to_char(a.created_at,'DD.MM.YYYY HH24:MI') AS created_at,
       CASE WHEN a.configuration_id IS NOT NULL THEN 'Конфигурация' WHEN a.diagnostic_record_id IS NOT NULL THEN 'Диагностика' ELSE 'ПЛК' END AS source_title
FROM attachments a
LEFT JOIN configurations cfg ON cfg.id=a.configuration_id AND cfg.is_deleted=false
LEFT JOIN diagnostic_records d ON d.id=a.diagnostic_record_id AND d.is_deleted=false
WHERE a.is_deleted=false AND (a.controller_id=$1 OR cfg.controller_id=$1 OR d.controller_id=$1)
ORDER BY a.created_at DESC, a.id DESC`, id)
	canRestore := false
	if oid, err := strconv.ParseInt(ctrl["archived_from_object_id"], 10, 64); err == nil && oid > 0 {
		canRestore = s.canAccessObject(c.Context(), u, oid, true) && s.isAvailableCabinetObject(c.Context(), oid)
	}
	return s.render(c, "archive/card", ctrl["name"], "archive", fiber.Map{"Controller": ctrl, "Configs": configs, "Diagnostics": diag, "Files": files, "CanRestore": canRestore})
}

func (s *Server) controllerUnarchive(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if !s.canAccessController(c.Context(), u, id, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	row, err := s.oneRow(c.Context(), `SELECT coalesce(archived_from_object_id::text,'') AS archived_from_object_id FROM controllers WHERE id=$1 AND status='archived' AND is_deleted=false`, id)
	if err != nil {
		return err
	}
	var restoreID any = nil
	if oid, err := strconv.ParseInt(row["archived_from_object_id"], 10, 64); err == nil && oid > 0 && s.canAccessObject(c.Context(), u, oid, true) && s.isAvailableCabinetObject(c.Context(), oid) {
		restoreID = oid
	}
	_, err = s.DB.ExecContext(c.Context(), `UPDATE controllers SET status=CASE WHEN $1::bigint IS NULL THEN 'free' ELSE 'active' END, object_id=$1, archived_at=NULL WHERE id=$2 AND status='archived' AND is_deleted=false`, restoreID, id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "unarchive_controller", "controllers", id, "ПЛК восстановлен из архива", fiber.Map{"restored_object_id": restoreID})
	if restoreID == nil {
		return c.Redirect("/archive")
	}
	return c.Redirect(fmt.Sprintf("/controllers/%d", id))
}

func (s *Server) archiveAttachmentDelete(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	row, err := s.oneRow(c.Context(), `
SELECT a.storage_path, coalesce(ctrl.id::text,'') AS controller_id
FROM attachments a
LEFT JOIN controllers direct_ctrl ON direct_ctrl.id=a.controller_id
LEFT JOIN configurations cfg ON cfg.id=a.configuration_id
LEFT JOIN controllers cfg_ctrl ON cfg_ctrl.id=cfg.controller_id
LEFT JOIN diagnostic_records d ON d.id=a.diagnostic_record_id
LEFT JOIN controllers diag_ctrl ON diag_ctrl.id=d.controller_id
LEFT JOIN controllers ctrl ON ctrl.id=coalesce(direct_ctrl.id, cfg_ctrl.id, diag_ctrl.id)
WHERE a.id=$1 AND a.is_deleted=false AND ctrl.status='archived' AND ctrl.is_deleted=false`, id)
	if err != nil {
		return err
	}
	controllerID, _ := strconv.ParseInt(row["controller_id"], 10, 64)
	if !s.canAccessController(c.Context(), u, controllerID, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	if err := s.validateStoredFilePaths([]Row{{"storage_path": row["storage_path"]}}); err != nil {
		return s.forbidden(c, err.Error())
	}
	_, err = s.DB.ExecContext(c.Context(), `UPDATE attachments SET is_deleted=true, deleted_at=now() WHERE id=$1`, id)
	if err != nil {
		return err
	}
	_ = s.removeStoredFile(row["storage_path"])
	s.audit(c.Context(), u, "delete_archived_file", "attachments", id, "Удалён файл архивного ПЛК", fiber.Map{"controller_id": controllerID})
	return c.Redirect(fmt.Sprintf("/archive/%d", controllerID))
}

func (s *Server) attachmentsList(c *fiber.Ctx) error {
	u := s.mustUser(c)
	where, args := s.accessibleObjectWhere(u, "o")
	baseFrom := `
FROM attachments a
LEFT JOIN controllers c ON c.id=a.controller_id
LEFT JOIN configurations cfg ON cfg.id=a.configuration_id
LEFT JOIN diagnostic_records d ON d.id=a.diagnostic_record_id
LEFT JOIN sync_sessions s ON s.id=a.sync_session_id
LEFT JOIN controllers ccfg ON ccfg.id=cfg.controller_id
LEFT JOIN controllers cdiag ON cdiag.id=d.controller_id
LEFT JOIN exploitation_objects o ON o.id=coalesce(c.object_id, ccfg.object_id, cdiag.object_id, s.object_id)
LEFT JOIN users u ON u.id=a.uploaded_by_user_id
WHERE a.is_deleted=false AND coalesce(c.status, ccfg.status, cdiag.status, '')<>'archived' AND coalesce(c.is_deleted, ccfg.is_deleted, cdiag.is_deleted, false)=false AND ` + where
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) `+baseFrom, args...)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	args = append(args, limit, offset)
	rows, err := s.queryRows(c.Context(), `
SELECT a.id::text, a.file_name, a.mime_type, a.size_bytes::text, a.description, to_char(a.created_at,'DD.MM.YYYY HH24:MI') AS created_at, coalesce(u.full_name,'') AS uploaded_by,
       coalesce(c.name,'') AS controller_name, coalesce(o.name,'') AS object_name
`+baseFrom+fmt.Sprintf(` ORDER BY a.created_at DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	controllers, _ := s.controllersOptions(c)
	return s.render(c, "attachments/list", "Файлы-вложения", "attachments", fiber.Map{"Rows": rows, "Controllers": controllers, "Pagination": pagination})
}

func (s *Server) attachmentUpload(c *fiber.Ctx) error {
	u := s.mustUser(c)
	controllerID, _ := strconv.ParseInt(c.FormValue("controller_id"), 10, 64)
	if !s.canAccessController(c.Context(), u, controllerID, true) {
		return s.forbidden(c, "Доступ запрещён")
	}
	if !s.isActiveController(c.Context(), controllerID) {
		return s.forbidden(c, "Нельзя загружать данные в архивный, удалённый или свободный ПЛК")
	}
	fh, err := c.FormFile("file")
	if err != nil {
		return err
	}
	saved, err := s.Storage.Save(fh, "attachments")
	if err != nil {
		return c.Status(400).SendString(err.Error())
	}
	var id int64
	err = s.DB.QueryRowContext(c.Context(), `INSERT INTO attachments (controller_id, uploaded_by_user_id, file_name, mime_type, size_bytes, storage_path, checksum, description) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`, controllerID, u.ID, saved.OriginalName, saved.MimeType, saved.SizeBytes, saved.StoragePath, saved.Checksum, c.FormValue("description")).Scan(&id)
	if err != nil {
		_ = s.removeStoredFile(saved.StoragePath)
		return err
	}
	s.audit(c.Context(), u, "upload_file", "attachments", id, "Загружен файл-вложение", fiber.Map{"file": saved.OriginalName})
	return c.Redirect("/attachments")
}

func (s *Server) attachmentDownload(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	row, err := s.oneRow(c.Context(), `
SELECT a.file_name, a.storage_path,
       coalesce(o.id::text,'') AS object_id,
       coalesce(ctrl.id::text,'') AS controller_id
FROM attachments a
LEFT JOIN controllers direct_ctrl ON direct_ctrl.id=a.controller_id
LEFT JOIN configurations cfg ON cfg.id=a.configuration_id
LEFT JOIN controllers cfg_ctrl ON cfg_ctrl.id=cfg.controller_id
LEFT JOIN diagnostic_records d ON d.id=a.diagnostic_record_id
LEFT JOIN controllers diag_ctrl ON diag_ctrl.id=d.controller_id
LEFT JOIN sync_sessions ss ON ss.id=a.sync_session_id
LEFT JOIN controllers ctrl ON ctrl.id=coalesce(direct_ctrl.id, cfg_ctrl.id, diag_ctrl.id)
LEFT JOIN exploitation_objects o ON o.id=coalesce(ctrl.object_id, ctrl.archived_from_object_id, ss.object_id)
WHERE a.id=$1 AND a.is_deleted=false`, id)
	if err != nil {
		return err
	}
	controllerID, _ := strconv.ParseInt(row["controller_id"], 10, 64)
	if controllerID > 0 {
		if !s.canAccessController(c.Context(), u, controllerID, false) {
			return s.forbidden(c, "Доступ запрещён")
		}
	} else {
		objectID, _ := strconv.ParseInt(row["object_id"], 10, 64)
		if objectID > 0 && !s.canAccessObject(c.Context(), u, objectID, false) {
			return s.forbidden(c, "Доступ запрещён")
		}
	}
	if !s.isManagedStoragePath(row["storage_path"]) {
		return s.forbidden(c, "Файл имеет небезопасный путь хранения")
	}
	return c.Download(row["storage_path"], row["file_name"])
}

func (s *Server) controllersOptions(c *fiber.Ctx) ([]Row, error) {
	u := s.mustUser(c)
	where, args := s.accessibleObjectWhere(u, "o")
	return s.queryRows(c.Context(), `
SELECT c.id::text, c.name || ' / ' || concat_ws(' / ', org.name, site.name, stand.name, o.name) AS name
FROM controllers c
JOIN exploitation_objects o ON o.id=c.object_id
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
WHERE c.is_deleted=false AND c.status<>'archived' AND `+where+` ORDER BY name`, args...)
}

func (s *Server) syncSessionsList(c *fiber.Ctx) error {
	u := s.mustUser(c)
	where, args := s.accessibleObjectWhere(u, "o")
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) FROM sync_sessions ss JOIN exploitation_objects o ON o.id=ss.object_id LEFT JOIN sync_clients sc ON sc.id=ss.sync_client_id WHERE `+where, args...)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	args = append(args, limit, offset)
	rows, err := s.queryRows(c.Context(), `
SELECT ss.id::text, to_char(ss.started_at,'DD.MM.YYYY HH24:MI') AS started_at, coalesce(to_char(ss.finished_at,'DD.MM.YYYY HH24:MI'),'') AS finished_at, ss.status, ss.source_ip::text, ss.controllers_count::text, ss.configurations_count::text, ss.diagnostics_count::text, ss.files_count::text, o.name AS object_name, coalesce(sc.name,'ручной импорт') AS client_name
FROM sync_sessions ss JOIN exploitation_objects o ON o.id=ss.object_id LEFT JOIN sync_clients sc ON sc.id=ss.sync_client_id
WHERE `+where+fmt.Sprintf(` ORDER BY ss.started_at DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	return s.render(c, "sync/list", "Сессии синхронизации", "sync", fiber.Map{"Rows": rows, "Pagination": pagination})
}

func (s *Server) syncSessionCard(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	row, err := s.oneRow(c.Context(), `
SELECT ss.id::text, ss.object_id::text, to_char(ss.started_at,'DD.MM.YYYY HH24:MI') AS started_at, coalesce(to_char(ss.finished_at,'DD.MM.YYYY HH24:MI'),'') AS finished_at, ss.status, ss.source_ip::text, ss.controllers_count::text, ss.configurations_count::text, ss.diagnostics_count::text, ss.files_count::text, ss.error_message, ss.raw_summary::text, o.name AS object_name, coalesce(sc.name,'ручной импорт') AS client_name, coalesce(u.full_name,'') AS started_by
FROM sync_sessions ss JOIN exploitation_objects o ON o.id=ss.object_id LEFT JOIN sync_clients sc ON sc.id=ss.sync_client_id LEFT JOIN users u ON u.id=ss.started_by_user_id
WHERE ss.id=$1`, id)
	if err != nil {
		return err
	}
	objectID, _ := strconv.ParseInt(row["object_id"], 10, 64)
	if !s.canAccessObject(c.Context(), u, objectID, false) {
		return s.forbidden(c, "Доступ запрещён")
	}
	configs, _ := s.queryRows(c.Context(), `SELECT id::text, version_label, source, is_current::text, is_verified::text FROM configurations WHERE sync_session_id=$1 ORDER BY id`, id)
	diags, _ := s.queryRows(c.Context(), `SELECT id::text, level, event_type, message FROM diagnostic_records WHERE sync_session_id=$1 ORDER BY id`, id)
	return s.render(c, "sync/card", "Сессия синхронизации", "sync", fiber.Map{"Session": row, "Configs": configs, "Diagnostics": diags})
}

func (s *Server) adminUsers(c *fiber.Ctx) error {
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) FROM users`)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	rows, err := s.queryRows(c.Context(), `
SELECT u.id::text, u.full_name, u.login, u.email, u.status, r.title AS role_title, r.name AS role_name, coalesce(to_char(u.last_login_at,'DD.MM.YYYY HH24:MI'),'') AS last_login_at, to_char(u.created_at,'DD.MM.YYYY HH24:MI') AS created_at
FROM users u JOIN roles r ON r.id=u.role_id ORDER BY u.id LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return err
	}
	return s.render(c, "admin/users", "Пользователи", "admin_users", fiber.Map{"Rows": rows, "Pagination": pagination})
}

func (s *Server) adminUserNew(c *fiber.Ctx) error {
	roles, _ := s.queryRows(c.Context(), `SELECT id::text, title FROM roles ORDER BY id`)
	return s.render(c, "admin/user_form", "Новый пользователь", "admin_users", fiber.Map{"Roles": roles, "Action": "/admin/users", "UserForm": Row{"status": "active"}})
}

func (s *Server) adminUserCreate(c *fiber.Ctx) error {
	u := s.mustUser(c)
	status, statusErr := normalizeUserStatus(c.FormValue("status"))
	if statusErr != nil {
		return s.forbidden(c, statusErr.Error())
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(c.FormValue("password")), bcrypt.DefaultCost)
	var id int64
	err := s.DB.QueryRowContext(c.Context(), `INSERT INTO users (role_id, full_name, login, email, password_hash, status) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, c.FormValue("role_id"), strings.TrimSpace(c.FormValue("full_name")), strings.TrimSpace(c.FormValue("login")), strings.TrimSpace(c.FormValue("email")), string(hash), status).Scan(&id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "create_user", "users", id, "Создан пользователь", nil)
	return c.Redirect("/admin/users")
}

func (s *Server) adminUserEdit(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	row, err := s.oneRow(c.Context(), `SELECT id::text, role_id::text, full_name, login, email, status FROM users WHERE id=$1`, id)
	if err != nil {
		return err
	}
	roles, _ := s.queryRows(c.Context(), `SELECT id::text, title FROM roles ORDER BY id`)
	return s.render(c, "admin/user_form", "Редактирование пользователя", "admin_users", fiber.Map{
		"Roles":    roles,
		"Action":   fmt.Sprintf("/admin/users/%d", id),
		"UserForm": row,
		"IsEdit":   true,
		"BackURL":  "/admin/users",
	})
}

func (s *Server) adminUserUpdate(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	status, statusErr := normalizeUserStatus(c.FormValue("status"))
	if statusErr != nil {
		return s.forbidden(c, statusErr.Error())
	}
	password := strings.TrimSpace(c.FormValue("password"))
	if password != "" {
		hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		_, err = s.DB.ExecContext(c.Context(), `UPDATE users SET role_id=$1, full_name=$2, login=$3, email=$4, password_hash=$5, status=$6 WHERE id=$7`, c.FormValue("role_id"), strings.TrimSpace(c.FormValue("full_name")), strings.TrimSpace(c.FormValue("login")), strings.TrimSpace(c.FormValue("email")), string(hash), status, id)
	} else {
		_, err = s.DB.ExecContext(c.Context(), `UPDATE users SET role_id=$1, full_name=$2, login=$3, email=$4, status=$5 WHERE id=$6`, c.FormValue("role_id"), strings.TrimSpace(c.FormValue("full_name")), strings.TrimSpace(c.FormValue("login")), strings.TrimSpace(c.FormValue("email")), status, id)
	}
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "update_user", "users", id, "Обновлен пользователь", nil)
	return c.Redirect("/admin/users")
}

func (s *Server) adminUserDelete(c *fiber.Ctx) error {
	id, err := parseID(c, "id")
	if err != nil {
		return err
	}
	u := s.mustUser(c)
	if u != nil && u.ID == id {
		return s.forbidden(c, "Нельзя заблокировать текущую учетную запись.")
	}
	_, err = s.DB.ExecContext(c.Context(), `UPDATE users SET status='blocked' WHERE id=$1`, id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "block_user", "users", id, "Пользователь заблокирован", nil)
	return c.Redirect("/admin/users")
}

func (s *Server) adminAccess(c *fiber.Ctx) error {
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) FROM user_object_access`)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	rows, err := s.queryRows(c.Context(), `
SELECT a.id::text, u.full_name AS user_name,
       concat_ws(' / ', gp.name, pp.name, p.name, o.name) AS object_name,
       a.access_level, coalesce(g.full_name,'') AS granted_by,
       to_char(a.granted_at,'DD.MM.YYYY HH24:MI') AS granted_at,
       coalesce(to_char(a.expires_at,'DD.MM.YYYY'),'') AS expires_at
FROM user_object_access a
JOIN users u ON u.id=a.user_id
JOIN exploitation_objects o ON o.id=a.object_id
LEFT JOIN exploitation_objects p ON p.id=o.parent_id
LEFT JOIN exploitation_objects pp ON pp.id=p.parent_id
LEFT JOIN exploitation_objects gp ON gp.id=pp.parent_id
LEFT JOIN users g ON g.id=a.granted_by_user_id
ORDER BY a.id LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return err
	}
	users, _ := s.queryRows(c.Context(), `SELECT id::text, full_name FROM users WHERE status='active' ORDER BY full_name`)
	objects, _ := s.objectOptions(c.Context(), s.mustUser(c))
	return s.render(c, "admin/access", "Области доступа", "admin_access", fiber.Map{"Rows": rows, "Users": users, "Objects": objects, "Pagination": pagination})
}

func (s *Server) adminAccessCreate(c *fiber.Ctx) error {
	u := s.mustUser(c)
	level, levelErr := normalizeAccessLevel(c.FormValue("access_level"))
	if levelErr != nil {
		return s.forbidden(c, levelErr.Error())
	}
	_, err := s.DB.ExecContext(c.Context(), `
INSERT INTO user_object_access (user_id, object_id, access_level, granted_by_user_id, expires_at)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (user_id, object_id) DO UPDATE SET access_level=EXCLUDED.access_level, granted_by_user_id=EXCLUDED.granted_by_user_id, expires_at=EXCLUDED.expires_at, granted_at=now()`,
		c.FormValue("user_id"), c.FormValue("object_id"), level, u.ID, nullIfEmpty(c.FormValue("expires_at")))
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "grant_access", "user_object_access", 0, "Назначена область доступа", fiber.Map{"user_id": c.FormValue("user_id"), "object_id": c.FormValue("object_id")})
	return c.Redirect("/admin/access")
}

func (s *Server) adminSyncClients(c *fiber.Ctx) error {
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) FROM sync_clients`)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 10)
	rows, err := s.queryRows(c.Context(), `
SELECT sc.id::text, sc.name, sc.description, sc.status,
       concat_ws(' / ', org.name, site.name, stand.name, o.name) AS object_name,
       coalesce(u.full_name,'') AS responsible_user, coalesce(to_char(sc.last_used_at,'DD.MM.YYYY HH24:MI'),'') AS last_used_at
FROM sync_clients sc
JOIN exploitation_objects o ON o.id=sc.object_id
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
LEFT JOIN users u ON u.id=sc.responsible_user_id
ORDER BY sc.id LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return err
	}
	users, _ := s.queryRows(c.Context(), `SELECT id::text, full_name FROM users WHERE status='active' ORDER BY full_name`)
	objects, _ := s.cabinetOptions(c.Context(), s.mustUser(c))
	return s.render(c, "admin/sync_clients", "Локальные клиенты", "admin_sync", fiber.Map{"Rows": rows, "Users": users, "Objects": objects, "DemoToken": "demo-token", "Pagination": pagination})
}

func (s *Server) adminSyncClientCreate(c *fiber.Ctx) error {
	u := s.mustUser(c)
	token := strings.TrimSpace(c.FormValue("api_token"))
	if token == "" {
		token = fmt.Sprintf("token-%d", time.Now().UnixNano())
	}
	objectID, _ := strconv.ParseInt(c.FormValue("object_id"), 10, 64)
	if !s.isAvailableCabinetObject(c.Context(), objectID) {
		return s.forbidden(c, "Локальный клиент для импорта ПЛК должен быть привязан к шкафу.")
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(token), bcrypt.DefaultCost)
	var id int64
	err := s.DB.QueryRowContext(c.Context(), `INSERT INTO sync_clients (object_id, name, description, api_token_hash, responsible_user_id, status) VALUES ($1,$2,$3,$4,$5,'active') RETURNING id`, objectID, c.FormValue("name"), c.FormValue("description"), string(hash), nullInt(c.FormValue("responsible_user_id"))).Scan(&id)
	if err != nil {
		return err
	}
	s.audit(c.Context(), u, "create_sync_client", "sync_clients", id, "Зарегистрирован локальный клиент", nil)
	return c.Redirect("/admin/sync-clients")
}

func (s *Server) adminAudit(c *fiber.Ctx) error {
	total, err := s.countRows(c.Context(), `SELECT COUNT(*) FROM audit_events`)
	if err != nil {
		return err
	}
	limit, offset, pagination := s.paginate(c, total, 30)
	rows, err := s.queryRows(c.Context(), `
SELECT a.id::text, a.action, a.entity_type, coalesce(a.entity_id::text,'') AS entity_id, a.comment, to_char(a.created_at,'DD.MM.YYYY HH24:MI') AS created_at, coalesce(u.full_name,'система') AS user_name
FROM audit_events a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return err
	}
	return s.render(c, "admin/audit", "Журнал аудита", "admin_audit", fiber.Map{"Rows": rows, "Pagination": pagination})
}

type syncImportRequest struct {
	ObjectID    int64  `json:"object_id"`
	ClientName  string `json:"client_name"`
	Controllers []struct {
		Name            string `json:"name"`
		IPAddress       string `json:"ip_address"`
		MACAddress      string `json:"mac_address"`
		Model           string `json:"model"`
		SerialNumber    string `json:"serial_number"`
		FirmwareVersion string `json:"firmware_version"`
		Status          string `json:"status"`
	} `json:"controllers"`
	Diagnostics []struct {
		ControllerName string `json:"controller_name"`
		Level          string `json:"level"`
		EventType      string `json:"event_type"`
		Code           string `json:"code"`
		Message        string `json:"message"`
	} `json:"diagnostics"`
}

func (s *Server) apiSyncImport(c *fiber.Ctx) error {
	token := strings.TrimPrefix(c.Get("Authorization"), "Bearer ")
	if token == "" {
		return c.Status(401).JSON(fiber.Map{"error": "Bearer token required"})
	}
	var clientID, objectID, userID int64
	var tokenHash string
	var status string
	rows, err := s.DB.QueryContext(c.Context(), `SELECT id, object_id, coalesce(responsible_user_id,0), api_token_hash, status FROM sync_clients`)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var h string
		var cid, oid, uid int64
		var st string
		if err := rows.Scan(&cid, &oid, &uid, &h, &st); err != nil {
			return err
		}
		if st == "active" && (bcrypt.CompareHashAndPassword([]byte(h), []byte(token)) == nil || subtle.ConstantTimeCompare([]byte(h), []byte("demo-token-hash")) == 1 && token == "demo-token") {
			clientID, objectID, userID, tokenHash, status = cid, oid, uid, h, st
			_ = tokenHash
			_ = status
			found = true
			break
		}
	}
	if !found {
		return c.Status(401).JSON(fiber.Map{"error": "invalid token"})
	}
	var req syncImportRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": err.Error()})
	}
	if req.ObjectID > 0 && req.ObjectID != objectID {
		return c.Status(403).JSON(fiber.Map{"error": "sync client is not allowed for requested object"})
	}
	if len(req.Controllers) > 0 && !s.isAvailableCabinetObject(c.Context(), objectID) {
		return c.Status(400).JSON(fiber.Map{"error": "controllers can be imported only for object with type cabinet"})
	}
	var sessionID int64
	meta, _ := json.Marshal(req)
	err = s.DB.QueryRowContext(c.Context(), `INSERT INTO sync_sessions (sync_client_id, object_id, started_by_user_id, started_at, finished_at, status, source_ip, controllers_count, diagnostics_count, raw_summary) VALUES ($1,$2,$3,now(),now(),'success',$4,$5,$6,$7::jsonb) RETURNING id`, clientID, objectID, nullUser(userID), c.IP(), len(req.Controllers), len(req.Diagnostics), string(meta)).Scan(&sessionID)
	if err != nil {
		return err
	}
	controllerIDs := map[string]int64{}
	for _, ctrl := range req.Controllers {
		status, statusErr := normalizeControllerFormStatus(ctrl.Status)
		if statusErr != nil {
			return c.Status(400).JSON(fiber.Map{"error": statusErr.Error()})
		}
		ctrl.Status = status
		var id int64
		err := s.DB.QueryRowContext(c.Context(), `
UPDATE controllers
SET ip_address=$3,
    mac_address=$4,
    model=$5,
    serial_number=$6,
    firmware_version=$7,
    status=$8,
    updated_at=now()
WHERE object_id=$1
  AND name=$2
  AND is_deleted=false
  AND status<>'archived'
RETURNING id`, objectID, ctrl.Name, nullIfEmpty(ctrl.IPAddress), nullIfEmpty(ctrl.MACAddress), ctrl.Model, ctrl.SerialNumber, ctrl.FirmwareVersion, ctrl.Status).Scan(&id)
		if err == sql.ErrNoRows {
			err = s.DB.QueryRowContext(c.Context(), `
INSERT INTO controllers (object_id, name, ip_address, mac_address, model, serial_number, firmware_version, status, created_by_user_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING id`, objectID, ctrl.Name, nullIfEmpty(ctrl.IPAddress), nullIfEmpty(ctrl.MACAddress), ctrl.Model, ctrl.SerialNumber, ctrl.FirmwareVersion, ctrl.Status, nullUser(userID)).Scan(&id)
		}
		if err != nil {
			return err
		}
		controllerIDs[ctrl.Name] = id
	}
	for _, d := range req.Diagnostics {
		cid := controllerIDs[d.ControllerName]
		if cid == 0 {
			_ = s.DB.QueryRowContext(c.Context(), `SELECT id FROM controllers WHERE object_id=$1 AND name=$2`, objectID, d.ControllerName).Scan(&cid)
		}
		if cid == 0 {
			continue
		}
		if d.Level == "" {
			d.Level = "info"
		}
		_, _ = s.DB.ExecContext(c.Context(), `INSERT INTO diagnostic_records (controller_id, sync_session_id, happened_at, level, event_type, code, message, raw_payload) VALUES ($1,$2,now(),$3,$4,$5,$6,$7::jsonb)`, cid, sessionID, d.Level, d.EventType, d.Code, d.Message, `{}`)
	}
	_, _ = s.DB.ExecContext(c.Context(), `UPDATE sync_clients SET last_used_at=now() WHERE id=$1`, clientID)
	s.audit(c.Context(), &User{ID: userID}, "sync_import", "sync_sessions", sessionID, "Импортирована сессия синхронизации", fiber.Map{"client_id": clientID})
	return c.JSON(fiber.Map{"status": "ok", "sync_session_id": sessionID, "controllers": len(req.Controllers), "diagnostics": len(req.Diagnostics)})
}

func nullUser(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}
