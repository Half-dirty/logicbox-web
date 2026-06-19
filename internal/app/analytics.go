package app

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
)

func (s *Server) analyticsDashboard(c *fiber.Ctx) error {
	u := s.mustUser(c)
	days := atoiDefault(c.Query("days"))
	if days <= 0 {
		days = 30
	}
	if days > 365 {
		days = 365
	}
	since := time.Now().AddDate(0, 0, -days)

	stats, err := s.analyticsStats(c.Context(), u, since)
	if err != nil {
		return err
	}
	diagnosticsByLevel, err := s.analyticsDiagnosticsByLevel(c.Context(), u, since)
	if err != nil {
		return err
	}
	diagnosticsByObject, err := s.analyticsDiagnosticsByObject(c.Context(), u, since)
	if err != nil {
		return err
	}
	controllersByStatus, err := s.analyticsControllersByStatus(c.Context(), u)
	if err != nil {
		return err
	}
	configCoverage, err := s.analyticsConfigurationCoverage(c.Context(), u)
	if err != nil {
		return err
	}
	syncByStatus, err := s.analyticsSyncByStatus(c.Context(), u, since)
	if err != nil {
		return err
	}
	staleControllers, err := s.analyticsStaleControllers(c.Context(), u, since)
	if err != nil {
		return err
	}
	storageBySource, err := s.analyticsStorageBySource(c.Context(), u)
	if err != nil {
		return err
	}
	activityByDay, err := s.analyticsActivityByDay(c.Context(), u, since)
	if err != nil {
		return err
	}

	return s.render(c, "analytics/index", "Аналитика", "analytics", fiber.Map{
		"Days":                strconv.Itoa(days),
		"Stats":               stats,
		"DiagnosticsByLevel":  diagnosticsByLevel,
		"DiagnosticsByObject": diagnosticsByObject,
		"ControllersByStatus": controllersByStatus,
		"ConfigCoverage":      configCoverage,
		"SyncByStatus":        syncByStatus,
		"StaleControllers":    staleControllers,
		"StorageBySource":     storageBySource,
		"ActivityByDay":       activityByDay,
	})
}

func (s *Server) analyticsStats(ctx context.Context, u *User, since time.Time) (Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	sinceArg := len(args) + 1
	args = append(args, since)
	return s.oneRow(ctx, fmt.Sprintf(`
SELECT
  (SELECT COUNT(*)::text FROM exploitation_objects o WHERE %s) AS objects_count,
  (SELECT COUNT(*)::text FROM controllers c JOIN exploitation_objects o ON o.id=c.object_id WHERE c.is_deleted=false AND c.status<>'archived' AND %s) AS controllers_count,
  (SELECT COUNT(*)::text FROM configurations cfg JOIN controllers c ON c.id=cfg.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND %s) AS configs_count,
  (SELECT COUNT(*)::text FROM configurations cfg JOIN controllers c ON c.id=cfg.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND %s AND cfg.is_current=true) AS current_configs_count,
  (SELECT COUNT(*)::text FROM configurations cfg JOIN controllers c ON c.id=cfg.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND %s AND cfg.is_verified=true) AS verified_configs_count,
  (SELECT COUNT(*)::text FROM configurations cfg JOIN controllers c ON c.id=cfg.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE cfg.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND %s AND cfg.is_verified=false) AS unverified_configs_count,
  (SELECT COUNT(*)::text FROM diagnostic_records d JOIN controllers c ON c.id=d.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE d.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND %s AND d.happened_at >= $%d) AS diagnostics_period_count,
  (SELECT COUNT(*)::text FROM diagnostic_records d JOIN controllers c ON c.id=d.controller_id JOIN exploitation_objects o ON o.id=c.object_id WHERE d.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND %s AND d.happened_at >= $%d AND lower(d.level) IN ('error','critical','авария','ошибка')) AS diagnostics_problem_count,
  (SELECT COUNT(*)::text FROM controllers c JOIN exploitation_objects o ON o.id=c.object_id WHERE c.is_deleted=false AND c.status<>'archived' AND %s AND NOT EXISTS (SELECT 1 FROM configurations cfg WHERE cfg.controller_id=c.id AND cfg.is_current=true AND cfg.is_deleted=false)) AS controllers_without_current_config,
  (SELECT pg_size_pretty(coalesce(SUM(a.size_bytes),0)::bigint)
     FROM attachments a
     LEFT JOIN controllers ctrl ON ctrl.id=a.controller_id
     LEFT JOIN configurations cfg ON cfg.id=a.configuration_id
     LEFT JOIN diagnostic_records dr ON dr.id=a.diagnostic_record_id
     LEFT JOIN sync_sessions ss ON ss.id=a.sync_session_id
     LEFT JOIN controllers cfg_ctrl ON cfg_ctrl.id=cfg.controller_id
     LEFT JOIN controllers diag_ctrl ON diag_ctrl.id=dr.controller_id
     LEFT JOIN exploitation_objects o ON o.id=coalesce(ctrl.object_id, cfg_ctrl.object_id, diag_ctrl.object_id, ss.object_id)
     WHERE a.is_deleted=false AND coalesce(ctrl.status, cfg_ctrl.status, diag_ctrl.status, '')<>'archived' AND coalesce(ctrl.is_deleted, cfg_ctrl.is_deleted, diag_ctrl.is_deleted, false)=false AND %s) AS storage_size
`, where, where, where, where, where, where, where, sinceArg, where, sinceArg, where, where), args...)
}

func (s *Server) analyticsDiagnosticsByLevel(ctx context.Context, u *User, since time.Time) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	args = append(args, since)
	return s.queryRows(ctx, fmt.Sprintf(`
WITH grouped AS (
  SELECT coalesce(nullif(lower(d.level),''),'info') AS level, COUNT(*) AS cnt
  FROM diagnostic_records d
  JOIN controllers c ON c.id=d.controller_id
  JOIN exploitation_objects o ON o.id=c.object_id
  WHERE d.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND %s AND d.happened_at >= $%d
  GROUP BY coalesce(nullif(lower(d.level),''),'info')
)
SELECT level,
       cnt::text AS count,
       CASE WHEN SUM(cnt) OVER () > 0 THEN round(cnt * 100.0 / SUM(cnt) OVER ())::int::text ELSE '0' END AS percent
FROM grouped
ORDER BY cnt DESC, level`, where, len(args)), args...)
}

func (s *Server) analyticsDiagnosticsByObject(ctx context.Context, u *User, since time.Time) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	args = append(args, since)
	return s.queryRows(ctx, fmt.Sprintf(`
SELECT o.id::text,
       coalesce(NULLIF(concat_ws(' / ', org.name, site.name, stand.name, o.name),''), o.name) AS object_path,
       COUNT(d.id)::text AS diagnostics_count,
       COUNT(*) FILTER (WHERE lower(d.level) IN ('error','critical','авария','ошибка'))::text AS problem_count,
       coalesce(to_char(MAX(d.happened_at),'DD.MM.YYYY HH24:MI'),'') AS last_event_at
FROM diagnostic_records d
JOIN controllers c ON c.id=d.controller_id
JOIN exploitation_objects o ON o.id=c.object_id
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
WHERE d.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND %s AND d.happened_at >= $%d
GROUP BY o.id, object_path
ORDER BY COUNT(*) FILTER (WHERE lower(d.level) IN ('error','critical','авария','ошибка')) DESC, COUNT(d.id) DESC, object_path
LIMIT 10`, where, len(args)), args...)
}

func (s *Server) analyticsControllersByStatus(ctx context.Context, u *User) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	return s.queryRows(ctx, fmt.Sprintf(`
WITH grouped AS (
  SELECT coalesce(nullif(lower(c.status),''),'unknown') AS status, COUNT(*) AS cnt
  FROM controllers c
  JOIN exploitation_objects o ON o.id=c.object_id
  WHERE c.is_deleted=false AND c.status<>'archived' AND %s
  GROUP BY coalesce(nullif(lower(c.status),''),'unknown')
)
SELECT status,
       cnt::text AS count,
       CASE WHEN SUM(cnt) OVER () > 0 THEN round(cnt * 100.0 / SUM(cnt) OVER ())::int::text ELSE '0' END AS percent
FROM grouped
ORDER BY cnt DESC, status`, where), args...)
}

func (s *Server) analyticsConfigurationCoverage(ctx context.Context, u *User) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	return s.queryRows(ctx, fmt.Sprintf(`
SELECT o.id::text,
       coalesce(NULLIF(concat_ws(' / ', org.name, site.name, stand.name, o.name),''), o.name) AS object_path,
       COUNT(DISTINCT c.id)::text AS controllers_count,
       COUNT(DISTINCT c.id) FILTER (WHERE cur.id IS NOT NULL)::text AS with_current_config,
       COUNT(DISTINCT c.id) FILTER (WHERE ver.id IS NOT NULL)::text AS with_verified_config,
       CASE WHEN COUNT(DISTINCT c.id) > 0 THEN round(COUNT(DISTINCT c.id) FILTER (WHERE cur.id IS NOT NULL) * 100.0 / COUNT(DISTINCT c.id))::int::text ELSE '0' END AS current_percent,
       CASE WHEN COUNT(DISTINCT c.id) > 0 THEN round(COUNT(DISTINCT c.id) FILTER (WHERE ver.id IS NOT NULL) * 100.0 / COUNT(DISTINCT c.id))::int::text ELSE '0' END AS verified_percent
FROM controllers c
JOIN exploitation_objects o ON o.id=c.object_id
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
LEFT JOIN configurations cur ON cur.controller_id=c.id AND cur.is_current=true AND cur.is_deleted=false
LEFT JOIN configurations ver ON ver.controller_id=c.id AND ver.is_verified=true AND ver.is_deleted=false
WHERE c.is_deleted=false AND c.status<>'archived' AND %s
GROUP BY o.id, object_path
ORDER BY COUNT(DISTINCT c.id) DESC, object_path
LIMIT 10`, where), args...)
}

func (s *Server) analyticsSyncByStatus(ctx context.Context, u *User, since time.Time) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	args = append(args, since)
	return s.queryRows(ctx, fmt.Sprintf(`
WITH grouped AS (
  SELECT coalesce(nullif(lower(ss.status),''),'unknown') AS status, COUNT(*) AS cnt, MAX(ss.started_at) AS last_started_at
  FROM sync_sessions ss
  JOIN exploitation_objects o ON o.id=ss.object_id
  WHERE %s AND ss.started_at >= $%d
  GROUP BY coalesce(nullif(lower(ss.status),''),'unknown')
)
SELECT status,
       cnt::text AS count,
       CASE WHEN SUM(cnt) OVER () > 0 THEN round(cnt * 100.0 / SUM(cnt) OVER ())::int::text ELSE '0' END AS percent,
       coalesce(to_char(last_started_at,'DD.MM.YYYY HH24:MI'),'') AS last_started_at
FROM grouped
ORDER BY cnt DESC, status`, where, len(args)), args...)
}

func (s *Server) analyticsStaleControllers(ctx context.Context, u *User, since time.Time) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	args = append(args, since)
	return s.queryRows(ctx, fmt.Sprintf(`
SELECT c.id::text,
       c.name AS controller_name,
       coalesce(NULLIF(concat_ws(' / ', org.name, site.name, stand.name, o.name),''), o.name) AS object_path,
       c.status,
       CASE WHEN COUNT(cur.id) > 0 THEN 'Да' ELSE 'Нет' END AS has_current_config,
       coalesce(to_char(MAX(cfg.captured_at),'DD.MM.YYYY HH24:MI'),'') AS last_config_at,
       coalesce(to_char(MAX(d.happened_at),'DD.MM.YYYY HH24:MI'),'') AS last_diagnostic_at,
       trim(both '; ' from concat(
         CASE WHEN COUNT(cur.id)=0 THEN 'нет текущей конфигурации; ' ELSE '' END,
         CASE WHEN MAX(cfg.captured_at) IS NULL THEN 'нет загруженных конфигураций; ' WHEN MAX(cfg.captured_at) < $%d THEN 'нет свежей конфигурации; ' ELSE '' END,
         CASE WHEN MAX(d.happened_at) IS NULL THEN 'нет диагностики; ' WHEN MAX(d.happened_at) < $%d THEN 'нет свежей диагностики; ' ELSE '' END
       )) AS reason
FROM controllers c
JOIN exploitation_objects o ON o.id=c.object_id
LEFT JOIN exploitation_objects stand ON stand.id=o.parent_id
LEFT JOIN exploitation_objects site ON site.id=stand.parent_id
LEFT JOIN exploitation_objects org ON org.id=site.parent_id
LEFT JOIN configurations cfg ON cfg.controller_id=c.id AND cfg.is_deleted=false
LEFT JOIN configurations cur ON cur.controller_id=c.id AND cur.is_current=true AND cur.is_deleted=false
LEFT JOIN diagnostic_records d ON d.controller_id=c.id AND d.is_deleted=false
WHERE c.is_deleted=false AND c.status<>'archived' AND %s
GROUP BY c.id, c.name, c.status, object_path
HAVING COUNT(cur.id)=0 OR MAX(cfg.captured_at) IS NULL OR MAX(cfg.captured_at) < $%d OR MAX(d.happened_at) IS NULL OR MAX(d.happened_at) < $%d
ORDER BY COUNT(cur.id), MAX(cfg.captured_at) NULLS FIRST, MAX(d.happened_at) NULLS FIRST, c.name
LIMIT 10`, len(args), len(args), where, len(args), len(args)), args...)
}

func (s *Server) analyticsStorageBySource(ctx context.Context, u *User) ([]Row, error) {
	where, args := s.accessibleObjectWhere(u, "o")
	return s.queryRows(ctx, fmt.Sprintf(`
WITH scoped AS (
  SELECT a.id,
         a.size_bytes,
         CASE
           WHEN a.configuration_id IS NOT NULL THEN 'Конфигурации'
           WHEN a.diagnostic_record_id IS NOT NULL THEN 'Диагностика'
           WHEN a.sync_session_id IS NOT NULL THEN 'Синхронизация'
           WHEN a.controller_id IS NOT NULL THEN 'ПЛК'
           ELSE 'Прочее'
         END AS source_title
  FROM attachments a
  LEFT JOIN controllers ctrl ON ctrl.id=a.controller_id
  LEFT JOIN configurations cfg ON cfg.id=a.configuration_id
  LEFT JOIN diagnostic_records dr ON dr.id=a.diagnostic_record_id
  LEFT JOIN sync_sessions ss ON ss.id=a.sync_session_id
  LEFT JOIN controllers cfg_ctrl ON cfg_ctrl.id=cfg.controller_id
  LEFT JOIN controllers diag_ctrl ON diag_ctrl.id=dr.controller_id
  LEFT JOIN exploitation_objects o ON o.id=coalesce(ctrl.object_id, cfg_ctrl.object_id, diag_ctrl.object_id, ss.object_id)
  WHERE a.is_deleted=false AND coalesce(ctrl.status, cfg_ctrl.status, diag_ctrl.status, '')<>'archived' AND coalesce(ctrl.is_deleted, cfg_ctrl.is_deleted, diag_ctrl.is_deleted, false)=false AND %s
), grouped AS (
  SELECT source_title, COUNT(*) AS files_count, coalesce(SUM(size_bytes),0) AS total_bytes
  FROM scoped
  GROUP BY source_title
)
SELECT source_title,
       files_count::text AS files_count,
       pg_size_pretty(total_bytes::bigint) AS total_size,
       CASE WHEN SUM(total_bytes) OVER () > 0 THEN round(total_bytes * 100.0 / SUM(total_bytes) OVER ())::int::text ELSE '0' END AS percent
FROM grouped
ORDER BY total_bytes DESC, source_title`, where), args...)
}

func (s *Server) analyticsActivityByDay(ctx context.Context, u *User, since time.Time) ([]Row, error) {
	whereDiag, argsDiag := s.accessibleObjectWhere(u, "o")
	whereSync, argsSync := s.accessibleObjectWhere(u, "o")
	// Both filters use the same placeholders when the user is not administrator.
	// The unioned query therefore receives the access arguments once, followed by the date boundary.
	args := append([]any{}, argsDiag...)
	_ = argsSync
	args = append(args, since)
	sinceArg := len(args)
	return s.queryRows(ctx, fmt.Sprintf(`
WITH days AS (
  SELECT generate_series(date_trunc('day', $%d::timestamptz), date_trunc('day', now()), '1 day') AS day
), diagnostics AS (
  SELECT date_trunc('day', d.happened_at) AS day, COUNT(*) AS cnt
  FROM diagnostic_records d
  JOIN controllers c ON c.id=d.controller_id
  JOIN exploitation_objects o ON o.id=c.object_id
  WHERE d.is_deleted=false AND c.is_deleted=false AND c.status<>'archived' AND %s AND d.happened_at >= $%d
  GROUP BY date_trunc('day', d.happened_at)
), syncs AS (
  SELECT date_trunc('day', ss.started_at) AS day, COUNT(*) AS cnt
  FROM sync_sessions ss
  JOIN exploitation_objects o ON o.id=ss.object_id
  WHERE %s AND ss.started_at >= $%d
  GROUP BY date_trunc('day', ss.started_at)
), merged AS (
  SELECT to_char(days.day,'DD.MM') AS day_label,
         coalesce(diagnostics.cnt,0) AS diagnostics_count,
         coalesce(syncs.cnt,0) AS sync_count,
         greatest(coalesce(diagnostics.cnt,0), coalesce(syncs.cnt,0)) AS max_count
  FROM days
  LEFT JOIN diagnostics ON diagnostics.day=days.day
  LEFT JOIN syncs ON syncs.day=days.day
)
SELECT day_label,
       diagnostics_count::text,
       sync_count::text,
       CASE WHEN max(max_count) OVER () > 0 THEN round(diagnostics_count * 100.0 / max(max_count) OVER ())::int::text ELSE '0' END AS diagnostics_percent,
       CASE WHEN max(max_count) OVER () > 0 THEN round(sync_count * 100.0 / max(max_count) OVER ())::int::text ELSE '0' END AS sync_percent
FROM merged
ORDER BY to_date(day_label || '.' || extract(year from now())::int, 'DD.MM.YYYY')`, sinceArg, whereDiag, sinceArg, whereSync, sinceArg), args...)
}

func analyticsLevelBadge(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "critical", "error", "авария", "ошибка":
		return "err"
	case "warning", "warn", "предупреждение":
		return "warn"
	case "info", "ok":
		return "info"
	default:
		return "info"
	}
}

var _ = analyticsLevelBadge
