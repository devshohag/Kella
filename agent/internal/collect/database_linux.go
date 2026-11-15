package collect

import (
	"context"
	"database/sql"
	"os"
	"strconv"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/devshohag/kella/agent/internal/config"
)

// DatabaseSource reads server status using only fixed read-only statements.
type DatabaseSource struct {
	settings config.Database
	db       *sql.DB
}

func OpenDatabase(settings config.Database) *DatabaseSource {
	source := &DatabaseSource{settings: settings}
	if dsn := os.Getenv(settings.DSNEnv); dsn != "" {
		driver := "pgx"
		if settings.Engine == "mysql" {
			driver = "mysql"
		}
		if db, err := sql.Open(driver, dsn); err == nil {
			db.SetMaxOpenConns(1)
			db.SetMaxIdleConns(1)
			source.db = db
		}
	}
	return source
}

func (s *DatabaseSource) Close() {
	if s.db != nil {
		_ = s.db.Close()
	}
}

// Snapshot returns the selected metrics and an optional MySQL authentication failure counter.
func (s *DatabaseSource) Snapshot(ctx context.Context) (map[string]string, *uint64) {
	attrs := map[string]string{"database": s.settings.Name, "engine": s.settings.Engine,
		"status": "needs-configuration", "authSource": "unsupported"}
	if s.settings.AuthLog != "" {
		attrs["authSource"] = "log-unavailable"
		if info, err := os.Stat(s.settings.AuthLog); err == nil && info.Mode().IsRegular() {
			if f, err := os.Open(s.settings.AuthLog); err == nil {
				f.Close()
				attrs["authSource"] = "postgresql-log"
			}
		}
	}
	if s.db == nil {
		return attrs, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	attrs["status"] = "unreachable"
	if err := s.db.PingContext(ctx); err != nil {
		return attrs, nil
	}
	attrs["status"] = "limited"
	var bind, transport string
	var connections int64
	if s.settings.Engine == "postgresql" {
		err := s.db.QueryRowContext(ctx, `SELECT current_setting('listen_addresses'), current_setting('ssl'),
            numbackends FROM pg_stat_database WHERE datname = current_database()`).Scan(&bind, &transport, &connections)
		if err == nil {
			attrs["status"], attrs["exposure"], attrs["tls"], attrs["connections"] = "available", exposure(bind), "off", strconv.FormatInt(connections, 10)
			if transport == "on" {
				attrs["tls"] = "available"
			}
		}
		return attrs, nil
	}
	var tlsRequired, hostCacheSize int64
	if err := s.db.QueryRowContext(ctx, `SELECT @@GLOBAL.bind_address, @@GLOBAL.require_secure_transport, @@GLOBAL.host_cache_size`).
		Scan(&bind, &tlsRequired, &hostCacheSize); err == nil {
		attrs["status"], attrs["exposure"], attrs["tls"] = "available", exposure(bind), "optional"
		if tlsRequired != 0 {
			attrs["tls"] = "required"
		}
		var key string
		if err := s.db.QueryRowContext(ctx, `SHOW GLOBAL STATUS LIKE 'Threads_connected'`).Scan(&key, &connections); err == nil {
			attrs["connections"] = strconv.FormatInt(connections, 10)
		}
		if hostCacheSize > 0 {
			var count uint64
			if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(COUNT_AUTHENTICATION_ERRORS), 0) FROM performance_schema.host_cache`).Scan(&count); err == nil {
				attrs["authSource"] = "mysql-host-cache"
				return attrs, &count
			}
			attrs["authSource"] = "permission-or-cache-unavailable"
		}
	}
	return attrs, nil
}

func exposure(bind string) string {
	if strings.TrimSpace(bind) == "" {
		return "socket-only"
	}
	for _, address := range strings.Split(bind, ",") {
		switch strings.TrimSpace(address) {
		case "*", "0.0.0.0", "::":
			return "all-interfaces"
		}
	}
	return "specific-interfaces"
}
