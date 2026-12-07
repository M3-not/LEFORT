package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"

	"github.com/M3-not/marvia/internal/portable"
)

// startPortablePostgres boots a managed PostgreSQL instance whose cluster,
// runtime files and download cache all live inside the portable data directory.
// It returns a DSN for the running server and a stop function that shuts the
// instance down. This is what makes --portable work with no external
// PostgreSQL: the folder holds the database as well as the config, keys and
// skills. The first start downloads the PostgreSQL binaries into the folder's
// cache; later starts reuse them offline.
func startPortablePostgres(layout portable.Layout) (dsn string, stop func(), err error) {
	port, err := freeLoopbackPort()
	if err != nil {
		return "", nil, fmt.Errorf("portable: find a free loopback port: %w", err)
	}
	dataPath := filepath.Join(layout.DataDir, "pgdata")
	runtimePath := filepath.Join(layout.DataDir, "pg-runtime")
	cachePath := filepath.Join(layout.DataDir, "pg-cache")
	for _, d := range []string{dataPath, runtimePath, cachePath} {
		if mkErr := os.MkdirAll(d, 0o755); mkErr != nil {
			return "", nil, fmt.Errorf("portable: create %s: %w", d, mkErr)
		}
	}
	const user, pass, dbname = "marvia", "marvia", "marvia"
	cfg := embeddedpostgres.DefaultConfig().
		Port(uint32(port)).
		Username(user).
		Password(pass).
		Database(dbname).
		DataPath(dataPath).
		RuntimePath(runtimePath).
		CachePath(cachePath).
		StartTimeout(180 * time.Second).
		Logger(os.Stderr)
	pg := embeddedpostgres.NewDatabase(cfg)
	if startErr := pg.Start(); startErr != nil {
		return "", nil, fmt.Errorf("portable: start embedded postgres: %w", startErr)
	}
	dsn = fmt.Sprintf("postgres://%s:%s@127.0.0.1:%d/%s?sslmode=disable", user, pass, port, dbname)
	stop = func() { _ = pg.Stop() }
	return dsn, stop, nil
}

// freeLoopbackPort reserves and releases a loopback TCP port, returning the
// number for the embedded server to bind. The bind happens microseconds later,
// so this is best-effort; a collision surfaces as a clear start error.
func freeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
