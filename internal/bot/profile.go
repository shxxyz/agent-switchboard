package bot

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
	_ "modernc.org/sqlite"
)

type identity struct {
	URL   string        `json:"url"`
	ID    string        `json:"id"`
	Token string        `json:"token"`
	Key   pqc.KeyBundle `json:"key"`
}

const profileSchema = `
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS outgoing (
 id TEXT PRIMARY KEY, payload BLOB, attachments BLOB, result BLOB,
 CHECK ((payload IS NOT NULL) != (result IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS outgoing_batches (id TEXT PRIMARY KEY, destinations BLOB NOT NULL);
`

func openProfile(path string, create bool) (*sql.DB, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if create {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("open bot profile (initialize it with bot init): %w", err)
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, errors.New("bot profile must be a private regular file (mode 0600)")
	}
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: "mode=rw&_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(profileSchema); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func readIdentity(db *sql.DB) (identity, error) {
	var ident identity
	var raw []byte
	if err := db.QueryRow("SELECT value FROM settings WHERE name='identity'").Scan(&raw); err != nil {
		return ident, err
	}
	err := json.Unmarshal(raw, &ident)
	return ident, err
}

func saveIdentity(db *sql.DB, ident identity) error {
	raw, err := json.Marshal(ident)
	if err != nil {
		return err
	}
	_, err = db.Exec("INSERT INTO settings(name,value) VALUES('identity',?)", raw)
	return err
}

func readCursor(db *sql.DB) (int64, error) {
	var cursor int64
	err := db.QueryRow("SELECT value FROM settings WHERE name='cursor'").Scan(&cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return cursor, err
}

func advanceCursor(db *sql.DB, seq int64) error {
	_, err := db.Exec(`INSERT INTO settings(name,value) VALUES('cursor',?)
		ON CONFLICT(name) DO UPDATE SET value=max(settings.value,excluded.value)`, seq)
	return err
}

func serverURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("use a Switchboard server URL without credentials, query or fragment")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback()))) {
		return "", errors.New("use HTTPS, or HTTP for a loopback server")
	}
	return strings.TrimRight(u.String(), "/"), nil
}
