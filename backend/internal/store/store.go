// Package store guarda escaneos y hallazgos en Postgres.
package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"vigia/internal/model"
)

var (
	ErrNotFound     = errors.New("escaneo no encontrado")
	ErrAuthNotFound = errors.New("autorización no encontrada")
	ErrAuthInUse    = errors.New("la autorización tiene escaneos asociados")
)

const schema = `
CREATE TABLE IF NOT EXISTS scans (
  id          TEXT PRIMARY KEY,
  target      TEXT NOT NULL,
  modules     TEXT[] NOT NULL,
  authorized  BOOLEAN NOT NULL,
  options     JSONB NOT NULL DEFAULT '{}',
  status      TEXT NOT NULL,
  error       TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at  TIMESTAMPTZ,
  finished_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS authorizations (
  id           TEXT PRIMARY KEY,
  client       TEXT NOT NULL,
  signer_name  TEXT NOT NULL,
  signer_role  TEXT NOT NULL,
  scope        TEXT NOT NULL,
  valid_from   TIMESTAMPTZ NOT NULL,
  valid_until  TIMESTAMPTZ NOT NULL,
  document_ref TEXT NOT NULL DEFAULT '',
  notes        TEXT NOT NULL DEFAULT '',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE scans ADD COLUMN IF NOT EXISTS authorization_id TEXT REFERENCES authorizations(id);
CREATE TABLE IF NOT EXISTS findings (
  id       BIGSERIAL PRIMARY KEY,
  scan_id  TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  position INT NOT NULL,
  module   TEXT NOT NULL,
  title    TEXT NOT NULL,
  severity TEXT NOT NULL,
  evidence TEXT NOT NULL,
  why      TEXT NOT NULL,
  fix      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_scan_idx ON findings(scan_id);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss      REAL    NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS vector    TEXT    NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS estimated BOOLEAN NOT NULL DEFAULT false;
`

type Store struct{ pool *pgxpool.Pool }

// Open conecta (con reintentos, para esperar a que Postgres arranque) y migra.
func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	var last error
	for i := 0; i < 30; i++ {
		if last = pool.Ping(ctx); last == nil {
			break
		}
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			pool.Close()
			return nil, ctx.Err()
		}
	}
	if last != nil {
		pool.Close()
		return nil, last
	}
	s := &Store{pool: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() { s.pool.Close() }

// migrate usa un advisory lock: la API y el worker arrancan a la vez.
func (s *Store) migrate(ctx context.Context) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(727001)`); err != nil {
		return err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock(727001)`) //nolint:errcheck
	_, err = conn.Exec(ctx, schema)
	return err
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Create inserta un escaneo en estado queued y devuelve su id.
func (s *Store) Create(ctx context.Context, target string, modules []string, authorized bool, opts model.Options, authID *string) (string, error) {
	id := newID()
	o, _ := json.Marshal(opts)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO scans (id, target, modules, authorized, options, status, authorization_id) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, target, modules, authorized, o, model.StatusQueued, authID)
	return id, err
}

const scanCols = `id, target, modules, authorized, options, status, error, created_at, started_at, finished_at, authorization_id`

func scanRow(r pgx.Row) (model.Scan, error) {
	var sc model.Scan
	var opts []byte
	err := r.Scan(&sc.ID, &sc.Target, &sc.Modules, &sc.Authorized, &opts, &sc.Status, &sc.Error, &sc.CreatedAt, &sc.StartedAt, &sc.FinishedAt, &sc.AuthorizationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return sc, ErrNotFound
	}
	if err != nil {
		return sc, err
	}
	_ = json.Unmarshal(opts, &sc.Options)
	sc.Findings = []model.Finding{}
	return sc, nil
}

// Get devuelve un escaneo con sus hallazgos.
func (s *Store) Get(ctx context.Context, id string) (model.Scan, error) {
	sc, err := scanRow(s.pool.QueryRow(ctx, `SELECT `+scanCols+` FROM scans WHERE id=$1`, id))
	if err != nil {
		return sc, err
	}
	if sc.AuthorizationID != nil {
		a, err := s.GetAuthorization(ctx, *sc.AuthorizationID)
		if err != nil {
			return sc, err
		}
		sc.Authorization = &a
	}
	rows, err := s.pool.Query(ctx,
		`SELECT module, title, severity, evidence, why, fix, cvss, vector, estimated FROM findings WHERE scan_id=$1 ORDER BY position`, id)
	if err != nil {
		return sc, err
	}
	defer rows.Close()
	for rows.Next() {
		var f model.Finding
		if err := rows.Scan(&f.Module, &f.Title, &f.Severity, &f.Evidence, &f.Why, &f.Fix, &f.CVSS, &f.Vector, &f.CVSSEstimated); err != nil {
			return sc, err
		}
		sc.Findings = append(sc.Findings, f)
	}
	sc.ComputeCounts()
	return sc, rows.Err()
}

// List devuelve los escaneos más recientes, sin hallazgos pero con conteos.
func (s *Store) List(ctx context.Context, limit int) ([]model.Scan, error) {
	rows, err := s.pool.Query(ctx, `
SELECT `+scanCols+`,
  COALESCE((SELECT jsonb_object_agg(severity, c) FROM (SELECT severity, count(*) c FROM findings WHERE scan_id = scans.id GROUP BY severity) x), '{}')
FROM scans ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Scan{}
	for rows.Next() {
		var sc model.Scan
		var opts, counts []byte
		if err := rows.Scan(&sc.ID, &sc.Target, &sc.Modules, &sc.Authorized, &opts, &sc.Status, &sc.Error, &sc.CreatedAt, &sc.StartedAt, &sc.FinishedAt, &sc.AuthorizationID, &counts); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(opts, &sc.Options)
		sc.Findings = []model.Finding{}
		raw := map[string]int{}
		_ = json.Unmarshal(counts, &raw)
		sc.ComputeCounts()
		for k, v := range raw {
			sc.Counts[k] = v
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// Claim pasa un escaneo de queued a running; false si ya no está en cola.
func (s *Store) Claim(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scans SET status=$2, started_at=now() WHERE id=$1 AND status=$3`, id, model.StatusRunning, model.StatusQueued)
	return tag.RowsAffected() == 1, err
}

// Finish guarda los hallazgos y cierra el escaneo en una sola transacción.
func (s *Store) Finish(ctx context.Context, id string, fs []model.Finding, runErr error) error {
	status, msg := model.StatusDone, ""
	if runErr != nil {
		status, msg = model.StatusFailed, runErr.Error()
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if r1, r2 := fs[i].Severity.Rank(), fs[j].Severity.Rank(); r1 != r2 {
			return r1 > r2
		}
		return fs[i].CVSS > fs[j].CVSS
	})

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	for i, f := range fs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO findings (scan_id, position, module, title, severity, evidence, why, fix, cvss, vector, estimated) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			id, i, f.Module, f.Title, string(f.Severity), f.Evidence, f.Why, f.Fix, f.CVSS, f.Vector, f.CVSSEstimated); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE scans SET status=$2, error=$3, finished_at=now() WHERE id=$1`, id, status, msg); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// FailInterrupted marca como fallidos los escaneos que quedaron en running
// por un cierre abrupto del worker, y devuelve cuántos fueron.
func (s *Store) FailInterrupted(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE scans SET status=$1, error='interrumpido: el worker se detuvo durante el escaneo', finished_at=now() WHERE status=$2`,
		model.StatusFailed, model.StatusRunning)
	return tag.RowsAffected(), err
}

// Queued devuelve los ids en cola, para reencolarlos si Redis se perdió.
func (s *Store) Queued(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM scans WHERE status=$1 ORDER BY created_at`, model.StatusQueued)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) Delete(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM scans WHERE id=$1 AND status <> $2`, id, model.StatusRunning)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

const authCols = `id, client, signer_name, signer_role, scope, valid_from, valid_until, document_ref, notes, created_at`

func scanAuth(r pgx.Row) (model.Authorization, error) {
	var a model.Authorization
	err := r.Scan(&a.ID, &a.Client, &a.SignerName, &a.SignerRole, &a.Scope, &a.ValidFrom, &a.ValidUntil, &a.DocumentRef, &a.Notes, &a.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrAuthNotFound
	}
	a.Status = a.StatusAt(time.Now())
	return a, err
}

// CreateAuthorization guarda una autorización y devuelve su id.
func (s *Store) CreateAuthorization(ctx context.Context, a model.Authorization) (string, error) {
	id := newID()
	_, err := s.pool.Exec(ctx,
		`INSERT INTO authorizations (id, client, signer_name, signer_role, scope, valid_from, valid_until, document_ref, notes)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, a.Client, a.SignerName, a.SignerRole, a.Scope, a.ValidFrom, a.ValidUntil, a.DocumentRef, a.Notes)
	return id, err
}

func (s *Store) GetAuthorization(ctx context.Context, id string) (model.Authorization, error) {
	return scanAuth(s.pool.QueryRow(ctx, `SELECT `+authCols+` FROM authorizations WHERE id=$1`, id))
}

func (s *Store) ListAuthorizations(ctx context.Context) ([]model.Authorization, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+authCols+` FROM authorizations ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Authorization{}
	for rows.Next() {
		a, err := scanAuth(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteAuthorization no borra una autorización que respalda escaneos: son el
// registro de por qué se pudo escanear.
func (s *Store) DeleteAuthorization(ctx context.Context, id string) error {
	var used bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scans WHERE authorization_id=$1)`, id).Scan(&used); err != nil {
		return err
	}
	if used {
		return ErrAuthInUse
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM authorizations WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrAuthNotFound
	}
	return nil
}
