package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const schema = `
CREATE TABLE IF NOT EXISTS audit_events (
    id            text PRIMARY KEY,
    ts            timestamptz NOT NULL,
    tenant        text NOT NULL,
    key_id        text NOT NULL,
    route         text NOT NULL,
    direction     text NOT NULL,
    model         text NOT NULL DEFAULT '',
    tool          text NOT NULL DEFAULT '',
    action        text NOT NULL,
    reason        text NOT NULL DEFAULT '',
    findings      jsonb NOT NULL DEFAULT '[]',
    inspect_ms    double precision NOT NULL,
    detector_ms   double precision NOT NULL,
    upstream_ms   double precision NOT NULL,
    status        int NOT NULL,
    client_ip     text NOT NULL DEFAULT '',
    request_bytes int NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_tenant_ts ON audit_events (tenant, ts DESC);
CREATE INDEX IF NOT EXISTS audit_events_findings ON audit_events USING gin (findings jsonb_path_ops);

-- Row-level security: the gateway sets app.tenant per transaction, so even a
-- query that forgot its WHERE clause cannot read another tenant's rows.
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'audit_events' AND policyname = 'tenant_isolation') THEN
    CREATE POLICY tenant_isolation ON audit_events
      USING (tenant = current_setting('app.tenant', true))
      WITH CHECK (tenant = current_setting('app.tenant', true));
  END IF;
END $$;
`

type Postgres struct {
	pool *pgxpool.Pool
}

func NewPostgres(ctx context.Context, dsn string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if _, err := pool.Exec(ctx, schema); err != nil {
		pool.Close()
		return nil, fmt.Errorf("audit schema: %w", err)
	}
	return &Postgres{pool: pool}, nil
}

func (p *Postgres) Close() { p.pool.Close() }

// withTenant runs fn in a transaction with app.tenant set for RLS.
func (p *Postgres) withTenant(ctx context.Context, tenant string, fn func(pgx.Tx) error) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant', $1, true)", tenant); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) Write(ctx context.Context, batch []Event) error {
	byTenant := map[string][]Event{}
	for _, e := range batch {
		byTenant[e.Tenant] = append(byTenant[e.Tenant], e)
	}
	for tenant, evs := range byTenant {
		err := p.withTenant(ctx, tenant, func(tx pgx.Tx) error {
			b := &pgx.Batch{}
			for _, e := range evs {
				f, _ := json.Marshal(e.Findings)
				b.Queue(`INSERT INTO audit_events (id, ts, tenant, key_id, route, direction, model, tool, action, reason,
					findings, inspect_ms, detector_ms, upstream_ms, status, client_ip, request_bytes)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) ON CONFLICT (id) DO NOTHING`,
					e.ID, e.Time, e.Tenant, e.KeyID, e.Route, e.Direction, e.Model, e.Tool, e.Action, e.Reason,
					f, e.InspectMS, e.DetectorMS, e.UpstreamMS, e.Status, e.ClientIP, e.RequestBytes)
			}
			return tx.SendBatch(ctx, b).Close()
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *Postgres) List(ctx context.Context, q Query) ([]Event, error) {
	limit := q.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []Event
	err := p.withTenant(ctx, q.Tenant, func(tx pgx.Tx) error {
		sql := `SELECT id, ts, tenant, key_id, route, direction, model, tool, action, reason, findings,
			inspect_ms, detector_ms, upstream_ms, status, client_ip, request_bytes
			FROM audit_events WHERE tenant = $1 AND ts >= $2
			AND ($3 = '' OR action = $3)
			AND ($4 = '' OR findings @> jsonb_build_array(jsonb_build_object('kind', $4::text)))
			ORDER BY ts DESC LIMIT $5`
		rows, err := tx.Query(ctx, sql, q.Tenant, q.Since, q.Action, q.Kind, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Event
			var f []byte
			if err := rows.Scan(&e.ID, &e.Time, &e.Tenant, &e.KeyID, &e.Route, &e.Direction, &e.Model, &e.Tool,
				&e.Action, &e.Reason, &f, &e.InspectMS, &e.DetectorMS, &e.UpstreamMS, &e.Status, &e.ClientIP,
				&e.RequestBytes); err != nil {
				return err
			}
			if err := json.Unmarshal(f, &e.Findings); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// Stats loads the window's events and aggregates in Go. The window is capped
// at 50k rows; beyond that the dashboard would need pre-aggregated rollups
// (see docs/limitations.md).
func (p *Postgres) Stats(ctx context.Context, tenant string, since time.Time, bucket time.Duration) (Stats, error) {
	evs, err := p.listAll(ctx, tenant, since, 50_000)
	if err != nil {
		return Stats{}, err
	}
	return Aggregate(evs, since, bucket), nil
}

func (p *Postgres) listAll(ctx context.Context, tenant string, since time.Time, max int) ([]Event, error) {
	var out []Event
	err := p.withTenant(ctx, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT ts, route, tool, action, findings, inspect_ms FROM audit_events
			WHERE tenant = $1 AND ts >= $2 ORDER BY ts DESC LIMIT $3`, tenant, since, max)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e := Event{Tenant: tenant}
			var f []byte
			if err := rows.Scan(&e.Time, &e.Route, &e.Tool, &e.Action, &f, &e.InspectMS); err != nil {
				return err
			}
			_ = json.Unmarshal(f, &e.Findings)
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

type pgxTx = pgx.Tx
