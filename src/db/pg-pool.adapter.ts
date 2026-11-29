import { Pool, type PoolClient, type PoolConfig } from 'pg';
import type { SqlClient, SqlPool, SqlQueryResult } from '../contracts/db02.contract.ts';

/**
 * Postgres pool adapter compatible with Supabase Transaction Pooler (port 6543)
 * and direct Postgres connections.
 *
 * `withTransaction` pins a single PoolClient for BEGIN -> SET LOCAL ROLE ->
 * set_config('app.current_org_id', ..., true) -> queries -> COMMIT/ROLLBACK.
 */
export class PgPoolAdapter implements SqlPool {
  readonly pool: Pool;

  constructor(connectionStringOrConfig: string | PoolConfig) {
    this.pool =
      typeof connectionStringOrConfig === 'string'
        ? new Pool({
            connectionString: connectionStringOrConfig,
            ssl: { rejectUnauthorized: false },
          })
        : new Pool(connectionStringOrConfig);
  }

  async query<TRow extends Record<string, unknown> = Record<string, unknown>>(
    sql: string,
    params: readonly unknown[] = []
  ): Promise<SqlQueryResult<TRow>> {
    const res = await this.pool.query<TRow>(sql, [...params]);
    return { rows: res.rows };
  }

  async withTransaction<T>(fn: (tx: SqlClient) => Promise<T>): Promise<T> {
    const client: PoolClient = await this.pool.connect();
    const tx: SqlClient = {
      async query<TRow extends Record<string, unknown> = Record<string, unknown>>(
        sql: string,
        params: readonly unknown[] = []
      ): Promise<SqlQueryResult<TRow>> {
        const res = await client.query<TRow>(sql, [...params]);
        return { rows: res.rows };
      },
    };

    try {
      await client.query('BEGIN');
      const result = await fn(tx);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
