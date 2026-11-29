import assert from 'node:assert/strict';
import test from 'node:test';
import { Pool, type PoolClient } from 'pg';

import {
  AuthError,
  type SqlClient,
  type SqlPool,
  type SqlQueryResult,
  type VerifiedWorkOSClaims,
  type WorkOSTokenVerifier,
} from '../src/contracts/db02.contract.ts';
import { PgIdentityRepository } from '../src/repositories/pg-identity.repository.ts';
import { DefaultWorkOSAuthService } from '../src/services/workos-auth.service.ts';
import {
  SEEDED_PERMISSION_CODES,
  SEEDED_ROLE_IDS,
  type OrganizationId,
  type WorkspaceId,
} from '../src/types/schema.ts';

const DATABASE_URL = process.env.DATABASE_URL;
const ALPHA_ORG_ID = '99999991-1111-1111-1111-111111111111' as OrganizationId;
const BETA_ORG_ID = '99999992-2222-2222-2222-222222222222' as OrganizationId;
const ALPHA_WS_ID = '88888881-1111-1111-1111-111111111111' as WorkspaceId;
const BETA_WS_ID = '88888882-2222-2222-2222-222222222222' as WorkspaceId;

/**
 * Wraps a single PoolClient inside an uncommitted outer transaction using SAVEPOINTs,
 * so live integration assertions run against real DB-01 tables & RLS policies and roll back cleanly.
 */
class RolledBackClientPool implements SqlPool {
  private readonly client: PoolClient;
  private spCounter = 0;

  constructor(client: PoolClient) {
    this.client = client;
  }

  async query<TRow extends Record<string, unknown> = Record<string, unknown>>(
    sql: string,
    params: readonly unknown[] = []
  ): Promise<SqlQueryResult<TRow>> {
    const res = await this.client.query<TRow>(sql, [...params]);
    return { rows: res.rows };
  }

  async withTransaction<T>(fn: (tx: SqlClient) => Promise<T>): Promise<T> {
    const sp = `sp_db02_${++this.spCounter}`;
    await this.client.query(`SAVEPOINT ${sp}`);
    try {
      const result = await fn(this);
      await this.client.query(`RELEASE SAVEPOINT ${sp}`);
      return result;
    } catch (err) {
      await this.client.query(`ROLLBACK TO SAVEPOINT ${sp}`);
      throw err;
    }
  }
}

test(
  'live DB-01 integration: WorkOS mapping, cross-tenant denial, RBAC, and RLS isolation (rolled back)',
  { skip: !DATABASE_URL ? 'Set DATABASE_URL to run live Supabase integration tests.' : false },
  async () => {
    const pool = new Pool({
      connectionString: DATABASE_URL,
      ssl: { rejectUnauthorized: false },
    });
    const client = await pool.connect();

    try {
      await client.query('BEGIN');
      const txPool = new RolledBackClientPool(client);
      const repo = new PgIdentityRepository(txPool);

      const verifier: WorkOSTokenVerifier = {
        async verifySessionOrToken(token: string): Promise<VerifiedWorkOSClaims> {
          if (token === 'alpha-member') {
            return {
              workosUserId: 'user_test_db02_alpha',
              workosOrgId: 'org_workos_alpha',
              workosSessionId: 'sess_test_1',
              email: 'db02-test@alpha-corp.example',
              emailVerified: true,
              firstName: 'Tejesh',
              lastName: 'Test',
            };
          }
          throw new Error('invalid token');
        },
      };

      const authService = new DefaultWorkOSAuthService(verifier, repo, txPool);

      // Seed temporary user + memberships inside the uncommitted transaction.
      const user = await repo.upsertUserFromWorkOS({
        workosUserId: 'user_test_db02_alpha',
        workosOrgId: 'org_workos_alpha',
        workosSessionId: 'sess_test_1',
        email: 'db02-test@alpha-corp.example',
        emailVerified: true,
        firstName: 'Tejesh',
        lastName: 'Test',
      });

      await client.query(
        `INSERT INTO public.organization_members (organization_id, user_id, role_id, status)
         VALUES ($1, $2, $3, 'active')`,
        [ALPHA_ORG_ID, user.id, SEEDED_ROLE_IDS.member]
      );
      await client.query(
        `INSERT INTO public.workspace_members (workspace_id, organization_id, user_id, role_id)
         VALUES ($1, $2, $3, $4)`,
        [ALPHA_WS_ID, ALPHA_ORG_ID, user.id, SEEDED_ROLE_IDS.member]
      );

      // 1. Verified identity maps to internal user & Alpha Corp
      const ctx = await authService.authenticate('alpha-member');
      assert.equal(ctx.user.id, user.id);
      assert.equal(ctx.organization.id, ALPHA_ORG_ID);
      assert.equal(ctx.permissions.has(SEEDED_PERMISSION_CODES.CRM_READ), true);

      // 2. Cross-tenant org switch is denied
      await assert.rejects(
        () => authService.authenticate('alpha-member', { requestedOrganizationId: BETA_ORG_ID }),
        (err: unknown) => err instanceof AuthError && err.code === 'ORG_MEMBERSHIP_DENIED'
      );

      // 3. Cross-tenant workspace access (Alpha caller -> Beta workspace) is denied
      await assert.rejects(
        () => authService.authorizeWorkspace(ctx, BETA_WS_ID),
        (err: unknown) => err instanceof AuthError && err.code === 'WORKSPACE_TENANT_MISMATCH'
      );

      // 4. Member lacks crm:connect permission
      await assert.rejects(
        () =>
          authService.authorizeWorkspace(ctx, ALPHA_WS_ID, {
            requiredPermission: SEEDED_PERMISSION_CODES.CRM_CONNECT,
          }),
        (err: unknown) => err instanceof AuthError && err.code === 'PERMISSION_DENIED'
      );

      // 5. Authorized workspace + withAuthenticatedDb enforces live Postgres RLS
      const wsCtx = await authService.authorizeWorkspace(ctx, ALPHA_WS_ID, {
        requiredPermission: SEEDED_PERMISSION_CODES.CRM_READ,
      });

      const visibleWorkspaces = await authService.withAuthenticatedDb(wsCtx, async (tx) => {
        const res = await tx.query<{ id: string; slug: string }>(
          'SELECT id, slug FROM public.workspaces ORDER BY slug'
        );
        return res.rows;
      });
      assert.deepEqual(visibleWorkspaces, [{ id: ALPHA_WS_ID, slug: 'alpha-sales' }]);

      // 6. Audit denial events were persisted inside the transaction
      const auditCount = await client.query<{ cnt: string }>(
        'SELECT count(*)::text AS cnt FROM public.audit_logs WHERE organization_id = $1',
        [ALPHA_ORG_ID]
      );
      assert.equal(Number(auditCount.rows[0].cnt) >= 2, true);
    } finally {
      await client.query('ROLLBACK');
      client.release();
      await pool.end();
    }
  }
);
