import assert from 'node:assert/strict';
import test from 'node:test';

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
  type OrganizationRow,
  type UserId,
  type UserRow,
  type WorkspaceId,
  type WorkspaceRow,
} from '../src/types/schema.ts';

const ALPHA_ORG_ID = '99999991-1111-1111-1111-111111111111' as OrganizationId;
const BETA_ORG_ID = '99999992-2222-2222-2222-222222222222' as OrganizationId;
const ALPHA_WS_ID = '88888881-1111-1111-1111-111111111111' as WorkspaceId;
const BETA_WS_ID = '88888882-2222-2222-2222-222222222222' as WorkspaceId;
const USER_1_ID = '11111111-aaaa-aaaa-aaaa-111111111111' as UserId;

class InMemorySqlHarness implements SqlPool {
  readonly executedTxStatements: Array<{ sql: string; params: readonly unknown[] }> = [];
  readonly auditLogs: Array<readonly unknown[]> = [];
  userActive = true;
  orgMemberStatus = 'active';
  orgRoleId = SEEDED_ROLE_IDS.member;
  hasOrgMembership = true;
  hasWorkspaceMembership = true;
  workspaceRoleId = SEEDED_ROLE_IDS.member;

  async query<TRow extends Record<string, unknown> = Record<string, unknown>>(
    sql: string,
    params: readonly unknown[] = []
  ): Promise<SqlQueryResult<TRow>> {
    if (sql.includes('INSERT INTO public.users')) {
      const user: UserRow = {
        id: USER_1_ID,
        workos_user_id: String(params[0]),
        email: String(params[1]),
        first_name: (params[2] as string | null) ?? null,
        last_name: (params[3] as string | null) ?? null,
        avatar_url: (params[4] as string | null) ?? null,
        is_active: this.userActive,
        created_at: '2026-11-29T00:00:00Z',
        updated_at: '2026-11-29T00:00:00Z',
      };
      return { rows: [user as unknown as TRow] };
    }

    if (sql.includes('FROM public.organizations')) {
      const workosOrgId = params[0];
      const orgs: Record<string, OrganizationRow> = {
        org_workos_alpha: {
          id: ALPHA_ORG_ID,
          workos_org_id: 'org_workos_alpha',
          name: 'Alpha Corp',
          slug: 'alpha-corp',
          created_at: '2026-11-29T00:00:00Z',
          updated_at: '2026-11-29T00:00:00Z',
        },
        org_workos_beta: {
          id: BETA_ORG_ID,
          workos_org_id: 'org_workos_beta',
          name: 'Beta Industries',
          slug: 'beta-industries',
          created_at: '2026-11-29T00:00:00Z',
          updated_at: '2026-11-29T00:00:00Z',
        },
      };
      const found = typeof workosOrgId === 'string' ? orgs[workosOrgId] : undefined;
      return { rows: found ? [found as unknown as TRow] : [] };
    }

    if (sql.includes('FROM public.organization_members')) {
      if (!this.hasOrgMembership || params[1] !== ALPHA_ORG_ID) {
        return { rows: [] };
      }
      const roleName =
        this.orgRoleId === SEEDED_ROLE_IDS.owner
          ? 'owner'
          : this.orgRoleId === SEEDED_ROLE_IDS.admin
            ? 'admin'
            : 'member';
      return {
        rows: [
          {
            id: 'om-1',
            organization_id: ALPHA_ORG_ID,
            user_id: USER_1_ID,
            role_id: this.orgRoleId,
            role_name: roleName,
            status: this.orgMemberStatus,
            joined_at: '2026-11-29T00:00:00Z',
          } as unknown as TRow,
        ],
      };
    }

    if (sql.includes('FROM public.workspaces')) {
      const workspaces: Record<string, WorkspaceRow> = {
        [ALPHA_WS_ID]: {
          id: ALPHA_WS_ID,
          organization_id: ALPHA_ORG_ID,
          name: 'Alpha Sales',
          slug: 'alpha-sales',
          created_by: USER_1_ID,
          created_at: '2026-11-29T00:00:00Z',
          updated_at: '2026-11-29T00:00:00Z',
        },
        [BETA_WS_ID]: {
          id: BETA_WS_ID,
          organization_id: BETA_ORG_ID,
          name: 'Beta Sales',
          slug: 'beta-sales',
          created_by: null,
          created_at: '2026-11-29T00:00:00Z',
          updated_at: '2026-11-29T00:00:00Z',
        },
      };
      const found = workspaces[String(params[0])];
      return { rows: found ? [found as unknown as TRow] : [] };
    }

    if (sql.includes('FROM public.workspace_members')) {
      if (!this.hasWorkspaceMembership || params[2] !== ALPHA_WS_ID) {
        return { rows: [] };
      }
      return {
        rows: [
          {
            id: 'wm-1',
            workspace_id: ALPHA_WS_ID,
            organization_id: ALPHA_ORG_ID,
            user_id: USER_1_ID,
            role_id: this.workspaceRoleId,
            role_name: this.workspaceRoleId === SEEDED_ROLE_IDS.admin ? 'admin' : 'member',
            added_at: '2026-11-29T00:00:00Z',
          } as unknown as TRow,
        ],
      };
    }

    if (sql.includes('FROM public.role_permissions')) {
      const roleIds = (params[0] as string[]) ?? [];
      const codes = new Set<string>();
      for (const id of roleIds) {
        if (id === SEEDED_ROLE_IDS.owner) {
          codes.add(SEEDED_PERMISSION_CODES.ORG_MANAGE);
          codes.add(SEEDED_PERMISSION_CODES.WORKSPACE_CREATE);
          codes.add(SEEDED_PERMISSION_CODES.CRM_CONNECT);
          codes.add(SEEDED_PERMISSION_CODES.CRM_READ);
        } else if (id === SEEDED_ROLE_IDS.admin) {
          codes.add(SEEDED_PERMISSION_CODES.WORKSPACE_CREATE);
          codes.add(SEEDED_PERMISSION_CODES.CRM_CONNECT);
          codes.add(SEEDED_PERMISSION_CODES.CRM_READ);
        } else if (id === SEEDED_ROLE_IDS.member) {
          codes.add(SEEDED_PERMISSION_CODES.CRM_READ);
        }
      }
      return {
        rows: [...codes].sort().map((code) => ({ code }) as unknown as TRow),
      };
    }

    if (sql.includes('INSERT INTO public.audit_logs')) {
      this.auditLogs.push(params);
      return { rows: [] };
    }

    return { rows: [] };
  }

  async withTransaction<T>(fn: (tx: SqlClient) => Promise<T>): Promise<T> {
    const tx: SqlClient = {
      query: async <TRow extends Record<string, unknown>>(
        sql: string,
        params: readonly unknown[] = []
      ) => {
        this.executedTxStatements.push({ sql, params });
        return this.query<TRow>(sql, params);
      },
    };
    return fn(tx);
  }
}

function makeVerifier(overrides: Partial<VerifiedWorkOSClaims> = {}): WorkOSTokenVerifier {
  return {
    async verifySessionOrToken(token: string): Promise<VerifiedWorkOSClaims> {
      if (token === 'invalid') {
        throw new Error('bad token');
      }
      return {
        workosUserId: 'user_workos_1',
        workosOrgId: 'org_workos_alpha',
        workosSessionId: 'sess_1',
        email: 'tejesh@alpha.example',
        emailVerified: true,
        firstName: 'Tejesh',
        lastName: 'Chakkada',
        ...overrides,
      };
    },
  };
}

test('authenticates verified WorkOS user, maps to internal user/org, and binds RLS transaction context', async () => {
  const db = new InMemorySqlHarness();
  const service = new DefaultWorkOSAuthService(makeVerifier(), new PgIdentityRepository(db), db);

  const ctx = await service.authenticate('valid-token');
  assert.equal(ctx.user.id, USER_1_ID);
  assert.equal(ctx.organization.id, ALPHA_ORG_ID);
  assert.equal(ctx.permissions.has(SEEDED_PERMISSION_CODES.CRM_READ), true);
  assert.equal(ctx.permissions.has(SEEDED_PERMISSION_CODES.CRM_CONNECT), false);

  const wsCtx = await service.authorizeWorkspace(ctx, ALPHA_WS_ID, {
    requiredPermission: SEEDED_PERMISSION_CODES.CRM_READ,
  });
  assert.equal(wsCtx.workspace?.id, ALPHA_WS_ID);

  await service.withAuthenticatedDb(wsCtx, async (tx) => {
    await tx.query('SELECT id FROM public.crm_connections');
    return true;
  });

  assert.equal(db.executedTxStatements[0].sql, 'SET LOCAL ROLE authenticated');
  assert.deepEqual(db.executedTxStatements[1], {
    sql: "SELECT set_config('app.current_org_id', $1, true)",
    params: [ALPHA_ORG_ID],
  });
  assert.deepEqual(db.executedTxStatements[2], {
    sql: "SELECT set_config('app.current_user_id', $1, true)",
    params: [USER_1_ID],
  });
  assert.deepEqual(db.executedTxStatements[3], {
    sql: "SELECT set_config('app.current_workspace_id', $1, true)",
    params: [ALPHA_WS_ID],
  });
});

test('denies missing or invalid WorkOS token with 401 UNAUTHENTICATED', async () => {
  const db = new InMemorySqlHarness();
  const service = new DefaultWorkOSAuthService(makeVerifier(), new PgIdentityRepository(db), db);

  await assert.rejects(
    () => service.authenticate(''),
    (err: unknown) => err instanceof AuthError && err.code === 'UNAUTHENTICATED' && err.httpStatus === 401
  );
  await assert.rejects(
    () => service.authenticate('invalid'),
    (err: unknown) => err instanceof AuthError && err.code === 'UNAUTHENTICATED' && err.httpStatus === 401
  );
});

test('denies disabled users and inactive/non-member org access', async () => {
  const db = new InMemorySqlHarness();
  const service = new DefaultWorkOSAuthService(makeVerifier(), new PgIdentityRepository(db), db);

  db.userActive = false;
  await assert.rejects(
    () => service.authenticate('valid-token'),
    (err: unknown) => err instanceof AuthError && err.code === 'USER_INACTIVE' && err.httpStatus === 403
  );

  db.userActive = true;
  db.orgMemberStatus = 'suspended';
  await assert.rejects(
    () => service.authenticate('valid-token'),
    (err: unknown) =>
      err instanceof AuthError && err.code === 'ORG_MEMBERSHIP_DENIED' && err.httpStatus === 403
  );
  assert.equal(db.auditLogs.length, 1);
});

test('denies cross-tenant org switching and cross-tenant workspace access', async () => {
  const db = new InMemorySqlHarness();
  const service = new DefaultWorkOSAuthService(makeVerifier(), new PgIdentityRepository(db), db);

  await assert.rejects(
    () => service.authenticate('valid-token', { requestedOrganizationId: BETA_ORG_ID }),
    (err: unknown) =>
      err instanceof AuthError && err.code === 'ORG_MEMBERSHIP_DENIED' && err.httpStatus === 403
  );

  const ctx = await service.authenticate('valid-token');
  await assert.rejects(
    () => service.authorizeWorkspace(ctx, BETA_WS_ID),
    (err: unknown) =>
      err instanceof AuthError &&
      err.code === 'WORKSPACE_TENANT_MISMATCH' &&
      err.httpStatus === 403
  );
});

test('denies workspace access when membership is missing or RBAC permission is insufficient', async () => {
  const db = new InMemorySqlHarness();
  const service = new DefaultWorkOSAuthService(makeVerifier(), new PgIdentityRepository(db), db);
  const ctx = await service.authenticate('valid-token');

  db.hasWorkspaceMembership = false;
  await assert.rejects(
    () => service.authorizeWorkspace(ctx, ALPHA_WS_ID),
    (err: unknown) =>
      err instanceof AuthError && err.code === 'WORKSPACE_ACCESS_DENIED' && err.httpStatus === 403
  );

  db.hasWorkspaceMembership = true;
  await assert.rejects(
    () =>
      service.authorizeWorkspace(ctx, ALPHA_WS_ID, {
        requiredPermission: SEEDED_PERMISSION_CODES.CRM_CONNECT,
      }),
    (err: unknown) =>
      err instanceof AuthError && err.code === 'PERMISSION_DENIED' && err.httpStatus === 403
  );
});
