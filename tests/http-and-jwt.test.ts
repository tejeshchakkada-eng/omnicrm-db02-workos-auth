import assert from 'node:assert/strict';
import { createSign, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';

import {
  AuthError,
  type SqlPool,
  type SqlQueryResult,
} from '../src/contracts/db02.contract.ts';
import {
  authenticateHttpRequest,
  extractAuthToken,
  mapAuthErrorToHttpResponse,
  toSafeAuthContextDto,
} from '../src/http/auth-middleware.ts';
import { PgIdentityRepository } from '../src/repositories/pg-identity.repository.ts';
import { DefaultWorkOSAuthService } from '../src/services/workos-auth.service.ts';
import {
  SEEDED_PERMISSION_CODES,
  SEEDED_ROLE_IDS,
  type OrganizationId,
  type UserId,
  type WorkspaceId,
} from '../src/types/schema.ts';
import { WorkOSJwksVerifier } from '../src/verifiers/workos-jwt.verifier.ts';

function signRs256Jwt(
  payload: Record<string, unknown>,
  privateKeyPem: string,
  kid = 'kid-1'
): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${body}`);
  const sig = signer.sign(privateKeyPem).toString('base64url');
  return `${header}.${body}.${sig}`;
}

test('WorkOSJwksVerifier verifies RS256 token via JWKS and rejects expired/tampered tokens', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  const privatePem = privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ keys: [{ ...jwk, kid: 'kid-1', alg: 'RS256', use: 'sig' }] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });

  try {
    const verifier = new WorkOSJwksVerifier({
      clientId: 'client_test_123',
      expectedIssuer: 'https://api.workos.com/user_management/client_test_123',
    });

    const now = Math.floor(Date.now() / 1000);
    const validJwt = signRs256Jwt(
      {
        sub: 'user_123',
        org_id: 'org_workos_alpha',
        sid: 'sess_abc',
        email: 'tejesh@alpha.example',
        email_verified: true,
        first_name: 'Tejesh',
        last_name: 'Chakkada',
        iss: 'https://api.workos.com/user_management/client_test_123',
        exp: now + 300,
      },
      privatePem
    );

    const claims = await verifier.verifySessionOrToken(validJwt);
    assert.equal(claims.workosUserId, 'user_123');
    assert.equal(claims.workosOrgId, 'org_workos_alpha');
    assert.equal(claims.workosSessionId, 'sess_abc');
    assert.equal(claims.emailVerified, true);

    const expiredJwt = signRs256Jwt(
      {
        sub: 'user_123',
        email: 'tejesh@alpha.example',
        iss: 'https://api.workos.com/user_management/client_test_123',
        exp: now - 120,
      },
      privatePem
    );
    await assert.rejects(() => verifier.verifySessionOrToken(expiredJwt), /expired/i);

    const tampered = `${validJwt.slice(0, -3)}xxx`;
    await assert.rejects(() => verifier.verifySessionOrToken(tampered), /signature/i);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('HTTP auth middleware extracts Bearer/cookie tokens, returns secret-free DTO, and maps errors', async () => {
  assert.equal(extractAuthToken({ authorization: 'Bearer tok-1' }), 'tok-1');
  assert.equal(extractAuthToken({ cookie: 'other=1; wos_session=tok%2D2; foo=bar' }), 'tok-2');
  assert.equal(extractAuthToken({}), null);

  const orgId = '99999991-1111-1111-1111-111111111111' as OrganizationId;
  const wsId = '88888881-1111-1111-1111-111111111111' as WorkspaceId;
  const userId = '11111111-aaaa-aaaa-aaaa-111111111111' as UserId;

  const stubPool: SqlPool = {
    async query<TRow extends Record<string, unknown>>(sql: string): Promise<SqlQueryResult<TRow>> {
      if (sql.includes('INSERT INTO public.users')) {
        return {
          rows: [
            {
              id: userId,
              workos_user_id: 'user_1',
              email: 'tejesh@alpha.example',
              first_name: 'Tejesh',
              last_name: 'Chakkada',
              avatar_url: null,
              is_active: true,
              created_at: '2026-11-29T00:00:00Z',
              updated_at: '2026-11-29T00:00:00Z',
            } as unknown as TRow,
          ],
        };
      }
      if (sql.includes('FROM public.organizations')) {
        return {
          rows: [
            {
              id: orgId,
              workos_org_id: 'org_workos_alpha',
              name: 'Alpha Corp',
              slug: 'alpha-corp',
              created_at: '2026-11-29T00:00:00Z',
              updated_at: '2026-11-29T00:00:00Z',
            } as unknown as TRow,
          ],
        };
      }
      if (sql.includes('FROM public.organization_members')) {
        return {
          rows: [
            {
              id: 'om-1',
              organization_id: orgId,
              user_id: userId,
              role_id: SEEDED_ROLE_IDS.admin,
              role_name: 'admin',
              status: 'active',
              joined_at: '2026-11-29T00:00:00Z',
            } as unknown as TRow,
          ],
        };
      }
      if (sql.includes('FROM public.workspaces')) {
        return {
          rows: [
            {
              id: wsId,
              organization_id: orgId,
              name: 'Alpha Sales',
              slug: 'alpha-sales',
              created_by: userId,
              created_at: '2026-11-29T00:00:00Z',
              updated_at: '2026-11-29T00:00:00Z',
            } as unknown as TRow,
          ],
        };
      }
      if (sql.includes('FROM public.workspace_members')) {
        return {
          rows: [
            {
              id: 'wm-1',
              workspace_id: wsId,
              organization_id: orgId,
              user_id: userId,
              role_id: SEEDED_ROLE_IDS.admin,
              role_name: 'admin',
              added_at: '2026-11-29T00:00:00Z',
            } as unknown as TRow,
          ],
        };
      }
      if (sql.includes('FROM public.role_permissions')) {
        return {
          rows: [
            { code: SEEDED_PERMISSION_CODES.CRM_CONNECT },
            { code: SEEDED_PERMISSION_CODES.CRM_READ },
          ] as unknown as TRow[],
        };
      }
      return { rows: [] };
    },
    async withTransaction(fn) {
      return fn(this);
    },
  };

  const service = new DefaultWorkOSAuthService(
    {
      async verifySessionOrToken() {
        return {
          workosUserId: 'user_1',
          workosOrgId: 'org_workos_alpha',
          workosSessionId: 'sess_1',
          email: 'tejesh@alpha.example',
          emailVerified: true,
        };
      },
    },
    new PgIdentityRepository(stubPool),
    stubPool
  );

  const ctx = await authenticateHttpRequest(
    service,
    { cookie: 'wos_session=secret-token', 'x-organization-id': orgId },
    { workspaceId: wsId, requiredPermission: SEEDED_PERMISSION_CODES.CRM_CONNECT }
  );

  const dto = toSafeAuthContextDto(ctx);
  assert.equal(dto.organization.slug, 'alpha-corp');
  assert.equal(dto.workspace?.slug, 'alpha-sales');
  assert.equal(JSON.stringify(dto).includes('secret-token'), false);

  const unauthResp = mapAuthErrorToHttpResponse(
    new AuthError('UNAUTHENTICATED', 'Expired', 401)
  );
  assert.equal(unauthResp.status, 401);
  assert.equal(unauthResp.body.error.reauthenticate, true);

  const forbiddenResp = mapAuthErrorToHttpResponse(
    new AuthError('WORKSPACE_TENANT_MISMATCH', 'Denied', 403)
  );
  assert.equal(forbiddenResp.status, 403);
  assert.equal(forbiddenResp.body.error.reauthenticate, false);
});
