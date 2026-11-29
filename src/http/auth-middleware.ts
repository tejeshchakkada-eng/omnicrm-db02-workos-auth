import {
  AuthError,
  type AuthenticatedContext,
  type WorkOSAuthService,
} from '../contracts/db02.contract.ts';
import type { OrganizationId, PermissionCode, WorkspaceId } from '../types/schema.ts';

export interface IncomingAuthHeaders {
  authorization?: string;
  cookie?: string;
  'x-organization-id'?: string;
  'x-forwarded-for'?: string;
}

/** Safe, secret-free DTO returned to frontend screens (DB-07). */
export interface SafeAuthContextDto {
  user: {
    id: string;
    email: string;
    firstName: string | null;
    lastName: string | null;
    avatarUrl: string | null;
  };
  organization: {
    id: string;
    name: string;
    slug: string;
  };
  orgRole: string;
  workspace: {
    id: string;
    name: string;
    slug: string;
    role: string;
  } | null;
  permissions: PermissionCode[];
}

export interface HttpErrorBody {
  error: {
    code: string;
    message: string;
    reauthenticate: boolean;
  };
}

/**
 * Extracts session token from HttpOnly cookie (`wos_session`) or `Authorization: Bearer ...`.
 * Never reads or expects tokens in client localStorage.
 */
export function extractAuthToken(
  headers: IncomingAuthHeaders,
  cookieName = 'wos_session'
): string | null {
  const authHeader = headers.authorization;
  if (authHeader && authHeader.toLowerCase().startsWith('bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) return token;
  }

  const rawCookie = headers.cookie;
  if (!rawCookie) return null;
  for (const part of rawCookie.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === cookieName) {
      const value = rest.join('=').trim();
      return value ? decodeURIComponent(value) : null;
    }
  }
  return null;
}

export async function authenticateHttpRequest(
  authService: WorkOSAuthService,
  headers: IncomingAuthHeaders,
  options: { workspaceId?: WorkspaceId; requiredPermission?: PermissionCode; cookieName?: string } = {}
): Promise<AuthenticatedContext> {
  const token = extractAuthToken(headers, options.cookieName);
  if (!token) {
    throw new AuthError('UNAUTHENTICATED', 'Missing session cookie or bearer token.', 401);
  }

  const requestedOrgId = headers['x-organization-id']?.trim() as OrganizationId | undefined;
  const ipAddress = headers['x-forwarded-for']?.split(',')[0]?.trim() ?? null;

  const ctx = await authService.authenticate(token, {
    requestedOrganizationId: requestedOrgId,
    ipAddress,
  });

  if (options.workspaceId) {
    return authService.authorizeWorkspace(ctx, options.workspaceId, {
      requiredPermission: options.requiredPermission,
      ipAddress,
    });
  }

  if (options.requiredPermission) {
    authService.requirePermission(ctx, options.requiredPermission);
  }

  return ctx;
}

export function toSafeAuthContextDto(ctx: AuthenticatedContext): SafeAuthContextDto {
  return {
    user: {
      id: ctx.user.id,
      email: ctx.user.email,
      firstName: ctx.user.first_name,
      lastName: ctx.user.last_name,
      avatarUrl: ctx.user.avatar_url,
    },
    organization: {
      id: ctx.organization.id,
      name: ctx.organization.name,
      slug: ctx.organization.slug,
    },
    orgRole: ctx.orgMembership.roleName,
    workspace: ctx.workspace
      ? {
          id: ctx.workspace.id,
          name: ctx.workspace.name,
          slug: ctx.workspace.slug,
          role: ctx.workspace.roleName,
        }
      : null,
    permissions: [...ctx.permissions].sort(),
  };
}

export function mapAuthErrorToHttpResponse(err: unknown): { status: number; body: HttpErrorBody } {
  if (err instanceof AuthError) {
    return {
      status: err.httpStatus,
      body: {
        error: {
          code: err.code,
          message: err.message,
          reauthenticate: err.httpStatus === 401,
        },
      },
    };
  }
  return {
    status: 500,
    body: {
      error: {
        code: 'INTERNAL_AUTH_ERROR',
        message: 'Unexpected authentication failure.',
        reauthenticate: false,
      },
    },
  };
}
