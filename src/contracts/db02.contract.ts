import type {
  OrgMembershipStatus,
  OrganizationId,
  OrganizationRow,
  PermissionCode,
  RoleId,
  RoleName,
  UserId,
  UserRow,
  WorkspaceId,
  WorkspaceMemberRow,
  WorkspaceRow,
} from '../types/schema.ts';

/** Minimal SQL client abstraction compatible with `pg`, `postgres.js`, or test doubles. */
export interface SqlQueryResult<TRow extends Record<string, unknown> = Record<string, unknown>> {
  rows: TRow[];
}

export interface SqlClient {
  query<TRow extends Record<string, unknown> = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[]
  ): Promise<SqlQueryResult<TRow>>;
}

export interface SqlPool extends SqlClient {
  withTransaction<T>(fn: (tx: SqlClient) => Promise<T>): Promise<T>;
}

/** Claims extracted and cryptographically verified from a WorkOS access token / session. */
export interface VerifiedWorkOSClaims {
  workosUserId: string;
  workosOrgId: string | null;
  workosSessionId: string;
  email: string;
  emailVerified: boolean;
  firstName?: string | null;
  lastName?: string | null;
  avatarUrl?: string | null;
}

export interface WorkOSTokenVerifier {
  verifySessionOrToken(token: string): Promise<VerifiedWorkOSClaims>;
}

export interface OrgMembershipWithRole {
  id: string;
  organization_id: OrganizationId;
  user_id: UserId;
  role_id: RoleId;
  role_name: RoleName;
  status: OrgMembershipStatus;
  joined_at: string;
}

export interface WorkspaceMembershipWithRole extends WorkspaceMemberRow {
  role_name: RoleName;
}

export interface AuditAuthEventInput {
  organizationId: OrganizationId;
  workspaceId?: WorkspaceId | null;
  actorUserId?: UserId | null;
  action: string;
  entityType: string;
  entityId?: string | null;
  details?: Record<string, unknown>;
  ipAddress?: string | null;
}

export interface WorkOSIdentityRepository {
  upsertUserFromWorkOS(claims: VerifiedWorkOSClaims): Promise<UserRow>;
  findOrganizationByWorkOSId(workosOrgId: string): Promise<OrganizationRow | null>;
  getOrganizationMembership(
    userId: UserId,
    organizationId: OrganizationId
  ): Promise<OrgMembershipWithRole | null>;
  findWorkspaceById(workspaceId: WorkspaceId): Promise<WorkspaceRow | null>;
  getWorkspaceMembership(
    userId: UserId,
    organizationId: OrganizationId,
    workspaceId: WorkspaceId
  ): Promise<WorkspaceMembershipWithRole | null>;
  listPermissionsForRoles(roleIds: readonly RoleId[]): Promise<PermissionCode[]>;
  writeAuditLog(event: AuditAuthEventInput): Promise<void>;
}

export interface AuthenticatedContext {
  user: UserRow;
  organization: OrganizationRow;
  orgMembership: {
    id: string;
    roleId: RoleId;
    roleName: RoleName;
    status: OrgMembershipStatus;
  };
  workspace?: {
    id: WorkspaceId;
    organizationId: OrganizationId;
    slug: string;
    name: string;
    roleId: RoleId;
    roleName: RoleName;
  };
  permissions: ReadonlySet<PermissionCode>;
  workosSessionId: string;
}

export type AuthErrorCode =
  | 'UNAUTHENTICATED'
  | 'USER_INACTIVE'
  | 'ORG_NOT_FOUND'
  | 'ORG_MEMBERSHIP_DENIED'
  | 'WORKSPACE_NOT_FOUND'
  | 'WORKSPACE_TENANT_MISMATCH'
  | 'WORKSPACE_ACCESS_DENIED'
  | 'PERMISSION_DENIED';

export class AuthError extends Error {
  readonly code: AuthErrorCode;
  readonly httpStatus: 401 | 403;

  constructor(code: AuthErrorCode, message: string, httpStatus: 401 | 403 = 403) {
    super(message);
    this.name = 'AuthError';
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export interface AuthenticateOptions {
  /** Optional organization ID from route/header; must match the verified WorkOS org. */
  requestedOrganizationId?: OrganizationId;
  ipAddress?: string | null;
}

export interface AuthorizeWorkspaceOptions {
  requiredPermission?: PermissionCode;
  ipAddress?: string | null;
}

export interface WorkOSAuthService {
  /** Verifies WorkOS token/session, maps to internal user/org, and verifies active org membership. */
  authenticate(
    bearerTokenOrSession: string,
    options?: AuthenticateOptions
  ): Promise<AuthenticatedContext>;

  /** Verifies workspace belongs to the authenticated org, user has workspace membership, and checks RBAC permission. */
  authorizeWorkspace(
    ctx: AuthenticatedContext,
    workspaceId: WorkspaceId,
    options?: AuthorizeWorkspaceOptions
  ): Promise<AuthenticatedContext>;

  /** Checks a single permission on an already-authenticated context (throws AuthError 403 if missing). */
  requirePermission(ctx: AuthenticatedContext, permission: PermissionCode): void;

  /**
   * Executes a DB callback inside a transaction with:
   * - `SET LOCAL ROLE authenticated` (so Postgres `rolbypassrls` on `postgres` does not bypass RLS)
   * - `set_config('app.current_org_id', ctx.organization.id, true)` (enforcing DB-01 RLS policies)
   */
  withAuthenticatedDb<T>(
    ctx: AuthenticatedContext,
    fn: (tx: SqlClient, ctx: AuthenticatedContext) => Promise<T>
  ): Promise<T>;
}
