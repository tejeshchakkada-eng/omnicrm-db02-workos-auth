import {
  AuthError,
  type AuthenticatedContext,
  type AuthenticateOptions,
  type AuthorizeWorkspaceOptions,
  type SqlClient,
  type SqlPool,
  type VerifiedWorkOSClaims,
  type WorkOSAuthService,
  type WorkOSIdentityRepository,
  type WorkOSTokenVerifier,
} from '../contracts/db02.contract.ts';
import type { PermissionCode, WorkspaceId } from '../types/schema.ts';

export interface WorkOSAuthServiceConfig {
  /** Postgres role without BYPASSRLS used inside withAuthenticatedDb transactions. Defaults to `authenticated`. */
  rlsRole?: string;
  /** Whether to reject unverified WorkOS email addresses. Defaults to `true`. */
  requireVerifiedEmail?: boolean;
  /** Whether to write audit_logs rows on denied cross-tenant/authorization attempts. Defaults to `true`. */
  auditDenials?: boolean;
}

const DEFAULT_RLS_ROLE = 'authenticated';
const PG_ROLE_IDENTIFIER_RE = /^[a-z_][a-z0-9_]*$/;

export class DefaultWorkOSAuthService implements WorkOSAuthService {
  private readonly verifier: WorkOSTokenVerifier;
  private readonly repo: WorkOSIdentityRepository;
  private readonly pool: SqlPool;
  private readonly rlsRole: string;
  private readonly requireVerifiedEmail: boolean;
  private readonly auditDenials: boolean;

  constructor(
    verifier: WorkOSTokenVerifier,
    repo: WorkOSIdentityRepository,
    pool: SqlPool,
    config: WorkOSAuthServiceConfig = {}
  ) {
    const rlsRole = config.rlsRole ?? DEFAULT_RLS_ROLE;
    if (!PG_ROLE_IDENTIFIER_RE.test(rlsRole)) {
      throw new Error(`Invalid Postgres role identifier: ${rlsRole}`);
    }
    this.verifier = verifier;
    this.repo = repo;
    this.pool = pool;
    this.rlsRole = rlsRole;
    this.requireVerifiedEmail = config.requireVerifiedEmail ?? true;
    this.auditDenials = config.auditDenials ?? true;
  }

  async authenticate(
    bearerTokenOrSession: string,
    options: AuthenticateOptions = {}
  ): Promise<AuthenticatedContext> {
    const token = bearerTokenOrSession?.trim();
    if (!token) {
      throw new AuthError('UNAUTHENTICATED', 'Missing authentication token.', 401);
    }

    let claims: VerifiedWorkOSClaims;
    try {
      claims = await this.verifier.verifySessionOrToken(token);
    } catch {
      throw new AuthError('UNAUTHENTICATED', 'Invalid or expired WorkOS session.', 401);
    }

    if (!claims.workosUserId) {
      throw new AuthError('UNAUTHENTICATED', 'WorkOS token missing user subject.', 401);
    }
    if (this.requireVerifiedEmail && !claims.emailVerified) {
      throw new AuthError('UNAUTHENTICATED', 'WorkOS user email is not verified.', 401);
    }
    if (!claims.workosOrgId) {
      throw new AuthError('ORG_NOT_FOUND', 'WorkOS session is not scoped to an organization.', 403);
    }

    const user = await this.repo.upsertUserFromWorkOS(claims);
    if (user.is_active === false) {
      throw new AuthError('USER_INACTIVE', 'User account is disabled.', 403);
    }

    const organization = await this.repo.findOrganizationByWorkOSId(claims.workosOrgId);
    if (!organization) {
      throw new AuthError('ORG_NOT_FOUND', 'Organization is not provisioned.', 403);
    }

    if (
      options.requestedOrganizationId &&
      options.requestedOrganizationId !== organization.id
    ) {
      await this.tryAuditDenial({
        organizationId: organization.id,
        actorUserId: user.id,
        action: 'auth.org_mismatch_denied',
        entityType: 'organization',
        entityId: options.requestedOrganizationId,
        details: {
          verified_org_id: organization.id,
          requested_org_id: options.requestedOrganizationId,
        },
        ipAddress: options.ipAddress,
      });
      throw new AuthError(
        'ORG_MEMBERSHIP_DENIED',
        'Requested organization does not match verified tenant.',
        403
      );
    }

    const membership = await this.repo.getOrganizationMembership(user.id, organization.id);
    if (!membership || membership.status !== 'active') {
      await this.tryAuditDenial({
        organizationId: organization.id,
        actorUserId: user.id,
        action: 'auth.org_membership_denied',
        entityType: 'organization_member',
        entityId: membership?.id ?? null,
        details: { status: membership?.status ?? 'none' },
        ipAddress: options.ipAddress,
      });
      throw new AuthError(
        'ORG_MEMBERSHIP_DENIED',
        'User does not have an active membership in this organization.',
        403
      );
    }

    const permissionCodes = await this.repo.listPermissionsForRoles([membership.role_id]);

    return {
      user,
      organization,
      orgMembership: {
        id: membership.id,
        roleId: membership.role_id,
        roleName: membership.role_name,
        status: membership.status,
      },
      permissions: new Set(permissionCodes),
      workosSessionId: claims.workosSessionId,
    };
  }

  async authorizeWorkspace(
    ctx: AuthenticatedContext,
    workspaceId: WorkspaceId,
    options: AuthorizeWorkspaceOptions = {}
  ): Promise<AuthenticatedContext> {
    const workspace = await this.repo.findWorkspaceById(workspaceId);
    if (!workspace) {
      throw new AuthError('WORKSPACE_NOT_FOUND', 'Workspace not found.', 403);
    }

    if (workspace.organization_id !== ctx.organization.id) {
      await this.tryAuditDenial({
        organizationId: ctx.organization.id,
        actorUserId: ctx.user.id,
        action: 'auth.workspace_tenant_mismatch_denied',
        entityType: 'workspace',
        entityId: workspace.id,
        details: {
          caller_org_id: ctx.organization.id,
          target_workspace_org_id: workspace.organization_id,
        },
        ipAddress: options.ipAddress,
      });
      throw new AuthError(
        'WORKSPACE_TENANT_MISMATCH',
        'Cross-tenant workspace access denied.',
        403
      );
    }

    const wsMembership = await this.repo.getWorkspaceMembership(
      ctx.user.id,
      ctx.organization.id,
      workspace.id
    );
    if (!wsMembership) {
      await this.tryAuditDenial({
        organizationId: ctx.organization.id,
        workspaceId: workspace.id,
        actorUserId: ctx.user.id,
        action: 'auth.workspace_access_denied',
        entityType: 'workspace_member',
        entityId: workspace.id,
        ipAddress: options.ipAddress,
      });
      throw new AuthError(
        'WORKSPACE_ACCESS_DENIED',
        'User is not a member of this workspace.',
        403
      );
    }

    const wsPermissions = await this.repo.listPermissionsForRoles([
      ctx.orgMembership.roleId,
      wsMembership.role_id,
    ]);

    const nextCtx: AuthenticatedContext = {
      ...ctx,
      workspace: {
        id: workspace.id,
        organizationId: workspace.organization_id,
        slug: workspace.slug,
        name: workspace.name,
        roleId: wsMembership.role_id,
        roleName: wsMembership.role_name,
      },
      permissions: new Set(wsPermissions),
    };

    if (options.requiredPermission) {
      this.requirePermission(nextCtx, options.requiredPermission);
    }

    return nextCtx;
  }

  requirePermission(ctx: AuthenticatedContext, permission: PermissionCode): void {
    if (!ctx.permissions.has(permission)) {
      throw new AuthError(
        'PERMISSION_DENIED',
        `Missing required permission: ${permission}`,
        403
      );
    }
  }

  async withAuthenticatedDb<T>(
    ctx: AuthenticatedContext,
    fn: (tx: SqlClient, ctx: AuthenticatedContext) => Promise<T>
  ): Promise<T> {
    return this.pool.withTransaction(async (tx) => {
      // Drop superuser/BYPASSRLS privilege for this transaction so DB-01 RLS policies enforce tenant isolation.
      await tx.query(`SET LOCAL ROLE ${this.rlsRole}`);
      await tx.query("SELECT set_config('app.current_org_id', $1, true)", [ctx.organization.id]);
      await tx.query("SELECT set_config('app.current_user_id', $1, true)", [ctx.user.id]);
      if (ctx.workspace) {
        await tx.query("SELECT set_config('app.current_workspace_id', $1, true)", [
          ctx.workspace.id,
        ]);
      }
      return fn(tx, ctx);
    });
  }

  private async tryAuditDenial(event: Parameters<WorkOSIdentityRepository['writeAuditLog']>[0]): Promise<void> {
    if (!this.auditDenials) {
      return;
    }
    try {
      await this.repo.writeAuditLog(event);
    } catch {
      // Never mask the primary authorization denial if audit persistence fails.
    }
  }
}
