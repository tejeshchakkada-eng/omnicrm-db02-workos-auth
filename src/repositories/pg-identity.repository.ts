import type {
  AuditAuthEventInput,
  OrgMembershipWithRole,
  SqlClient,
  VerifiedWorkOSClaims,
  WorkOSIdentityRepository,
  WorkspaceMembershipWithRole,
} from '../contracts/db02.contract.ts';
import type {
  OrganizationId,
  OrganizationRow,
  PermissionCode,
  RoleId,
  UserId,
  UserRow,
  WorkspaceId,
  WorkspaceRow,
} from '../types/schema.ts';

/**
 * Postgres implementation of WorkOSIdentityRepository targeting Anvitha's DB-01 tables.
 *
 * Note: Because `users`, `organizations`, `organization_members`, `roles`, `permissions`,
 * and `role_permissions` currently have `rls_enabled = true` with zero policies in DB-01,
 * this repository runs on the trusted backend service client during pre-context identity
 * resolution, after which `WorkOSAuthService.withAuthenticatedDb` drops to `ROLE authenticated`
 * and binds `app.current_org_id`.
 */
export class PgIdentityRepository implements WorkOSIdentityRepository {
  private readonly db: SqlClient;

  constructor(db: SqlClient) {
    this.db = db;
  }

  async upsertUserFromWorkOS(claims: VerifiedWorkOSClaims): Promise<UserRow> {
    const sql = `
      INSERT INTO public.users (workos_user_id, email, first_name, last_name, avatar_url)
      VALUES ($1, $2, $3, $4, $5)
      ON CONFLICT (workos_user_id) DO UPDATE
        SET email = EXCLUDED.email,
            first_name = COALESCE(EXCLUDED.first_name, public.users.first_name),
            last_name = COALESCE(EXCLUDED.last_name, public.users.last_name),
            avatar_url = COALESCE(EXCLUDED.avatar_url, public.users.avatar_url),
            updated_at = now()
      RETURNING id, workos_user_id, email, first_name, last_name, avatar_url, is_active, created_at, updated_at
    `;
    const result = await this.db.query<UserRow & Record<string, unknown>>(sql, [
      claims.workosUserId,
      claims.email,
      claims.firstName ?? null,
      claims.lastName ?? null,
      claims.avatarUrl ?? null,
    ]);
    return result.rows[0];
  }

  async findOrganizationByWorkOSId(workosOrgId: string): Promise<OrganizationRow | null> {
    const sql = `
      SELECT id, workos_org_id, name, slug, created_at, updated_at
      FROM public.organizations
      WHERE workos_org_id = $1
      LIMIT 1
    `;
    const result = await this.db.query<OrganizationRow & Record<string, unknown>>(sql, [workosOrgId]);
    return result.rows[0] ?? null;
  }

  async getOrganizationMembership(
    userId: UserId,
    organizationId: OrganizationId
  ): Promise<OrgMembershipWithRole | null> {
    const sql = `
      SELECT om.id, om.organization_id, om.user_id, om.role_id, r.name AS role_name, om.status, om.joined_at
      FROM public.organization_members om
      JOIN public.roles r ON r.id = om.role_id
      WHERE om.user_id = $1
        AND om.organization_id = $2
        AND (r.organization_id IS NULL OR r.organization_id = om.organization_id)
      LIMIT 1
    `;
    const result = await this.db.query<OrgMembershipWithRole & Record<string, unknown>>(sql, [
      userId,
      organizationId,
    ]);
    return result.rows[0] ?? null;
  }

  async findWorkspaceById(workspaceId: WorkspaceId): Promise<WorkspaceRow | null> {
    const sql = `
      SELECT id, organization_id, name, slug, created_by, created_at, updated_at
      FROM public.workspaces
      WHERE id = $1
      LIMIT 1
    `;
    const result = await this.db.query<WorkspaceRow & Record<string, unknown>>(sql, [workspaceId]);
    return result.rows[0] ?? null;
  }

  async getWorkspaceMembership(
    userId: UserId,
    organizationId: OrganizationId,
    workspaceId: WorkspaceId
  ): Promise<WorkspaceMembershipWithRole | null> {
    const sql = `
      SELECT wm.id, wm.workspace_id, wm.organization_id, wm.user_id, wm.role_id, r.name AS role_name, wm.added_at
      FROM public.workspace_members wm
      JOIN public.roles r ON r.id = wm.role_id
      WHERE wm.user_id = $1
        AND wm.organization_id = $2
        AND wm.workspace_id = $3
        AND (r.organization_id IS NULL OR r.organization_id = wm.organization_id)
      LIMIT 1
    `;
    const result = await this.db.query<WorkspaceMembershipWithRole & Record<string, unknown>>(sql, [
      userId,
      organizationId,
      workspaceId,
    ]);
    return result.rows[0] ?? null;
  }

  async listPermissionsForRoles(roleIds: readonly RoleId[]): Promise<PermissionCode[]> {
    if (roleIds.length === 0) {
      return [];
    }
    const sql = `
      SELECT DISTINCT p.code
      FROM public.role_permissions rp
      JOIN public.permissions p ON p.id = rp.permission_id
      WHERE rp.role_id = ANY($1::uuid[])
      ORDER BY p.code
    `;
    const result = await this.db.query<{ code: PermissionCode } & Record<string, unknown>>(sql, [
      roleIds,
    ]);
    return result.rows.map((row) => row.code);
  }

  async writeAuditLog(event: AuditAuthEventInput): Promise<void> {
    const sql = `
      INSERT INTO public.audit_logs (
        organization_id, workspace_id, actor_user_id, action, entity_type, entity_id, details, ip_address
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::inet)
    `;
    await this.db.query(sql, [
      event.organizationId,
      event.workspaceId ?? null,
      event.actorUserId ?? null,
      event.action,
      event.entityType,
      event.entityId ?? null,
      JSON.stringify(event.details ?? {}),
      event.ipAddress ?? null,
    ]);
  }
}
