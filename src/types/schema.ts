/**
 * Exact TypeScript representations of Anvitha's DB-01 Postgres schema (`public` schema).
 * Verified against live Supabase database on 2026-11-29.
 */

export type UserId = string & { readonly __brand: 'UserId' };
export type OrganizationId = string & { readonly __brand: 'OrganizationId' };
export type WorkspaceId = string & { readonly __brand: 'WorkspaceId' };
export type RoleId = string & { readonly __brand: 'RoleId' };
export type PermissionId = string & { readonly __brand: 'PermissionId' };

export type RoleName = 'owner' | 'admin' | 'member' | (string & {});
export type PermissionCode =
  | 'org:manage'
  | 'workspace:create'
  | 'crm:connect'
  | 'crm:read'
  | (string & {});

export type OrgMembershipStatus = 'active' | 'invited' | 'suspended' | 'removed' | (string & {});

export interface UserRow {
  id: UserId;
  workos_user_id: string;
  email: string;
  first_name: string | null;
  last_name: string | null;
  avatar_url: string | null;
  is_active: boolean | null;
  created_at: string;
  updated_at: string;
}

export interface OrganizationRow {
  id: OrganizationId;
  workos_org_id: string | null;
  name: string;
  slug: string;
  created_at: string;
  updated_at: string;
}

export interface OrganizationMemberRow {
  id: string;
  organization_id: OrganizationId;
  user_id: UserId;
  role_id: RoleId;
  status: OrgMembershipStatus;
  joined_at: string;
}

export interface RoleRow {
  id: RoleId;
  organization_id: OrganizationId | null;
  name: RoleName;
  description: string | null;
  created_at: string;
}

export interface PermissionRow {
  id: PermissionId;
  code: PermissionCode;
  description: string | null;
  created_at: string;
}

export interface WorkspaceRow {
  id: WorkspaceId;
  organization_id: OrganizationId;
  name: string;
  slug: string;
  created_by: UserId | null;
  created_at: string;
  updated_at: string;
}

export interface WorkspaceMemberRow {
  id: string;
  workspace_id: WorkspaceId;
  organization_id: OrganizationId;
  user_id: UserId;
  role_id: RoleId;
  added_at: string;
}

export const SEEDED_ROLE_IDS = {
  owner: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' as RoleId,
  admin: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' as RoleId,
  member: 'cccccccc-cccc-cccc-cccc-cccccccccccc' as RoleId,
} as const;

export const SEEDED_PERMISSION_CODES = {
  ORG_MANAGE: 'org:manage',
  WORKSPACE_CREATE: 'workspace:create',
  CRM_CONNECT: 'crm:connect',
  CRM_READ: 'crm:read',
} as const;
