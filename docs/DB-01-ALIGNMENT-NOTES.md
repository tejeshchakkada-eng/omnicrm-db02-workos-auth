# DB-02 ↔ DB-01 Alignment Notes (Verified Against Live Supabase Schema)

## 1. Confirmed DB-01 Contract Details
- **User identity:** `public.users` stores `workos_user_id` (`varchar NOT NULL UNIQUE`), `email` (`varchar NOT NULL UNIQUE`), `first_name`, `last_name`, `avatar_url`, `is_active` (`bool DEFAULT true`).
- **Tenant identity:** `public.organizations` stores `workos_org_id` (`varchar UNIQUE`), `name`, `slug` (`UNIQUE`).
  - Seeded tenants:
    - `Alpha Corp` (`99999991-1111-1111-1111-111111111111`, `workos_org_id = 'org_workos_alpha'`, workspace `Alpha Sales` `88888881-1111-1111-1111-111111111111`)
    - `Beta Industries` (`99999992-2222-2222-2222-222222222222`, `workos_org_id = 'org_workos_beta'`, workspace `Beta Sales` `88888882-2222-2222-2222-222222222222`)
- **Membership & RBAC:**
  - `public.organization_members` (`UNIQUE(organization_id, user_id)`, `status DEFAULT 'active'`, `role_id -> roles.id`)
  - `public.workspace_members` (`UNIQUE(workspace_id, user_id)`, `organization_id`, `role_id -> roles.id`)
  - Seeded global `roles` (`organization_id IS NULL`): `owner` (`aaaaaaaa-...`), `admin` (`bbbbbbbb-...`), `member` (`cccccccc-...`)
  - Seeded `permissions.code`: `org:manage`, `workspace:create`, `crm:connect`, `crm:read`
- **RLS session GUC:**
  - `audit_logs`, `connection_credentials`, `crm_connections`, `workspace_members`, and `workspaces` enforce:
    `organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid`

## 2. Three Critical Gaps Found in DB-01 (For Anvitha / QA Alignment)
1. **`postgres` role has `rolbypassrls = true`:**
   - Any backend query executed as `postgres` bypasses RLS completely.
   - `DB-02` handles this in `withAuthenticatedDb` by running `SET LOCAL ROLE authenticated` + `set_config('app.current_org_id', orgId, true)` inside every tenant transaction.
2. **6 tables have `rls_enabled = true` with zero RLS policies:**
   - `users`, `organizations`, `organization_members`, `roles`, `permissions`, and `role_permissions` currently have no entries in `pg_policies`.
   - Under `ROLE authenticated`, queries to those 6 tables return 0 rows until Anvitha adds policies (e.g., `SELECT` on `permissions`/`role_permissions`, `organization_id IS NULL OR organization_id = current_org_id` on `roles`, and tenant/self policies on `users`/`organizations`/`organization_members`).
   - Meanwhile, `PgIdentityRepository` resolves identity/membership before `withAuthenticatedDb` drops to `ROLE authenticated`.
3. **No composite FK `(workspace_id, organization_id)` on `crm_connections`, `workspace_members`, or `audit_logs`:**
   - Because `workspace_id` and `organization_id` have separate FKs, RLS alone only checks `organization_id`. `DefaultWorkOSAuthService.authorizeWorkspace` explicitly verifies `workspace.organization_id === ctx.organization.id` and denies mismatches with `WORKSPACE_TENANT_MISMATCH` (`403`).
