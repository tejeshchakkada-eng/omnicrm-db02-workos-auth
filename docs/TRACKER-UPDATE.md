# DB-02 Day 1 Tracker & Team Handover

## Copy-Paste for OmniCRM Day 1 Tracker (`DB-02` — Chakkada Tejesh)
- **Status:** Completed (Dev Ready; pending WorkOS API/Client ID env vars for live token minting)
- **Deliverable / Acceptance Criteria:**
  - Typed repository & service contract (`src/contracts/db02.contract.ts`, `src/types/schema.ts`)
  - WorkOS identity verification + internal `users` / `organizations` / `organization_members` / `workspace_members` / `roles` / `permissions` mapping (`src/repositories/pg-identity.repository.ts`, `src/verifiers/workos-jwt.verifier.ts`)
  - Scoped DB transactions dropping `postgres` `BYPASSRLS` via `SET LOCAL ROLE authenticated` + `set_config('app.current_org_id', ...)` (`src/services/workos-auth.service.ts`)
  - Cross-tenant org/workspace denial, inactive membership denial, RBAC checks, and denial audit logging verified by unit tests (`tests/db02.test.ts`) and rolled-back live Postgres RLS integration tests (`tests/live-rls.integration.test.ts`).
- **Team Comments / Blockers (Escalate to DB-10 / DB-01):**
  1. **WorkOS credentials:** `WORKOS_CLIENT_ID` / `WORKOS_API_KEY` needed to mint live tokens in dev (`WorkOSJwksVerifier` is implemented and ready).
  2. **DB-01 RLS Gap:** `users`, `organizations`, `organization_members`, `roles`, `permissions`, and `role_permissions` have `rls_enabled = true` with 0 policies (verified live: `SELECT count(*) FROM public.roles` under `ROLE authenticated` returns `0`). Pre-context identity resolution works via service connection, and `withAuthenticatedDb` drops to `ROLE authenticated`, but Anvitha (`DB-01`) should add RLS policies to those 6 tables if non-service queries will read them.
  3. **DB-01 Composite FK:** `workspaces` / `crm_connections` / `workspace_members` lack a composite FK `(workspace_id, organization_id)`. Cross-tenant workspace mismatch is currently blocked in `DB-02` (`WORKSPACE_TENANT_MISMATCH`).

## Quick Handover Messages
- **To Anvitha (`DB-01`):** Share `docs/DB-01-ALIGNMENT-NOTES.md`.
- **To Balaji (`DB-07`):** Share `docs/FRONTEND-AUTH-CONTRACT.md` and `src/http/auth-middleware.ts`.
- **To Jaswanth (`DB-03`):** Wrap all `crm_connections` & `connection_credentials` queries inside `authService.withAuthenticatedDb(ctx, async (tx) => ...)` so `SET LOCAL ROLE authenticated` + `app.current_org_id` are enforced on every query.
- **To Mahalaxmi (`DB-06`) & Irshad (`DB-11`):** Run `npm test` (unit) and `DATABASE_URL=... npm run test:live` (live rolled-back Supabase RLS check) for QA evidence.
