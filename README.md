# OmniCRM `DB-02` — WorkOS Identity Mapping, Authenticated DB Access & Membership Authorization

Complete Day 1 deliverable for **Chakkada Tejesh (`DB-02`, Backend / WorkOS)**, aligned directly with Anvitha's `DB-01` Supabase Postgres schema.

## Structure
- `src/types/schema.ts` — TypeScript schema types & seeded role/permission constants matching `DB-01`
- `src/contracts/db02.contract.ts` — Typed `WorkOSIdentityRepository`, `WorkOSAuthService`, `WorkOSTokenVerifier`, and `AuthError` contract
- `src/db/pg-pool.adapter.ts` — `pg.Pool` adapter supporting Supabase transaction pooler
- `src/repositories/pg-identity.repository.ts` — Postgres queries for `users`, `organizations`, `organization_members`, `workspaces`, `workspace_members`, `role_permissions`, `permissions`, and `audit_logs`
- `src/services/workos-auth.service.ts` — Auth & fail-closed tenant/workspace/RBAC authorization + `withAuthenticatedDb` (`SET LOCAL ROLE authenticated` + `set_config('app.current_org_id', ...)`)
- `src/verifiers/workos-jwt.verifier.ts` — RS256 JWKS verifier for WorkOS tokens
- `src/http/auth-middleware.ts` — Cookie/Bearer extraction and safe DTO mapper (`DB-07` contract)
- `docs/DB-01-ALIGNMENT-NOTES.md` — Verified schema details & 3 RLS/FK gaps flagged for `DB-01`
- `docs/FRONTEND-AUTH-CONTRACT.md` — API & error state contract for `DB-07`
- `docs/TRACKER-UPDATE.md` — Ready-to-paste Day 1 EOD status & team messages

## Run Tests
```bash
# Unit & authorization contract tests (offline)
npm test

# Live Supabase RLS & repository integration test (rolled back cleanly; leaves 0 rows behind)
DATABASE_URL="postgresql://..." npm run test:live
```
