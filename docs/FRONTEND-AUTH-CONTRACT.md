# Frontend / Auth Contract (`DB-02` → `DB-07`)

For **S. Balaji (`DB-07` — Frontend / Auth)**, here is the backend auth contract exposed by `src/http/auth-middleware.ts`.

## 1. Session Transport (No `localStorage` Secrets)
- Session tokens are carried in an **`HttpOnly; Secure; SameSite=Lax` cookie** (`wos_session`) or server-to-server `Authorization: Bearer <token>`.
- The frontend **must never store** WorkOS access tokens, refresh tokens, or DB credentials in `localStorage` or `sessionStorage`.
- `SafeAuthContextDto` strips all tokens and returns only safe user, organization, workspace, and permission identifiers.

## 2. Endpoints & Response Shapes

### `GET /api/auth/me`
- **Headers (optional):** `x-organization-id: <uuid>` (must match the org in the verified WorkOS session, otherwise `403 ORG_MEMBERSHIP_DENIED`).
- **200 OK (`SafeAuthContextDto`):**
```json
{
  "user": {
    "id": "uuid",
    "email": "user@company.com",
    "firstName": "Tejesh",
    "lastName": "Chakkada",
    "avatarUrl": null
  },
  "organization": {
    "id": "99999991-1111-1111-1111-111111111111",
    "name": "Alpha Corp",
    "slug": "alpha-corp"
  },
  "orgRole": "member",
  "workspace": null,
  "permissions": ["crm:read"]
}
```

### `GET /api/workspaces/:workspaceId/context`
- Calls `authenticateHttpRequest(authService, req.headers, { workspaceId })`.
- Returns `SafeAuthContextDto` with `workspace` populated (`{ id, name, slug, role }`) and merged org + workspace `permissions`.

## 3. Refresh / Re-Login & Error States
All errors follow `HttpErrorBody`:
```json
{
  "error": {
    "code": "UNAUTHENTICATED",
    "message": "Invalid or expired WorkOS session.",
    "reauthenticate": true
  }
}
```

| HTTP | `error.code` | `reauthenticate` | UI Behavior |
|---|---|---|---|
| `401` | `UNAUTHENTICATED` | `true` | Clear client query cache and redirect to WorkOS login / silent refresh route |
| `403` | `USER_INACTIVE` | `false` | Show "Account disabled" screen |
| `403` | `ORG_NOT_FOUND` | `false` | Show "Organization not provisioned / select organization" state |
| `403` | `ORG_MEMBERSHIP_DENIED` | `false` | Show "Access denied for this organization" |
| `403` | `WORKSPACE_TENANT_MISMATCH` | `false` | Show "Workspace belongs to another organization" (cross-tenant blocked) |
| `403` | `WORKSPACE_ACCESS_DENIED` | `false` | Show "You are not a member of this workspace" |
| `403` | `PERMISSION_DENIED` | `false` | Disable or hide restricted action (e.g. `crm:connect`) |
