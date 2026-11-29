import { createPublicKey, verify, type JsonWebKey, type KeyObject } from 'node:crypto';
import type { VerifiedWorkOSClaims, WorkOSTokenVerifier } from '../contracts/db02.contract.ts';

export interface WorkOSJwksVerifierConfig {
  clientId: string;
  /** Defaults to `https://api.workos.com/sso/jwks/<clientId>`. */
  jwksUrl?: string;
  /** Optional expected issuer (e.g. `https://api.workos.com/user_management/<clientId>`). */
  expectedIssuer?: string;
  /** Cache TTL for JWKS keys in milliseconds. Defaults to 300_000 (5 minutes). */
  cacheTtlMs?: number;
  /** Clock skew tolerance in seconds. Defaults to 30. */
  clockToleranceSec?: number;
}

interface JwtHeader {
  alg?: string;
  kid?: string;
  typ?: string;
}

interface WorkOSJwtPayload {
  sub?: string;
  org_id?: string;
  sid?: string;
  email?: string;
  email_verified?: boolean;
  first_name?: string;
  last_name?: string;
  iss?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
}

interface JwksResponse {
  keys: Array<JsonWebKey & { kid?: string; alg?: string; use?: string }>;
}

function decodeBase64UrlJson<T>(segment: string): T {
  const json = Buffer.from(segment, 'base64url').toString('utf8');
  return JSON.parse(json) as T;
}

/**
 * Verifies WorkOS RS256 JWTs against WorkOS JWKS using Node's built-in `node:crypto`.
 */
export class WorkOSJwksVerifier implements WorkOSTokenVerifier {
  private readonly jwksUrl: string;
  private readonly expectedIssuer?: string;
  private readonly cacheTtlMs: number;
  private readonly clockToleranceSec: number;
  private cachedKeys = new Map<string, KeyObject>();
  private cacheExpiresAt = 0;

  constructor(config: WorkOSJwksVerifierConfig) {
    if (!config.clientId) {
      throw new Error('WorkOS clientId is required for JWKS verification.');
    }
    this.jwksUrl = config.jwksUrl ?? `https://api.workos.com/sso/jwks/${config.clientId}`;
    this.expectedIssuer = config.expectedIssuer;
    this.cacheTtlMs = config.cacheTtlMs ?? 300_000;
    this.clockToleranceSec = config.clockToleranceSec ?? 30;
  }

  async verifySessionOrToken(token: string): Promise<VerifiedWorkOSClaims> {
    const parts = token.split('.');
    if (parts.length !== 3) {
      throw new Error('Malformed JWT.');
    }
    const [encodedHeader, encodedPayload, encodedSignature] = parts;
    const header = decodeBase64UrlJson<JwtHeader>(encodedHeader);
    if (header.alg !== 'RS256' || !header.kid) {
      throw new Error('Unsupported JWT algorithm or missing kid.');
    }

    const publicKey = await this.getSigningKey(header.kid);
    const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`, 'utf8');
    const signature = Buffer.from(encodedSignature, 'base64url');
    const isValid = verify('RSA-SHA256', signingInput, publicKey, signature);
    if (!isValid) {
      throw new Error('Invalid JWT signature.');
    }

    const payload = decodeBase64UrlJson<WorkOSJwtPayload>(encodedPayload);
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || nowSec >= payload.exp + this.clockToleranceSec) {
      throw new Error('JWT has expired.');
    }
    if (typeof payload.nbf === 'number' && nowSec + this.clockToleranceSec < payload.nbf) {
      throw new Error('JWT is not active yet.');
    }
    if (this.expectedIssuer && payload.iss !== this.expectedIssuer) {
      throw new Error('JWT issuer mismatch.');
    }
    if (!payload.sub || !payload.email) {
      throw new Error('JWT missing required user claims (sub, email).');
    }

    return {
      workosUserId: payload.sub,
      workosOrgId: payload.org_id ?? null,
      workosSessionId: payload.sid ?? payload.sub,
      email: payload.email,
      emailVerified: payload.email_verified ?? false,
      firstName: payload.first_name ?? null,
      lastName: payload.last_name ?? null,
      avatarUrl: null,
    };
  }

  private async getSigningKey(kid: string): Promise<KeyObject> {
    const now = Date.now();
    if (now < this.cacheExpiresAt && this.cachedKeys.has(kid)) {
      return this.cachedKeys.get(kid)!;
    }

    const response = await fetch(this.jwksUrl);
    if (!response.ok) {
      throw new Error(`Failed to fetch WorkOS JWKS (${response.status}).`);
    }
    const body = (await response.json()) as JwksResponse;
    const nextCache = new Map<string, KeyObject>();
    for (const jwk of body.keys ?? []) {
      if (jwk.kid) {
        nextCache.set(jwk.kid, createPublicKey({ key: jwk, format: 'jwk' }));
      }
    }
    this.cachedKeys = nextCache;
    this.cacheExpiresAt = now + this.cacheTtlMs;

    const key = this.cachedKeys.get(kid);
    if (!key) {
      throw new Error(`Signing key not found for kid=${kid}.`);
    }
    return key;
  }
}
