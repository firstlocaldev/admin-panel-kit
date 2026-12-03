export class AuthError extends Error {
  code: 'invalid_credentials' | 'locked' | 'busy';
  retryAfterSec?: number;
}

export interface AdminUser {
  username: string;
  /** Output of hashPassword() */
  passwordHash: string;
  /** Base32 secret; when set, a TOTP code is required at login. */
  totpSecret?: string;
}

export interface AdminAuthOptions {
  /** At least 32 characters, 8 or more of them different. Signs session cookies. */
  secret: string;
  getUser: (username: string) => Promise<AdminUser | null>;
  maxFailures?: number;
  lockMs?: number;
  maxTrackedKeys?: number;
  sessionTtlSec?: number;
  cookieName?: string;
  /** Prefix the cookie name with __Host- (default true). */
  hostPrefix?: boolean;
  /** Failures of one login from all addresses per window before unknown addresses are refused (default 20). */
  userMaxFailures?: number;
  /** That window in ms (default 3600000). */
  userWindowMs?: number;
  /** Addresses of successful logins remembered per login (default 50). */
  maxKnownIps?: number;
  /** Password checks (scrypt) running at once (default 2). */
  maxParallelChecks?: number;
  /** Checks waiting in line before 'busy' (default 8). */
  maxQueuedChecks?: number;
  now?: () => number;
}

export interface Session {
  sub: string;
  iat: number;
  exp: number;
}

export interface AdminAuth {
  login(input: { username: string; password: string; totp?: string; ip?: string }): Promise<{ token: string; cookie: string }>;
  verify(token: string | null | undefined): Session | null;
  logoutCookie(): string;
  middleware(): (req: any, res: any, next: () => void) => void;
  trackedKeys(): number;
}

export function createAdminAuth(options: AdminAuthOptions): AdminAuth;
export function hashPassword(password: string, options?: { minLength?: number }): Promise<string>;
export function verifyPassword(password: string, stored: string): Promise<boolean>;
export function generateTotpSecret(): string;
export function totpCode(secret: string, timeMs?: number, options?: { digits?: number }): string;
export function verifyTotp(
  secret: string,
  code: string,
  options?: { window?: number; lastStep?: number; now?: number; digits?: number }
): number | null;
export function otpauthUri(input: { secret: string; account: string; issuer: string }): string;
export function base32Encode(buf: Buffer): string;
export function base32Decode(text: string): Buffer;
export function signSession(payload: { sub: string }, secret: string, options?: { ttlSec?: number; now?: number }): string;
export function verifySession(token: string, secret: string, options?: { now?: number }): Session | null;
export function sessionCookie(token: string, options?: { name?: string; maxAgeSec?: number; path?: string }): string;
export function clearSessionCookie(options?: { name?: string; path?: string }): string;
