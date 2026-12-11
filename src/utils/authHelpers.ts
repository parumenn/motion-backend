import crypto from 'node:crypto';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { pool } from '../db';

// マイボード auth-utils.ts の Motion（JWT 方式）版。
// Motion にはセッション表が無いため、step-up 状態は users.last_stepup_at に持ち、
// JWT 認証のたびに DB の現在値と照合する（クライアント申告だけにしない）。

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function sha256hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 10);
}

export async function verifyPassword(hashStr: string, password: string): Promise<boolean> {
  try {
    return await bcrypt.compare(password, hashStr);
  } catch {
    return false;
  }
}

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 64;

export function validatePassword(password: unknown): string | null {
  if (typeof password !== 'string' || password.length < PASSWORD_MIN_LENGTH || password.length > PASSWORD_MAX_LENGTH) {
    return `パスワードは${PASSWORD_MIN_LENGTH}文字以上${PASSWORD_MAX_LENGTH}文字以内で設定してください`;
  }
  return null;
}

export function validateEmail(email: unknown): string | null {
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    return 'メールアドレスの形式が正しくありません';
  }
  return null;
}

export function normalizeEmail(email: unknown): string {
  return typeof email === 'string' ? email.trim().toLowerCase() : '';
}

// JWT 発行。token_version (tv) を含め、DB 側の version と一致しない JWT を失効扱いにする。
export async function issueTokenForUser(user: { id: string; email: string; role: string }): Promise<{ token: string; user: any }> {
  const { rows } = await pool.query(
    `SELECT id, email, role, status, token_version FROM users WHERE id = $1`,
    [user.id]
  );
  const u = rows[0] ?? { ...user, status: 'approved', token_version: 0 };
  const token = jwt.sign(
    { userId: u.id, email: u.email, role: u.role, tv: Number(u.token_version) },
    process.env.JWT_SECRET as string,
    { expiresIn: '7d' }
  );
  return {
    token,
    user: { id: u.id, email: u.email, role: u.role, status: u.status },
  };
}

// 全セッション失効: token_version を上げることで既存 JWT をすべて無効化する
export async function bumpTokenVersion(userId: string): Promise<void> {
  await pool.query(`UPDATE users SET token_version = token_version + 1 WHERE id = $1`, [userId]);
}

// ---- step-up 認証（マイボード assertStepUp / markStepUp 相当） ----
export const STEP_UP_WINDOW_MS = 5 * 60 * 1000;

export async function isStepUpFresh(userId: string, tokenFp?: string): Promise<boolean> {
  const { rows } = await pool.query(`SELECT last_stepup_at, last_stepup_token_fp FROM users WHERE id = $1`, [userId]);
  if (rows.length === 0 || !rows[0].last_stepup_at) return false;
  // step-up は再認証したトークン（セッション）本人だけに効かせる。
  // ユーザ単位で共有すると、別セッションを乗っ取った攻撃者が正規ユーザの
  // 再認証に相乗りできてしまうため、指紋が一致しない場合は fresh とみなさない。
  if (!tokenFp || !rows[0].last_stepup_token_fp || rows[0].last_stepup_token_fp !== tokenFp) return false;
  return Date.now() - new Date(rows[0].last_stepup_at).getTime() <= STEP_UP_WINDOW_MS;
}

export async function markStepUp(userId: string, tokenFp?: string): Promise<void> {
  await pool.query(`UPDATE users SET last_stepup_at = now(), last_stepup_token_fp = $2 WHERE id = $1`, [userId, tokenFp ?? null]);
}

export function fingerprintOfToken(token: string): string {
  return sha256hex(token || '');
}

// ---- セッション Cookie (SESS-07 / F1) ----
// Web UI の JWT は localStorage ではなく httpOnly Cookie で保持する。
// __Host- プレフィックスの要件: Secure, Path=/, Domain なし。
export const SESSION_COOKIE_NAME = '__Host-motion_session';
// JWT の有効期間 (issueTokenForUser の expiresIn: '7d') と一致させる
export const SESSION_COOKIE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;

export function parseCookies(req: any): Record<string, string> {
  const header = req?.headers?.['cookie'] as string | undefined;
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const raw = part.slice(idx + 1).trim();
    try { out[name] = decodeURIComponent(raw); } catch { out[name] = raw; }
  }
  return out;
}

export function getSessionCookieToken(req: any): string | null {
  const value = parseCookies(req)[SESSION_COOKIE_NAME];
  return value ? value : null;
}

// Bearer を優先し、無ければセッション Cookie を返す。認証元も返す。
export function getRequestCredential(req: any): { token: string | null; viaCookie: boolean } {
  const authHeader = req?.headers?.['authorization'] as string | undefined;
  const bearer = authHeader && authHeader.split(' ')[1];
  if (bearer) return { token: bearer, viaCookie: false };
  const cookieToken = getSessionCookieToken(req);
  if (cookieToken) return { token: cookieToken, viaCookie: true };
  return { token: null, viaCookie: false };
}

export function setSessionCookie(res: any, token: string): void {
  res.setHeader('Set-Cookie',
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_COOKIE_MAX_AGE_SECONDS}`);
}

export function clearSessionCookie(res: any): void {
  res.setHeader('Set-Cookie',
    `${SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`);
}

// JWT の指紋（チャレンジの発行元セッション紐付け用。マイボードの session_id 相当）
// Cookie 認証でも同じセッションとして扱えるよう Bearer / Cookie 両対応にする。
export function tokenFingerprint(req: any): string {
  const { token } = getRequestCredential(req);
  return sha256hex(token || '');
}
