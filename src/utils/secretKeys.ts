import crypto from 'crypto';

// ユーザ鍵（user_secret_keys.key_b64）の保全。
// 従来はユーザ鍵そのものを base64 で平文保存していたため、DB が漏れると
// 全ユーザの暗号文が復号可能になってしまう。これを避けるため、ユーザ鍵は
// DB の外にあるマスターキー（環境変数 MOTION_SECRET_MASTER_KEY）で
// ラップ（AES-256-GCM 暗号化）してから保存する。
// DB だけが漏れても、マスターキーが無ければユーザ鍵を取り出せない。
//
// 保存形式: "mw1:" + base64(nonce(12) || ciphertext || authTag(16))
// AAD には userId を使い、行の差し替え（他ユーザのラップ済み鍵への置換）を防ぐ。
// ユーザ鍵そのものは変えないので、既存の mv1 暗号文はそのまま復号できる。
// 旧形式（接頭辞なしの平文 base64）は読み取り時に新形式へ保存し直す（遅延移行）。

const WRAP_PREFIX = 'mw1:';
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

let cachedMasterKey: Buffer | null = null;

// マスターキーを環境変数から読み込む。未設定・形式不正なら例外を投げる。
// 呼び出し側（server.ts の起動処理）で受けて起動時エラーにすること。
export function loadMasterKey(): Buffer {
  if (cachedMasterKey) return cachedMasterKey;
  const raw = process.env.MOTION_SECRET_MASTER_KEY;
  if (!raw) {
    throw new Error('MOTION_SECRET_MASTER_KEY が設定されていません');
  }
  const key = Buffer.from(raw, 'base64');
  if (key.length !== 32) {
    throw new Error('MOTION_SECRET_MASTER_KEY は 32 バイトの base64 でなければなりません');
  }
  cachedMasterKey = key;
  return key;
}

// 起動時チェック用。マスターキーが使える状態でなければ例外を投げる。
export function assertMasterKeyConfigured(): void {
  loadMasterKey();
}

export function isWrappedKey(stored: string): boolean {
  return typeof stored === 'string' && stored.startsWith(WRAP_PREFIX);
}

export function wrapUserKey(userId: string, userKey: Buffer): string {
  const master = loadMasterKey();
  const nonce = crypto.randomBytes(NONCE_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', master, nonce);
  cipher.setAAD(Buffer.from(userId, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(userKey), cipher.final()]);
  const tag = cipher.getAuthTag();
  return WRAP_PREFIX + Buffer.concat([nonce, encrypted, tag]).toString('base64');
}

export function unwrapUserKey(userId: string, stored: string): Buffer {
  const master = loadMasterKey();
  const raw = Buffer.from(stored.slice(WRAP_PREFIX.length), 'base64');
  if (raw.length < NONCE_BYTES + TAG_BYTES + 1) {
    throw new Error('ラップ済みユーザ鍵の形式が不正です');
  }
  const nonce = raw.subarray(0, NONCE_BYTES);
  const tag = raw.subarray(raw.length - TAG_BYTES);
  const data = raw.subarray(NONCE_BYTES, raw.length - TAG_BYTES);
  const decipher = crypto.createDecipheriv('aes-256-gcm', master, nonce);
  decipher.setAAD(Buffer.from(userId, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}
