import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import './db';
import authRoutes from './routes/auth';
import pageRoutes from './routes/pages'; // ★追加
import uploadRoutes from './routes/uploads'; // ★追加
import apiKeyRoutes from './routes/apiKeys';
import secretRoutes from './routes/secrets';
import { assertMasterKeyConfigured } from './utils/secretKeys';
import passkeyRoutes from './routes/passkeys';
import { runMigrations } from './migrate';
import { startMailWorker, mailConfig } from './mail';

dotenv.config();

const app = express();
app.disable('x-powered-by');

// セキュリティヘッダー（ZAPスキャン 2026-11-17 対応）
// API は JSON 返却のみなので CSP は最も厳しい形にする。
// M-02: /uploads にも CSP を付ける（sandbox でアクティブコンテンツ化を防ぐ）。
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (req.path.startsWith('/uploads')) {
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  } else {
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  }
  if (req.path.startsWith('/api/')) {
    res.setHeader('Cache-Control', 'no-store');
  }
  next();
});
const PORT = process.env.PORT || 3000;

// CORS は自サイトのみに絞る（従来は無制限だった。APIキー利用はサーバ間通信で
// CORS の影響を受けないため、ブラウザ経由の利用だけを許可すれば足りる）
app.use(cors({ origin: mailConfig.publicBaseUrl }));
app.use(express.json());
// M-02: uploaded files are served as attachments under a sandboxed CSP so a
// stored file can never render as active content on this origin.
app.use('/uploads', express.static('uploads', {
  setHeaders: (res) => {
    res.setHeader('Content-Disposition', 'attachment');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('X-Content-Type-Options', 'nosniff');
  },
}));

app.use('/api/auth', authRoutes);
app.use('/api/auth', passkeyRoutes);
app.use('/api/pages', pageRoutes); // ★追加
app.use('/api/uploads', uploadRoutes); // ★追加
app.use('/api/api-keys', apiKeyRoutes);
app.use('/api/secrets', secretRoutes);

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'Motion Backend is running!' });
});

async function start() {
  // ユーザ鍵ラップ用のマスターキー（MOTION_SECRET_MASTER_KEY）が無い状態では
  // 絶対に起動しない。旧形式の平文保存へ黙って戻るフォールバックは設けない
  // （気付かないうちに鍵保全が無効化される事故を防ぐため）。
  try {
    assertMasterKeyConfigured();
  } catch (err) {
    console.error('❌ マスターキー設定エラー:', (err as Error).message);
    process.exit(1);
  }
  try {
    const applied = await runMigrations();
    if (applied.length > 0) console.log('📦 マイグレーション適用:', applied.join(', '));
  } catch (err) {
    console.error('❌ マイグレーション失敗:', err);
    process.exit(1);
  }
  startMailWorker();
  app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
  });
}

start();
