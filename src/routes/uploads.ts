import express from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { authenticateToken, requireWriteAccess } from '../middleware/auth';

const router = express.Router();

// 画像の保存先フォルダを確保
const uploadDir = path.join(__dirname, '../../uploads');
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

// M-02: active/executable extensions are denied on upload (400).
const DENIED_EXTENSIONS = new Set([
  '.html', '.htm', '.svg', '.xml', '.php', '.js', '.mjs', '.exe', '.sh',
  '.jar', '.swf', '.xhtml',
]);

// Multer (ファイル受け取りツール) の設定
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => {
    // M-02: full-entropy random filename (was Date.now() + 0..1e9, guessable).
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, 'img_' + crypto.randomBytes(16).toString('hex') + ext);
  }
});
const upload = multer({
  storage,
  // M-02: per-file limit lowered from 500 MB to 100 MB.
  limits: { fileSize: 100 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (DENIED_EXTENSIONS.has(ext)) {
      (req as any).fileTypeDenied = true;
      cb(null, false);
      return;
    }
    cb(null, true);
  },
});

// 画像アップロード (APIキー不可)
router.post('/', authenticateToken, requireWriteAccess, upload.single('image'), (req, res) => {
  try {
    if ((req as any).fileTypeDenied) {
      return res.status(400).json({ error: 'このファイル形式はアップロードできません' });
    }
    if (!req.file) return res.status(400).json({ error: 'ファイルがありません' });
    // Defence in depth: re-check the stored extension.
    if (DENIED_EXTENSIONS.has(path.extname(req.file.filename).toLowerCase())) {
      fs.unlink(req.file.path, () => {});
      return res.status(400).json({ error: 'このファイル形式はアップロードできません' });
    }

    // フロントエンドからアクセスできる画像URLを組み立てて返す
    const fileUrl = `${req.protocol}://${req.get('host')}/uploads/${req.file.filename}`;
    res.status(201).json({ url: fileUrl, fileId: req.file.filename });
  } catch (error) {
    res.status(500).json({ error: 'アップロードエラー' });
  }
});

// 画像削除 (APIキー不可)
router.delete('/:filename', authenticateToken, requireWriteAccess, (req, res) => {
  try {
    // M-05: confine deletion to the upload dir — basename the parameter and
    // verify the resolved path stays inside it; reject separators/traversal.
    const raw = req.params.filename;
    if (raw.includes('/') || raw.includes('\\') || raw !== path.basename(raw)) {
      return res.status(400).json({ error: 'ファイル名が不正です' });
    }
    const filePath = path.resolve(uploadDir, raw);
    if (!filePath.startsWith(path.resolve(uploadDir) + path.sep)) {
      return res.status(400).json({ error: 'ファイル名が不正です' });
    }
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
    res.json({ message: '画像を削除しました' });
  } catch (error) {
    res.status(500).json({ error: '削除エラー' });
  }
});

export default router;
