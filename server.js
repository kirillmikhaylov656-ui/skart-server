'use strict';

const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const Database = require('better-sqlite3');
const multer = require('multer');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

const PORT = process.env.PORT || 3000;
const MAX_FILE_MB = 25;
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const DB_FILE = path.join(__dirname, 'db.sqlite');

if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*' },
  maxHttpBufferSize: 30 * 1024 * 1024
});

app.use(cors());
app.use(express.json({ limit: '1mb' }));
app.use('/uploads', express.static(UPLOAD_DIR, { maxAge: '7d' }));
app.use(express.static(path.join(__dirname, 'public')));

const db = new Database(DB_FILE);
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  phone TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  pass TEXT NOT NULL,
  qr TEXT UNIQUE NOT NULL,
  avatar TEXT DEFAULT NULL,
  theme TEXT DEFAULT 'dark',
  last_seen INTEGER DEFAULT 0,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS friendships (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  a INTEGER NOT NULL,
  b INTEGER NOT NULL,
  created INTEGER NOT NULL,
  UNIQUE(a,b)
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  from_id INTEGER NOT NULL,
  to_id INTEGER NOT NULL,
  type TEXT NOT NULL,
  body TEXT,
  reply_to INTEGER DEFAULT NULL,
  edited INTEGER DEFAULT 0,
  deleted INTEGER DEFAULT 0,
  read_at INTEGER DEFAULT NULL,
  created INTEGER NOT NULL
);
`);

const now = () => Date.now();

const normalizePhone = (raw) => {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[^\d+]/g, '').replace(/^\+?/, '+').slice(0, 16);
};
const sanitizeText = (s, max = 4000) => {
  if (typeof s !== 'string') return '';
  return s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').slice(0, max).trim();
};

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOAD_DIR),
  filename: (_, f, cb) => {
    const ext = path.extname(f.originalname || '').toLowerCase().slice(0, 8) || '.bin';
    const safe = /^\.[a-z0-9]+$/.test(ext) ? ext : '.bin';
    cb(null, `${Date.now()}-${Math.random().toString(36).slice(2, 10)}${safe}`);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: MAX_FILE_MB * 1024 * 1024, files: 1 },
  fileFilter: (_, f, cb) => {
    const ok = /^(image|audio|video)\//.test(f.mimetype || '');
    cb(ok ? null : new Error('Неподдерживаемый тип файла'), ok);
  }
});

function auth(req, res, next) {
  const id =
    Number(req.headers['x-user-id']) ||
    Number(req.query.userId) ||
    Number(req.body?.userId);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(401).json({ error: 'Нужен X-User-Id' });
  }
  const u = db.prepare('SELECT id,name,phone FROM users WHERE id=?').get(id);
  if (!u) return res.status(401).json({ error: 'Пользователь не найден' });
  req.user = u;
  next();
}

app.get('/api/health', (_, res) => {
  res.json({ ok: true, uptime: process.uptime(), online: io.engine.clientsCount });
});

app.post('/api/register', (req, res) => {
  try {
    const name = sanitizeText(req.body?.name, 60);
    const phone = normalizePhone(req.body?.phone);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (name.length < 2) return res.status(400).json({ error: 'Имя минимум 2 символа' });
    if (phone.length < 8) return res.status(400).json({ error: 'Некорректный номер' });
    if (password.length < 4) return res.status(400).json({ error: 'Пароль минимум 4 символа' });

    const exists = db.prepare('SELECT id FROM users WHERE phone=?').get(phone);
    if (exists) return res.status(409).json({ error: 'Номер уже зарегистрирован' });

    const qr = 'SKART-' + Math.random().toString(36).slice(2, 10).toUpperCase();
    const info = db.prepare(
      'INSERT INTO users (phone,name,pass,qr,created) VALUES (?,?,?,?,?)'
    ).run(phone, name, password, qr, now());

    res.json({
      userId: info.lastInsertRowid,
      user: { id: info.lastInsertRowid, name, phone, qr, avatar: null, theme: 'dark' }
    });
  } catch (e) {
    console.error('register error:', e);
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

app.post('/api/login', (req, res) => {
  try {
    const phone = normalizePhone(req.body?.phone);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const u = db.prepare('SELECT * FROM users WHERE phone=?').get(phone);
    if (!u || u.pass !== password) {
      return res.status(400).json({ error: 'Неверный номер или пароль' });
    }
    res.json({
      userId: u.id,
      user: { id: u.id, name: u.name, phone: u.phone, qr: u.qr, avatar: u.avatar, theme: u.theme }
    });
  } catch (e) {
    console.error('login error:', e);
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

app.get('/api/me', auth, (req, res) => {
  const u = db.prepare(
    'SELECT id,name,phone,qr,avatar,theme,last_seen FROM users WHERE id=?'
  ).get(req.user.id);
  res.json(u);
});

app.patch('/api/me', auth, (req, res) => {
  const name = req.body?.name !== undefined ? sanitizeText(req.body.name, 60) : undefined;
  const theme = req.body?.theme === 'light' || req.body?.theme === 'dark' ? req.body.theme : undefined;
  const avatar = typeof req.body?.avatar === 'string' ? req.body.avatar.slice(0, 500) : undefined;

  const fields = [], values = [];
  if (name !== undefined && name.length >= 2) { fields.push('name=?'); values.push(name); }
  if (theme !== undefined) { fields.push('theme=?'); values.push(theme); }
  if (avatar !== undefined) { fields.push('avatar=?'); values.push(avatar); }
  if (!fields.length) return res.status(400).json({ error: 'Нет изменений' });

  values.push(req.user.id);
  db.prepare(`UPDATE users SET ${fields.join(', ')} WHERE id=?`).run(...values);
  res.json(db.prepare('SELECT id,name,phone,qr,avatar,theme,last_seen FROM users WHERE id=?').get(req.user.id));
});

// ---------- Друзья: по QR ----------
app.post('/api/friends/add', auth, (req, res) => {
  const qr = sanitizeText(req.body?.qr, 40);
  const target = db.prepare('SELECT id,name FROM users WHERE qr=?').get(qr);
  if (!target) return res.status(404).json({ error: 'QR-код не найден' });
  if (target.id === req.user.id) return res.status(400).json({ error: 'Это ваш QR' });

  const [a, b] = [req.user.id, target.id].sort((x, y) => x - y);
  db.prepare('INSERT OR IGNORE INTO friendships (a,b,created) VALUES (?,?,?)').run(a, b, now());

  io.to('user:' + target.id).emit('friends:update');
  io.to('user:' + req.user.id).emit('friends:update');
  res.json({ ok: true, friend: { id: target.id, name: target.name } });
});

// ---------- Друзья: по номеру телефона ----------
app.post('/api/friends/addByPhone', auth, (req, res) => {
  try {
    const phone = normalizePhone(req.body?.phone);
    if (phone.length < 8) return res.status(400).json({ error: 'Некорректный номер' });
    const target = db.prepare('SELECT id,name,phone FROM users WHERE phone=?').get(phone);
    if (!target) return res.status(404).json({ error: 'Пользователь с таким номером не найден' });
    if (target.id === req.user.id) return res.status(400).json({ error: 'Это ваш номер' });

    const [a, b] = [req.user.id, target.id].sort((x, y) => x - y);
    db.prepare('INSERT OR IGNORE INTO friendships (a,b,created) VALUES (?,?,?)').run(a, b, now());

    io.to('user:' + target.id).emit('friends:update');
    io.to('user:' + req.user.id).emit('friends:update');
    res.json({ ok: true, friend: { id: target.id, name: target.name } });
  } catch (e) {
    console.error('addByPhone error:', e);
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

app.get('/api/friends', auth, (req, res) => {
  const me = req.user.id;
  const rows = db.prepare(`
    SELECT u.id, u.name, u.phone, u.avatar, u.last_seen,
      (SELECT COUNT(*) FROM messages m
        WHERE m.from_id = u.id AND m.to_id = ? AND m.read_at IS NULL AND m.deleted = 0) AS unread,
      (SELECT body FROM messages m
        WHERE ((m.from_id = u.id AND m.to_id = ?) OR (m.from_id = ? AND m.to_id = u.id))
          AND m.deleted = 0 ORDER BY m.created DESC LIMIT 1) AS last_body,
      (SELECT type FROM messages m
        WHERE ((m.from_id = u.id AND m.to_id = ?) OR (m.from_id = ? AND m.to_id = u.id))
          AND m.deleted = 0 ORDER BY m.created DESC LIMIT 1) AS last_type,
      (SELECT created FROM messages m
        WHERE ((m.from_id = u.id AND m.to_id = ?) OR (m.from_id = ? AND m.to_id = u.id))
          AND m.deleted = 0 ORDER BY m.created DESC LIMIT 1) AS last_time
    FROM friendships f
    JOIN users u ON u.id = CASE WHEN f.a=? THEN f.b ELSE f.a END
    WHERE f.a=? OR f.b=?
  `).all(me, me, me, me, me, me, me, me, me, me);
  res.json(rows);
});

app.get('/api/messages/:peerId', auth, (req, res) => {
  const peer = Number(req.params.peerId);
  const me = req.user.id;
  if (!Number.isInteger(peer) || peer < 0) return res.status(400).json({ error: 'bad peer' });

  let rows;
  if (peer === 0) {
    rows = db.prepare('SELECT * FROM messages WHERE from_id=? AND to_id=0 ORDER BY created ASC LIMIT 500').all(me);
  } else {
    rows = db.prepare(`
      SELECT * FROM messages
      WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?)
      ORDER BY created ASC LIMIT 500
    `).all(me, peer, peer, me);
    db.prepare('UPDATE messages SET read_at=? WHERE from_id=? AND to_id=? AND read_at IS NULL').run(now(), peer, me);
  }
  res.json(rows);
});

app.post('/api/upload', auth, (req, res) => {
  upload.single('file')(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message || 'Ошибка загрузки' });
    if (!req.file) return res.status(400).json({ error: 'Файл не получен' });
    res.json({ url: '/uploads/' + req.file.filename, size: req.file.size });
  });
});

app.use('/api', (_, res) => res.status(404).json({ error: 'Не найдено' }));

const onlineUsers = new Map();

io.use((socket, next) => {
  const id = Number(socket.handshake.auth?.userId || socket.handshake.query?.userId);
  if (!Number.isInteger(id) || id <= 0) return next(new Error('Нужен userId'));
  const u = db.prepare('SELECT id,name FROM users WHERE id=?').get(id);
  if (!u) return next(new Error('Пользователь не найден'));
  socket.user = u;
  next();
});

io.on('connection', (socket) => {
  const uid = socket.user.id;
  socket.join('user:' + uid);

  if (!onlineUsers.has(uid)) onlineUsers.set(uid, new Set());
  onlineUsers.get(uid).add(socket.id);

  db.prepare('UPDATE users SET last_seen=? WHERE id=?').run(now(), uid);
  io.emit('presence', { userId: uid, online: true, last_seen: now() });

  socket.on('message:send', (payload, cb) => {
    try {
      const to = Number(payload?.to);
      const type = ['text', 'photo', 'voice', 'circle'].includes(payload?.type) ? payload.type : 'text';
      let body = typeof payload?.body === 'string' ? payload.body : '';
      const reply_to = Number.isInteger(payload?.reply_to) ? payload.reply_to : null;

      if (!Number.isInteger(to) || to < 0) return cb?.({ ok: false, error: 'bad recipient' });
      if (type === 'text') {
        body = sanitizeText(body, 4000);
        if (!body) return cb?.({ ok: false, error: 'Пустое сообщение' });
      } else {
        if (!body.startsWith('/uploads/')) return cb?.({ ok: false, error: 'bad url' });
        body = body.slice(0, 500);
      }

      const created = now();
      const info = db.prepare(
        'INSERT INTO messages (from_id,to_id,type,body,reply_to,created) VALUES (?,?,?,?,?,?)'
      ).run(uid, to, type, body, reply_to, created);

      const msg = {
        id: info.lastInsertRowid,
        from_id: uid,
        to_id: to,
        type,
        body,
        reply_to,
        edited: 0,
        deleted: 0,
        read_at: null,
        created
      };

      if (to !== 0 && to !== uid) io.to('user:' + to).emit('message:new', msg);
      io.to('user:' + uid).emit('message:new', msg);
      cb?.({ ok: true, id: msg.id });
    } catch (e) {
      console.error('send error:', e);
      cb?.({ ok: false, error: 'server' });
    }
  });

  socket.on('message:edit', ({ id, body }, cb) => {
    try {
      const text = sanitizeText(body, 4000);
      if (!text || !Number.isInteger(id)) return cb?.({ ok: false });
      const m = db.prepare('SELECT * FROM messages WHERE id=?').get(id);
      if (!m || m.from_id !== uid || m.deleted) return cb?.({ ok: false });
      db.prepare('UPDATE messages SET body=?, edited=1 WHERE id=?').run(text, id);
      const updated = db.prepare('SELECT * FROM messages WHERE id=?').get(id);
      io.to('user:' + updated.to_id).emit('message:update', updated);
      io.to('user:' + uid).emit('message:update', updated);
      cb?.({ ok: true });
    } catch { cb?.({ ok: false }); }
  });

  socket.on('message:delete', ({ id }, cb) => {
    try {
      const m = db.prepare('SELECT * FROM messages WHERE id=?').get(id);
      if (!m || m.from_id !== uid) return cb?.({ ok: false });
      db.prepare('UPDATE messages SET deleted=1, body=NULL WHERE id=?').run(id);
      const updated = db.prepare('SELECT * FROM messages WHERE id=?').get(id);
      io.to('user:' + m.to_id).emit('message:update', updated);
      io.to('user:' + uid).emit('message:update', updated);
      cb?.({ ok: true });
    } catch { cb?.({ ok: false }); }
  });

  socket.on('message:read', ({ peerId }) => {
    const peer = Number(peerId);
    if (!Number.isInteger(peer) || peer <= 0) return;
    db.prepare('UPDATE messages SET read_at=? WHERE from_id=? AND to_id=? AND read_at IS NULL')
      .run(now(), peer, uid);
    io.to('user:' + peer).emit('messages:read', { by: uid });
  });

  socket.on('typing', ({ to, on }) => {
    const peer = Number(to);
    if (!Number.isInteger(peer) || peer <= 0) return;
    io.to('user:' + peer).emit('typing', { from: uid, on: !!on });
  });

  socket.on('disconnect', () => {
    const set = onlineUsers.get(uid);
    if (set) {
      set.delete(socket.id);
      if (!set.size) {
        onlineUsers.delete(uid);
        db.prepare('UPDATE users SET last_seen=? WHERE id=?').run(now(), uid);
        io.emit('presence', { userId: uid, online: false, last_seen: now() });
      }
    }
  });
});

function shutdown() {
  console.log('\n⏻ Завершение...');
  io.close();
  server.close(() => {
    try { db.close(); } catch {}
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.listen(PORT, () => {
  console.log('🚀 СКаrТ (без ключей): http://localhost:' + PORT);
});
