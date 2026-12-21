import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { promisify } from 'node:util'
import express from 'express'

const SESSION_MS = 30 * 24 * 60 * 60 * 1000
const WINDOW_MS = 15 * 60 * 1000
const MAX_ATTEMPTS = 20
const CRESTS = ['gryffindor', 'slytherin', 'ravenclaw', 'hufflepuff']
const PLACES = ['At Hogwarts', 'In Diagon Alley', 'In Hogsmeade', 'On the Hogwarts Express', 'In the Great Hall', 'In the library', 'On the Quidditch pitch', 'In the Forbidden Forest', 'At the Ministry', 'At the Burrow']
const MAX_FILE = 10 * 1024 * 1024
// Shown or played on the page. Anything else can only be downloaded.
const INLINE = ['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'audio/webm', 'audio/ogg', 'audio/mp4', 'audio/mpeg']
const MAX_PICTURE = 300 * 1024
const MAX_PHOTO = 2 * 1024 * 1024
const MAX_VIDEO = 30 * 1024 * 1024
const MAX_PENSIEVE = 100 * 1024 * 1024 // everything one person has in it at once
const MEMORY_MS = 24 * 60 * 60 * 1000
// shortcut: every caller sends to every other caller, add a media server before allowing bigger calls
const MAX_IN_CALL = 8
const GONE_MS = 20_000 // how long a caller may lose the live stream before leaving the call

const scryptAsync = promisify(scrypt)
const derive = (password, salt) =>
  scryptAsync(password, salt, 64, { N: 2 ** 16, r: 8, p: 2, maxmem: 2 ** 27 })

async function hashPassword(password) {
  const salt = randomBytes(16)
  return `${salt.toString('hex')}:${(await derive(password, salt)).toString('hex')}`
}

async function passwordMatches(password, stored) {
  const [salt, hash] = stored.split(':').map((part) => Buffer.from(part, 'hex'))
  return timingSafeEqual(await derive(password, salt), hash)
}

// Checked when the email is unknown, so both failures take the same time.
const DUMMY_HASH = await hashPassword(randomBytes(16).toString('hex'))

const sha256 = (text) => createHash('sha256').update(text).digest('hex')
const validName = (name) => name.length >= 2 && name.length <= 40
const validPassword = (password) => password.length >= 8 && password.length <= 128
const readToken = (req) => req.headers.cookie?.match(/(?:^|; )session=([\w-]+)/)?.[1] ?? ''
const cleanEmail = (value) => text(value).trim().toLowerCase()
const text = (value) => (typeof value === 'string' ? value : '')
const cookie = { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' }

function limiter(windowMs, max, keyOf, error) {
  const counts = new Map()
  setInterval(() => counts.clear(), windowMs).unref()
  return (req, res, next) => {
    const key = keyOf(req)
    const count = (counts.get(key) ?? 0) + 1
    counts.set(key, count)
    if (count <= max) return next()
    res.status(429).json({ error })
  }
}

const pairs = (word) => Array.from({ length: Math.max(word.length - 1, 0) }, (_, i) => word.slice(i, i + 2))

// 0 is no match. Exact address, then start of a name, then anywhere in it, then similar spelling.
export function matchScore(query, name, email) {
  name = name.toLowerCase()
  const words = name.split(/\s+/)
  if (email === query) return 4
  if (name.startsWith(query) || words.some((word) => word.startsWith(query))) return 3
  if (name.includes(query) || email.startsWith(query)) return 2
  const typed = pairs(query)
  const likeness = [name, ...words].map((word) => {
    const known = pairs(word)
    return (2 * typed.filter((pair) => known.includes(pair)).length) / (typed.length + known.length || 1)
  })
  const best = Math.max(...likeness)
  return best >= 0.5 ? best : 0
}

export function createApp(dbPath) {
  const db = new DatabaseSync(dbPath)
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY,
      sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      text TEXT NOT NULL,
      sent_at INTEGER NOT NULL,
      read_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS messages_sent ON messages (sender_id, recipient_id);
    CREATE INDEX IF NOT EXISTS messages_received ON messages (recipient_id, sender_id, read_at);
    CREATE TABLE IF NOT EXISTS rooms (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      crest TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS room_members (
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      room_id INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      last_read_id INTEGER NOT NULL,
      PRIMARY KEY (user_id, room_id)
    );
    CREATE INDEX IF NOT EXISTS members_by_room ON room_members (room_id);
    CREATE TABLE IF NOT EXISTS room_messages (
      id INTEGER PRIMARY KEY,
      room_id INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      text TEXT NOT NULL,
      sent_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS messages_by_room ON room_messages (room_id);
    CREATE TABLE IF NOT EXISTS files (
      id TEXT PRIMARY KEY,
      message_id INTEGER UNIQUE REFERENCES messages(id) ON DELETE CASCADE,
      room_message_id INTEGER UNIQUE REFERENCES room_messages(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      type TEXT NOT NULL,
      data BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS blocks (
      blocker_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      blocked_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      PRIMARY KEY (blocker_id, blocked_id)
    );
    CREATE TABLE IF NOT EXISTS retired_ids (id INTEGER PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS calls (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      caller_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      person_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      room_id INTEGER REFERENCES rooms(id) ON DELETE CASCADE,
      video INTEGER NOT NULL,
      started_at INTEGER NOT NULL,
      answered_at INTEGER,
      ended_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS call_people (
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      call_id INTEGER NOT NULL REFERENCES calls(id) ON DELETE CASCADE,
      state TEXT NOT NULL DEFAULT 'missed',
      PRIMARY KEY (user_id, call_id)
    );
    CREATE INDEX IF NOT EXISTS people_by_call ON call_people (call_id);
    CREATE TABLE IF NOT EXISTS reactions (
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      message_id INTEGER REFERENCES messages(id) ON DELETE CASCADE,
      room_message_id INTEGER REFERENCES room_messages(id) ON DELETE CASCADE,
      emoji TEXT NOT NULL,
      UNIQUE (message_id, user_id),
      UNIQUE (room_message_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS memories (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      text TEXT NOT NULL,
      photo BLOB,
      created_at INTEGER NOT NULL
    );
  `)

  // Columns that older databases lack.
  for (const [table, column, type] of [
    ['messages', 'deleted', 'INTEGER NOT NULL DEFAULT 0'],
    ['room_messages', 'deleted', 'INTEGER NOT NULL DEFAULT 0'],
    ['users', 'avatar', 'TEXT'],
    ['users', 'avatar_data', 'BLOB'],
    ['users', 'status', 'TEXT'],
    ['users', 'receipts', 'INTEGER NOT NULL DEFAULT 1'],
    ['messages', 'reply_to', 'INTEGER REFERENCES messages(id) ON DELETE SET NULL'],
    ['room_messages', 'reply_to', 'INTEGER REFERENCES room_messages(id) ON DELETE SET NULL'],
    // What the sender may know. Reading with receipts off sets read_at or last_read_id only.
    ['messages', 'seen', 'INTEGER NOT NULL DEFAULT 0'],
    ['room_members', 'seen_id', 'INTEGER NOT NULL DEFAULT 0'],
    ['messages', 'delivered', 'INTEGER NOT NULL DEFAULT 0'],
    ['room_members', 'delivered_id', 'INTEGER NOT NULL DEFAULT 0'],
    ['memories', 'type', 'TEXT'],
  ]) {
    if (!db.prepare('SELECT 1 FROM pragma_table_info(?) WHERE name = ?').get(table, column)) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${type}`)
    }
  }
  db.exec(`
    CREATE INDEX IF NOT EXISTS users_by_avatar ON users (avatar);
    CREATE INDEX IF NOT EXISTS replies ON messages (reply_to);
    CREATE INDEX IF NOT EXISTS room_replies ON room_messages (reply_to);
    CREATE INDEX IF NOT EXISTS undelivered ON messages (recipient_id) WHERE delivered = 0;
    UPDATE messages SET delivered = 1 WHERE delivered = 0 AND read_at IS NOT NULL;
  `)
  // Calls cut off by a restart. Nobody knows how long they lasted.
  db.exec('UPDATE calls SET ended_at = coalesce(answered_at, started_at) WHERE ended_at IS NULL')

  function startSession(res, userId) {
    const token = randomBytes(32).toString('base64url')
    db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now())
    db.prepare('INSERT INTO sessions VALUES (?, ?, ?)').run(sha256(token), userId, Date.now() + SESSION_MS)
    res.cookie('session', token, { ...cookie, maxAge: SESSION_MS })
  }

  // Keyed on the account, because every visitor shares one IP behind the Next.js proxy.
  // shortcut: counts live in this process and there is no per-IP limit, add both at the public proxy when deploying
  const limitAttempts = limiter(
    WINDOW_MS,
    MAX_ATTEMPTS,
    (req) => cleanEmail(req.body?.email).slice(0, 254),
    'Too many tries. The portrait has dozed off, so come back in 15 minutes.',
  )

  const app = express()
  app.disable('x-powered-by')
  app.use(['/api/register', '/api/login'], express.json({ limit: '10kb' }))

  app.post('/api/register', limitAttempts, async (req, res) => {
    const name = text(req.body?.name).trim()
    const email = text(req.body?.email).trim().toLowerCase()
    const password = text(req.body?.password)

    const fields = {}
    if (!validName(name)) fields.name = 'Use between 2 and 40 characters.'
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fields.email = 'Enter an email, like harry@hogwarts.example.'
    if (!validPassword(password)) fields.password = 'Use between 8 and 128 characters.'
    if (Object.keys(fields).length) return res.status(400).json({ fields })

    const hash = await hashPassword(password)
    try {
      // Never reuses the id of a deleted account, or a tab left open could write to a stranger.
      db.prepare(`
        INSERT INTO users (id, name, email, password_hash, created_at)
        VALUES ((SELECT coalesce(max(id), 0) + 1 FROM (SELECT id FROM users UNION ALL SELECT id FROM retired_ids)), ?, ?, ?, ?)
      `).run(name, email, hash, Date.now())
    } catch (err) {
      if (!err.message.includes('UNIQUE')) throw err
      return res.status(409).json({ fields: { email: 'This address already has an account. Log in instead.' } })
    }
    res.status(201).json({ name, email })
  })

  app.post('/api/login', limitAttempts, async (req, res) => {
    const email = text(req.body?.email).trim().toLowerCase()
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email)
    const matches = await passwordMatches(text(req.body?.password), user?.password_hash ?? DUMMY_HASH)
    if (!user || !matches) {
      return res.status(401).json({ error: 'The portrait stays shut. Check your email and password, then try again.' })
    }
    startSession(res, user.id)
    res.json({ name: user.name, email: user.email })
  })

  // Open live streams: response -> { userId, tokenHash, tab }
  // shortcut: only reaches people connected to this process, use a shared pub/sub before running more than one
  const streams = new Map()
  const push = (userId, event, tab) => {
    for (const [res, stream] of streams) {
      if (stream.userId === userId && (!tab || stream.tab === tab)) res.write(`data: ${JSON.stringify(event)}\n\n`)
    }
  }
  const isListening = (userId, tab) => [...streams.values()].some((stream) => stream.userId === userId && (!tab || stream.tab === tab))
  // Under the 30 seconds after which the Next.js proxy drops a silent connection.
  setInterval(() => {
    for (const res of streams.keys()) res.write(': still here\n\n')
  }, 15_000).unref()
  const closeStreams = (matches) => {
    for (const [res, stream] of streams) if (matches(stream)) res.end()
  }

  app.post('/api/logout', (req, res) => {
    const tokenHash = sha256(readToken(req))
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash)
    closeStreams((stream) => stream.tokenHash === tokenHash)
    res.clearCookie('session', cookie).sendStatus(204)
  })

  // Everything below needs a logged-in user.
  app.use('/api', (req, res, next) => {
    req.user = db
      .prepare('SELECT users.id, name, email, avatar, status, receipts FROM users JOIN sessions ON user_id = users.id WHERE token_hash = ? AND expires_at > ?')
      .get(sha256(readToken(req)), Date.now())
    if (!req.user) return res.status(401).json({ error: 'You have been logged out. Log in again.' })
    next()
  })
  app.use('/api/memories', express.json({ limit: '42mb' })) // a 30 MB video in base64
  app.use(express.json({ limit: '14mb' })) // a 10 MB parcel in base64

  const byUser = (req) => req.user.id
  const limitSending = limiter(60_000, 30, byUser, 'Your owl needs a rest. Try again in a minute.')
  const limitLookups = limiter(60_000, 200, byUser, 'That was a lot at once. Try again in a minute.')
  const limitPasswords = limiter(WINDOW_MS, MAX_ATTEMPTS, byUser, 'Too many tries. Come back in 15 minutes.')

  app.get('/api/me', (req, res) => res.json(req.user))

  app.get('/api/stream', (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform' })
    res.write(': connected\n\n')
    const tab = text(req.query.tab)
    streams.set(res, { userId: req.user.id, tokenHash: sha256(readToken(req)), tab })
    deliverWaiting(req.user)
    res.on('close', () => {
      streams.delete(res)
      setTimeout(() => {
        if (!isListening(req.user.id, tab)) dropFromCalls(req.user.id, (call, itsTab) => itsTab === tab)
      }, GONE_MS).unref()
    })
  })

  // A letter counts as delivered once a tab of its reader is connected. Tells the senders of those that were waiting.
  function deliverWaiting(user) {
    const from = db.prepare('UPDATE messages SET delivered = 1 WHERE recipient_id = ? AND delivered = 0 RETURNING sender_id AS id').all(user.id)
    for (const id of new Set(from.map((row) => row.id))) push(id, { person: publicPerson(user), refresh: true })
    const rooms = db.prepare('SELECT id, name, crest, delivered_id FROM rooms JOIN room_members ON room_id = rooms.id WHERE user_id = ?').all(user.id)
    for (const { delivered_id, ...room } of rooms) {
      const senders = db.prepare('SELECT DISTINCT sender_id AS id FROM room_messages WHERE room_id = ? AND id > ? AND sender_id <> ?').all(room.id, delivered_id, user.id)
      if (!senders.length) continue
      deliverToRoom(room.id, user.id)
      for (const { id } of senders) push(id, { room: { ...room, kind: 'room' }, refresh: true })
    }
  }
  const deliverToRoom = (roomId, userId) =>
    db.prepare('UPDATE room_members SET delivered_id = (SELECT coalesce(max(id), 0) FROM room_messages WHERE room_id = room_members.room_id) WHERE room_id = ? AND user_id = ?').run(roomId, userId)

  app.post('/api/account', (req, res) => {
    const name = text(req.body?.name).trim()
    if (!validName(name)) return res.status(400).json({ error: 'Use between 2 and 40 characters.' })
    db.prepare('UPDATE users SET name = ? WHERE id = ?').run(name, req.user.id)
    for (const id of contactsOf(req.user.id)) push(id, {})
    res.sendStatus(204)
  })

  app.post('/api/account/status', (req, res) => {
    const status = text(req.body?.status) || null
    if (status && !PLACES.includes(status)) return res.status(400).json({ error: 'That place is not on the map.' })
    db.prepare('UPDATE users SET status = ? WHERE id = ?').run(status, req.user.id)
    for (const id of contactsOf(req.user.id)) push(id, {})
    res.sendStatus(204)
  })

  app.post('/api/account/receipts', (req, res) => {
    db.prepare('UPDATE users SET receipts = ? WHERE id = ?').run(req.body?.on ? 1 : 0, req.user.id)
    res.sendStatus(204)
  })

  function setPicture(req, res, data) {
    db.prepare('UPDATE users SET avatar = ?, avatar_data = ? WHERE id = ?')
      .run(data && randomBytes(16).toString('hex'), data, req.user.id)
    for (const id of contactsOf(req.user.id)) push(id, {})
    res.sendStatus(204)
  }
  app.post('/api/account/picture', limitSending, (req, res) => {
    const data = Buffer.from(text(req.body?.data), 'base64')
    // The browser shrinks every picture to a small JPEG first.
    if (data.length > MAX_PICTURE || data.subarray(0, 3).toString('hex') !== 'ffd8ff') {
      return res.status(400).json({ error: 'That picture could not be used. Try another one.' })
    }
    setPicture(req, res, data)
  })
  app.delete('/api/account/picture', (req, res) => setPicture(req, res, null))

  app.get('/api/avatars/:id', (req, res) => {
    const row = db.prepare('SELECT avatar_data FROM users WHERE avatar = ?').get(req.params.id)
    if (!row) return res.status(404).json({ error: 'That portrait is gone.' })
    res.set({ 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, max-age=31536000, immutable' })
    res.type('image/jpeg').send(Buffer.from(row.avatar_data))
  })

  app.post('/api/account/delete', limitPasswords, async (req, res) => {
    const me = req.user.id
    const { password_hash } = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(me)
    if (!(await passwordMatches(text(req.body?.password), password_hash))) {
      return res.status(403).json({ error: 'That is not your password.' })
    }
    const contacts = contactsOf(me)
    dropFromCalls(me)
    for (const call of live.values()) if (call.person?.id === me) endCall(call)
    db.exec('BEGIN')
    try {
      db.prepare('INSERT OR IGNORE INTO retired_ids VALUES (?)').run(me)
      db.prepare('DELETE FROM users WHERE id = ?').run(me) // everything of theirs goes with them
      db.exec('DELETE FROM rooms WHERE NOT EXISTS (SELECT 1 FROM room_members WHERE room_id = rooms.id)')
      // Ids of deleted messages are used again, and new messages must not count as read.
      db.exec('UPDATE room_members SET last_read_id = min(last_read_id, (SELECT coalesce(max(id), 0) FROM room_messages))')
      db.exec('UPDATE room_members SET seen_id = min(seen_id, last_read_id), delivered_id = min(delivered_id, (SELECT coalesce(max(id), 0) FROM room_messages))')
      db.exec('COMMIT')
    } catch (err) {
      db.exec('ROLLBACK')
      throw err
    }
    closeStreams((stream) => stream.userId === me)
    for (const id of contacts) push(id, { gone: me })
    res.clearCookie('session', cookie).sendStatus(204)
  })

  app.post('/api/account/password', limitPasswords, async (req, res) => {
    const next = text(req.body?.next)
    if (!validPassword(next)) return res.status(400).json({ error: 'The new password needs between 8 and 128 characters.' })
    const { password_hash } = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id)
    if (!(await passwordMatches(text(req.body?.current), password_hash))) {
      return res.status(403).json({ error: 'That is not your current password.' })
    }
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(await hashPassword(next), req.user.id)
    const tokenHash = sha256(readToken(req))
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?').run(req.user.id, tokenHash)
    closeStreams((stream) => stream.userId === req.user.id && stream.tokenHash !== tokenHash)
    res.sendStatus(204)
  })

  // What other people may see of someone. The full address stays private.
  const publicPerson = ({ id, name, email, avatar, status }) => ({ id, name, email: email.replace(/^(.)[^@]*/, '$1•••'), avatar, status })
  const getPerson = (id) => db.prepare('SELECT id, name, email, avatar, status, receipts FROM users WHERE id = ?').get(Number(id) || 0)
  const hasBlocked = (blocker, blocked) =>
    !!db.prepare('SELECT 1 FROM blocks WHERE blocker_id = ? AND blocked_id = ?').get(blocker, blocked)

  // Everyone who has exchanged messages or shares a room with someone.
  const contactsOf = (userId) =>
    db
      .prepare(`
        SELECT recipient_id AS id FROM messages WHERE sender_id = :me
        UNION SELECT sender_id FROM messages WHERE recipient_id = :me
        UNION SELECT user_id FROM room_members WHERE room_id IN (SELECT room_id FROM room_members WHERE user_id = :me) AND user_id <> :me
      `)
      .all({ me: userId })
      .map((row) => row.id)

  // Finds someone the user may reach, or answers with the reason they cannot.
  function reachable(req, res, id) {
    const person = getPerson(id)
    if (person && hasBlocked(req.user.id, person.id)) {
      res.status(403).json({ error: `You have blocked ${person.name}. Unblock them first.` })
    } else if (!person || person.id === req.user.id || hasBlocked(person.id, req.user.id)) {
      res.status(404).json({ error: 'No owl can reach them.' })
    } else return person
  }

  // shortcut: scores every account on each search, add an indexed search when there are tens of thousands
  db.function('match_score', matchScore)
  app.post('/api/people/search', limitLookups, (req, res) => {
    const q = text(req.body?.q).trim().toLowerCase().slice(0, 254)
    if (!q) return res.json([])
    const rows = db
      .prepare(`
        SELECT id, name, email, avatar, match_score(:q, name, email) AS score FROM users
        WHERE id <> :me AND score > 0 AND NOT EXISTS (
          SELECT 1 FROM blocks WHERE (blocker_id = :me AND blocked_id = users.id) OR (blocker_id = users.id AND blocked_id = :me)
        )
        ORDER BY score DESC, name LIMIT 8
      `)
      .all({ q, me: req.user.id })
    res.json(rows.map(publicPerson))
  })

  app.get('/api/blocks', (req, res) => {
    res.json(db.prepare('SELECT id, name, email, avatar FROM users JOIN blocks ON blocked_id = id WHERE blocker_id = ? ORDER BY name').all(req.user.id).map(publicPerson))
  })
  app.post('/api/blocks/:personId', (req, res) => {
    const person = getPerson(req.params.personId)
    if (!person || person.id === req.user.id) return res.status(404).json({ error: 'There is nobody to block.' })
    db.prepare('INSERT OR IGNORE INTO blocks VALUES (?, ?)').run(req.user.id, person.id)
    for (const call of live.values()) {
      const pair = [call.caller, call.person?.id]
      if (pair.includes(req.user.id) && pair.includes(person.id)) endCall(call)
    }
    res.sendStatus(204)
  })
  app.delete('/api/blocks/:personId', (req, res) => {
    db.prepare('DELETE FROM blocks WHERE blocker_id = ? AND blocked_id = ?').run(req.user.id, Number(req.params.personId) || 0)
    res.sendStatus(204)
  })

  // Reads { text, file: { name, type, data } } from the body, or answers with what is wrong.
  function readLetter(req, res) {
    const body = text(req.body?.text).trim()
    const file = req.body?.file
    const data = Buffer.from(text(file?.data), 'base64')
    let error
    if (body.length > 2000 || (!body && !file)) error = 'A letter needs between 1 and 2000 characters.'
    else if (file && !data.length) error = 'That parcel is empty.'
    else if (data.length > MAX_FILE) error = 'That parcel is too heavy. The limit is 10 MB.'
    if (error) return res.status(400).json({ error }) && undefined
    return {
      body,
      file: file && {
        name: text(file.name).replace(/[\p{Cc}\p{Cf}]/gu, '').slice(0, 200) || 'parcel',
        type: INLINE.includes(file.type) ? file.type : 'application/octet-stream',
        data,
      },
    }
  }

  // shortcut: parcels live in the database with no total limit per person, move to file storage with a quota as it grows
  function saveLetter(insert, fileColumn, { body, file }, replyTo) {
    const sentAt = Date.now()
    db.exec('BEGIN')
    try {
      const id = Number(insert(body, sentAt).lastInsertRowid)
      const message = { id, text: body, sentAt, deleted: 0, replyTo }
      if (file) {
        const fileId = randomBytes(16).toString('hex')
        db.prepare(`INSERT INTO files (id, ${fileColumn}, name, type, data) VALUES (?, ?, ?, ?, ?)`).run(fileId, id, file.name, file.type, file.data)
        Object.assign(message, { fileId, fileName: file.name, fileType: file.type, fileSize: file.data.length })
      }
      db.exec('COMMIT')
      return message
    } catch (err) {
      db.exec('ROLLBACK')
      throw err
    }
  }

  // Adds the quoted letter and the reactions, in a form that is the same for every reader.
  function dress(table, messages) {
    const column = table === 'messages' ? 'message_id' : 'room_message_id'
    const quoted = db.prepare(`
      SELECT quoted.id, text, deleted, name AS "from", sender_id AS fromId, (SELECT type FROM files WHERE ${column} = quoted.id) AS parcel
      FROM ${table} AS quoted JOIN users ON users.id = sender_id WHERE quoted.id = ?
    `)
    const reactions = db.prepare(`SELECT emoji, name, user_id AS userId FROM reactions JOIN users ON users.id = user_id WHERE ${column} = ? ORDER BY reactions.rowid`)
    return messages.map((message) => ({
      ...message,
      reply: message.replyTo ? quoted.get(message.replyTo) : undefined,
      reactions: reactions.all(message.id),
    }))
  }

  // A letter that can be answered or reacted to, only from inside its own chat.
  const pairLetter = (me, person, id) =>
    db
      .prepare('SELECT id FROM messages WHERE id = :id AND deleted = 0 AND ((sender_id = :me AND recipient_id = :person) OR (sender_id = :person AND recipient_id = :me))')
      .get({ id: Number(id) || 0, me, person })?.id
  const roomLetter = (roomId, id) =>
    db.prepare('SELECT id FROM room_messages WHERE id = ? AND deleted = 0 AND room_id = ?').get(Number(id) || 0, roomId)?.id
  const LOST = 'That letter has been burned.'

  // One reaction per person and letter. No emoji takes it back. Returns whether anything was saved.
  function react(req, res, column, id) {
    const { emoji } = req.body ?? {}
    if (!id) return res.status(404).json({ error: LOST }) && false
    if (emoji && !/^\p{RGI_Emoji}$/v.test(text(emoji))) return res.status(400).json({ error: 'React with a single emoji.' }) && false
    if (emoji) {
      db.prepare(`INSERT INTO reactions (user_id, ${column}, emoji) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET emoji = excluded.emoji`).run(req.user.id, id, emoji)
    } else db.prepare(`DELETE FROM reactions WHERE user_id = ? AND ${column} = ?`).run(req.user.id, id)
    res.sendStatus(204)
    return true
  }

  const FILE_COLUMNS = 'files.id AS fileId, files.name AS fileName, type AS fileType, length(data) AS fileSize'

  // Safari only plays sound and video that it can fetch in pieces.
  function sendInPieces(req, res, data) {
    res.set('Accept-Ranges', 'bytes')
    const range = req.range(data.length)
    if (range === -1) return res.status(416).set('Content-Range', `bytes */${data.length}`).end()
    if (range?.type !== 'bytes') return res.send(data)
    const [{ start, end }] = range
    res.status(206).set('Content-Range', `bytes ${start}-${end}/${data.length}`).send(data.subarray(start, end + 1))
  }

  app.get('/api/files/:id', (req, res) => {
    const file = db
      .prepare(`
        SELECT name, type, data FROM files
        LEFT JOIN messages ON messages.id = message_id
        LEFT JOIN room_messages ON room_messages.id = room_message_id
        WHERE files.id = :id AND (
          messages.sender_id = :me OR recipient_id = :me OR room_id IN (SELECT room_id FROM room_members WHERE user_id = :me)
        )
      `)
      .get({ id: req.params.id, me: req.user.id })
    if (!file) return res.status(404).json({ error: 'That parcel is gone.' })
    // Uploaded files must never run as a page on this site.
    res.set({ 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox", 'Cache-Control': 'private, max-age=3600', ETag: `"${req.params.id}"` })
    if (!INLINE.includes(file.type)) res.attachment(file.name)
    res.type(file.type)
    sendInPieces(req, res, Buffer.from(file.data))
  })

  app.get('/api/conversations', (req, res) => {
    const rows = db
      .prepare(`
        SELECT users.id, name, email, avatar, status, text, sent_at AS sentAt, sender_id = :me AS mine, deleted,
          (SELECT type FROM files WHERE message_id = last) AS parcel,
          (SELECT count(*) FROM messages WHERE sender_id = users.id AND recipient_id = :me AND read_at IS NULL AND deleted = 0) AS unread
        FROM (
          SELECT max(id) AS last, iif(sender_id = :me, recipient_id, sender_id) AS person
          FROM messages WHERE sender_id = :me OR recipient_id = :me GROUP BY person
        )
        JOIN messages ON messages.id = last
        JOIN users ON users.id = person
        ORDER BY last DESC
      `)
      .all({ me: req.user.id })
    res.json(rows.map((row) => ({ ...row, ...publicPerson(row) })))
  })

  // shortcut: only the latest 200 messages of a conversation can be read back, add paging when people reach that
  app.get('/api/messages/:personId', (req, res) => {
    const rows = db
      .prepare(`
        SELECT messages.id, text, sent_at AS sentAt, sender_id = :me AS mine, deleted, reply_to AS replyTo, delivered, seen AND :receipts AS seen, ${FILE_COLUMNS}
        FROM messages LEFT JOIN files ON message_id = messages.id
        WHERE (sender_id = :me AND recipient_id = :person) OR (sender_id = :person AND recipient_id = :me)
        ORDER BY messages.id DESC LIMIT 200
      `)
      .all({ me: req.user.id, person: Number(req.params.personId) || 0, receipts: req.user.receipts })
    res.json(dress('messages', rows.reverse()))
  })

  app.post('/api/messages/:personId/read', (req, res) => {
    const person = getPerson(req.params.personId)
    if (!person) return res.sendStatus(204)
    // Receipts only work between two people who both have them on.
    const seen = req.user.receipts && person.receipts && !hasBlocked(req.user.id, person.id) ? 1 : 0
    const { changes } = db
      .prepare('UPDATE messages SET read_at = ?, delivered = 1, seen = ? WHERE sender_id = ? AND recipient_id = ? AND read_at IS NULL')
      .run(Date.now(), seen, person.id, req.user.id)
    if (seen && changes) push(person.id, { person: publicPerson(req.user), refresh: true })
    res.sendStatus(204)
  })

  // Tells both people about a new or changed message and returns the sender's view of it.
  function pushToPair(req, person, message) {
    push(person.id, { person: publicPerson(req.user), message: { ...message, mine: 0 } })
    const own = { person: publicPerson(person), message: { ...message, mine: 1 } }
    push(req.user.id, own)
    return own
  }

  app.post('/api/messages/:personId', limitSending, (req, res) => {
    const letter = readLetter(req, res)
    const person = letter && reachable(req, res, req.params.personId)
    if (!person) return
    const replyTo = req.body.replyTo ? pairLetter(req.user.id, person.id, req.body.replyTo) : null
    if (replyTo === undefined) return res.status(404).json({ error: LOST })
    const delivered = isListening(person.id) ? 1 : 0
    const insert = (body, sentAt) =>
      db.prepare('INSERT INTO messages (sender_id, recipient_id, text, sent_at, reply_to, delivered) VALUES (?, ?, ?, ?, ?, ?)').run(req.user.id, person.id, body, sentAt, replyTo, delivered)
    const [message] = dress('messages', [saveLetter(insert, 'message_id', letter, replyTo)])
    res.status(201).json(pushToPair(req, person, { ...message, delivered }))
  })

  app.post('/api/messages/:personId/:id/reaction', limitLookups, (req, res) => {
    const person = reachable(req, res, req.params.personId)
    if (!person || !react(req, res, 'message_id', pairLetter(req.user.id, person.id, req.params.id))) return
    push(person.id, { person: publicPerson(req.user), refresh: true })
    push(req.user.id, { person: publicPerson(person), refresh: true })
  })

  // The row stays so ids and read positions keep their meaning. Its words and parcel are gone for good.
  app.delete('/api/messages/:personId/:id', (req, res) => {
    const id = Number(req.params.id) || 0
    const person = getPerson(req.params.personId)
    const row = db
      .prepare("UPDATE messages SET text = '', deleted = 1 WHERE id = ? AND sender_id = ? AND recipient_id = ? RETURNING sent_at AS sentAt")
      .get(id, req.user.id, person?.id ?? 0)
    if (!row) return res.status(404).json({ error: 'You can only burn letters you wrote.' })
    db.prepare('DELETE FROM files WHERE message_id = ?').run(id)
    db.prepare('DELETE FROM reactions WHERE message_id = ?').run(id)
    res.json(pushToPair(req, person, { id, text: '', sentAt: row.sentAt, deleted: 1 }))
  })

  app.get('/api/rooms', (req, res) => {
    const rows = db
      .prepare(`
        SELECT rooms.id, rooms.name, crest, 'room' AS kind, text, sender.name AS "from", sender_id = :me AS mine, deleted,
          coalesce(sent_at, rooms.created_at) AS sentAt,
          (SELECT type FROM files WHERE room_message_id = latest.id) AS parcel,
          (SELECT group_concat(name, ', ') FROM users JOIN room_members ON user_id = users.id WHERE room_id = rooms.id) AS people,
          (SELECT count(*) FROM room_messages WHERE room_id = rooms.id AND id > last_read_id AND sender_id <> :me AND deleted = 0) AS unread
        FROM room_members
        JOIN rooms ON rooms.id = room_members.room_id
        LEFT JOIN room_messages AS latest ON latest.id = (SELECT max(id) FROM room_messages WHERE room_id = rooms.id)
        LEFT JOIN users AS sender ON sender.id = sender_id
        WHERE user_id = :me
        ORDER BY sentAt DESC
      `)
      .all({ me: req.user.id })
    res.json(rows.map((row) => ({ ...row, calling: roomCall(row.id)?.video }))) // undefined when nobody is in a call
  })

  const addMember = (userId, roomId) =>
    db.prepare('INSERT OR IGNORE INTO room_members (user_id, room_id, last_read_id, delivered_id) SELECT ?, ?, coalesce(max(id), 0), coalesce(max(id), 0) FROM room_messages WHERE room_id = ?')
      .run(userId, roomId, roomId).changes
  // Whether everyone else in the room has a letter. Null when nobody else is there.
  const DELIVERED_TO_ALL = '(SELECT min(delivered_id) FROM room_members WHERE room_id = :room AND user_id <> :me) >= room_messages.id'
  const pushToRoom = (room, event) => {
    for (const { user_id } of db.prepare('SELECT user_id FROM room_members WHERE room_id = ?').all(room.id)) push(user_id, event(user_id))
  }

  app.post('/api/rooms', limitSending, (req, res) => {
    const name = text(req.body?.name).trim()
    const { crest } = req.body ?? {}
    if (!validName(name)) return res.status(400).json({ error: 'Name the room with 2 to 40 characters.' })
    if (!CRESTS.includes(crest)) return res.status(400).json({ error: 'Choose one of the four crests.' })
    const id = Number(db.prepare('INSERT INTO rooms (name, crest, created_at) VALUES (?, ?, ?)').run(name, crest, Date.now()).lastInsertRowid)
    addMember(req.user.id, id)
    const room = { id, name, crest, kind: 'room' }
    push(req.user.id, { room })
    res.status(201).json(room)
  })

  const roomOf = (roomId, userId) =>
    db
      .prepare("SELECT id, name, crest, 'room' AS kind FROM rooms JOIN room_members ON room_id = rooms.id WHERE rooms.id = ? AND user_id = ?")
      .get(Number(roomId) || 0, userId)

  // Everything under a room needs the user to be a member of it.
  app.use('/api/rooms/:roomId', (req, res, next) => {
    req.room = roomOf(req.params.roomId, req.user.id)
    if (!req.room) return res.status(404).json({ error: 'You are not in that common room.' })
    next()
  })

  // In the order they joined. The first one keeps the keys, so a room always has a keeper.
  const membersOf = (roomId) =>
    db
      .prepare('SELECT id, name, email, avatar, status FROM room_members JOIN users ON id = user_id WHERE room_id = ? ORDER BY room_members.rowid')
      .all(roomId)
      .map(publicPerson)

  app.get('/api/rooms/:roomId/members', (req, res) => res.json(membersOf(req.room.id)))

  app.delete('/api/rooms/:roomId/members/:personId', (req, res) => {
    const members = membersOf(req.room.id)
    if (members[0].id !== req.user.id) return res.status(403).json({ error: `Only ${members[0].name} can remove people from this room.` })
    const person = members.slice(1).find((member) => member.id === Number(req.params.personId))
    if (!person) return res.status(404).json({ error: 'They are not in this room.' })
    removeMember(req.room, person.id)
    push(person.id, { room: req.room, removedBy: req.user.name })
    res.sendStatus(204)
  })

  function removeMember(room, userId) {
    dropFromCalls(userId, (call) => call.room?.id === room.id)
    db.prepare('DELETE FROM room_members WHERE room_id = ? AND user_id = ?').run(room.id, userId)
    pushToRoom(room, () => ({ room }))
  }

  app.post('/api/rooms/:roomId/members/:personId', limitSending, (req, res) => {
    const person = reachable(req, res, req.params.personId)
    if (!person) return
    if (!addMember(person.id, req.room.id)) return res.status(409).json({ error: `${person.name} is already in this room.` })
    pushToRoom(req.room, (userId) => ({ room: req.room, invitedBy: userId === person.id ? req.user.name : undefined }))
    res.sendStatus(204)
  })

  app.post('/api/rooms/:roomId/leave', (req, res) => {
    removeMember(req.room, req.user.id)
    db.prepare('DELETE FROM rooms WHERE id = ? AND NOT EXISTS (SELECT 1 FROM room_members WHERE room_id = rooms.id)').run(req.room.id)
    push(req.user.id, { room: req.room })
    res.sendStatus(204)
  })

  // shortcut: only the latest 200 messages, as in one-to-one conversations above
  app.get('/api/rooms/:roomId/messages', (req, res) => {
    const rows = db
      .prepare(`
        SELECT room_messages.id, text, sent_at AS sentAt, sender_id = :me AS mine, deleted, users.name AS "from", sender_id AS fromId, avatar, reply_to AS replyTo, ${DELIVERED_TO_ALL} AS delivered,
          iif(:receipts AND sender_id = :me, (SELECT count(*) FROM room_members WHERE room_id = :room AND user_id <> :me AND seen_id >= room_messages.id), 0) AS seen,
          ${FILE_COLUMNS}
        FROM room_messages JOIN users ON users.id = sender_id LEFT JOIN files ON room_message_id = room_messages.id
        WHERE room_id = :room ORDER BY room_messages.id DESC LIMIT 200
      `)
      .all({ me: req.user.id, room: req.room.id, receipts: req.user.receipts })
    res.json(dress('room_messages', rows.reverse()))
  })

  app.post('/api/rooms/:roomId/messages/read', (req, res) => {
    db.prepare('UPDATE room_members SET last_read_id = (SELECT coalesce(max(id), 0) FROM room_messages WHERE room_id = ?) WHERE room_id = ? AND user_id = ?')
      .run(req.room.id, req.room.id, req.user.id)
    deliverToRoom(req.room.id, req.user.id)
    if (req.user.receipts) {
      const { seen_id } = db.prepare('SELECT seen_id FROM room_members WHERE room_id = ? AND user_id = ?').get(req.room.id, req.user.id)
      // shortcut: one position per person, so the next receipt also covers what was read while receipts were off, store reads per message if that matters
      db.prepare('UPDATE room_members SET seen_id = last_read_id WHERE room_id = ? AND user_id = ?').run(req.room.id, req.user.id)
      const senders = db
        .prepare('SELECT DISTINCT sender_id AS id FROM room_messages JOIN users ON users.id = sender_id WHERE room_id = ? AND room_messages.id > ? AND sender_id <> ? AND receipts = 1')
        .all(req.room.id, seen_id, req.user.id)
      for (const { id } of senders) push(id, { room: req.room, refresh: true })
    }
    res.sendStatus(204)
  })

  function pushRoomMessage(req, message) {
    const event = (userId) => ({
      room: req.room,
      message: { ...message, mine: userId === req.user.id ? 1 : 0, from: req.user.name, fromId: req.user.id, avatar: req.user.avatar },
    })
    pushToRoom(req.room, event)
    return event(req.user.id)
  }

  app.post('/api/rooms/:roomId/messages', limitSending, (req, res) => {
    const letter = readLetter(req, res)
    if (!letter) return
    const replyTo = req.body.replyTo ? roomLetter(req.room.id, req.body.replyTo) : null
    if (replyTo === undefined) return res.status(404).json({ error: LOST })
    const insert = (body, sentAt) =>
      db.prepare('INSERT INTO room_messages (room_id, sender_id, text, sent_at, reply_to) VALUES (?, ?, ?, ?, ?)').run(req.room.id, req.user.id, body, sentAt, replyTo)
    const [message] = dress('room_messages', [saveLetter(insert, 'room_message_id', letter, replyTo)])
    for (const { id } of membersOf(req.room.id)) if (isListening(id)) deliverToRoom(req.room.id, id)
    const { delivered } = db.prepare(`SELECT ${DELIVERED_TO_ALL} AS delivered FROM room_messages WHERE id = :id`).get({ room: req.room.id, me: req.user.id, id: message.id })
    res.status(201).json(pushRoomMessage(req, { ...message, delivered }))
  })

  app.post('/api/rooms/:roomId/messages/:id/reaction', limitLookups, (req, res) => {
    if (react(req, res, 'room_message_id', roomLetter(req.room.id, req.params.id))) pushToRoom(req.room, () => ({ room: req.room, refresh: true }))
  })

  app.delete('/api/rooms/:roomId/messages/:id', (req, res) => {
    const id = Number(req.params.id) || 0
    const row = db
      .prepare("UPDATE room_messages SET text = '', deleted = 1 WHERE id = ? AND sender_id = ? AND room_id = ? RETURNING sent_at AS sentAt")
      .get(id, req.user.id, req.room.id)
    if (!row) return res.status(404).json({ error: 'You can only burn letters you wrote.' })
    db.prepare('DELETE FROM files WHERE room_message_id = ?').run(id)
    db.prepare('DELETE FROM reactions WHERE room_message_id = ?').run(id)
    res.json(pushRoomMessage(req, { id, text: '', sentAt: row.sentAt, deleted: 1 }))
  })

  // The Pensieve: memories that everyone their owner has written to can see for 24 hours.
  const fadeMemories = () => db.prepare('DELETE FROM memories WHERE created_at <= ?').run(Date.now() - MEMORY_MS)
  fadeMemories()
  setInterval(fadeMemories, 60_000).unref()
  const VISIBLE_MEMORY = `created_at > :since AND (user_id = :me OR (
    EXISTS (SELECT 1 FROM messages WHERE sender_id = user_id AND recipient_id = :me)
    AND NOT EXISTS (SELECT 1 FROM blocks WHERE (blocker_id = :me AND blocked_id = user_id) OR (blocker_id = user_id AND blocked_id = :me))
  ))`
  const memoryView = (req) => ({ me: req.user.id, since: Date.now() - MEMORY_MS })
  function pushMemories(me) {
    push(me, { memories: true })
    for (const { id } of db.prepare('SELECT DISTINCT recipient_id AS id FROM messages WHERE sender_id = ?').all(me)) {
      if (!hasBlocked(id, me) && !hasBlocked(me, id)) push(id, { memories: true })
    }
  }

  app.get('/api/memories', (req, res) => {
    const rows = db
      .prepare(`
        SELECT memories.id AS memoryId, text, iif(photo IS NULL, NULL, coalesce(type, 'image/jpeg')) AS type, memories.created_at AS sentAt, users.id, name, email, avatar
        FROM (SELECT * FROM memories WHERE ${VISIBLE_MEMORY}) AS memories JOIN users ON users.id = user_id ORDER BY memories.id
      `)
      .all(memoryView(req))
    res.json(rows.map(({ memoryId, text, type, sentAt, ...person }) => ({
      id: memoryId, text, type, sentAt, fadesIn: sentAt + MEMORY_MS - Date.now(), person: publicPerson(person),
    })))
  })

  app.get('/api/memories/:id/media', (req, res) => {
    const row = db.prepare(`SELECT photo, coalesce(type, 'image/jpeg') AS type FROM memories WHERE id = :id AND photo IS NOT NULL AND ${VISIBLE_MEMORY}`).get({ ...memoryView(req), id: Number(req.params.id) || 0 })
    if (!row) return res.status(404).json({ error: 'That memory has faded.' })
    res.set({ 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' }) // a faded memory must not linger
    res.type(row.type)
    sendInPieces(req, res, Buffer.from(row.photo))
  })

  // Judged by the first bytes, not by what the sender calls it. Photos arrive as JPEG, because the browser converts them.
  function mediaType(data) {
    if (data.subarray(0, 3).toString('hex') === 'ffd8ff') return 'image/jpeg'
    if (data.subarray(4, 8).toString('latin1') === 'ftyp') return 'video/mp4'
    if (data.subarray(0, 4).toString('hex') === '1a45dfa3') return 'video/webm'
  }

  app.post('/api/memories', limitSending, (req, res) => {
    const body = text(req.body?.text).trim()
    const media = Buffer.from(text(req.body?.media), 'base64')
    const type = mediaType(media) ?? null
    const mine = db.prepare('SELECT count(*) AS n, coalesce(sum(length(photo)), 0) AS bytes FROM memories WHERE user_id = ?').get(req.user.id)
    let error
    if (body.length > 280 || (!body && !media.length)) error = 'A memory needs a photo, a video or up to 280 characters.'
    else if (media.length && (!type || media.length > (type === 'image/jpeg' ? MAX_PHOTO : MAX_VIDEO))) error = 'That photo or video could not be used. Try another one.'
    else if (mine.n >= 30 || mine.bytes + media.length > MAX_PENSIEVE) error = 'Your Pensieve is full. Take a memory out first.'
    if (error) return res.status(400).json({ error })
    db.prepare('INSERT INTO memories (user_id, text, photo, type, created_at) VALUES (?, ?, ?, ?, ?)').run(req.user.id, body, media.length ? media : null, type, Date.now())
    pushMemories(req.user.id)
    res.sendStatus(204)
  })

  app.delete('/api/memories/:id', (req, res) => {
    const { changes } = db.prepare('DELETE FROM memories WHERE id = ? AND user_id = ?').run(Number(req.params.id) || 0, req.user.id)
    if (!changes) return res.status(404).json({ error: 'That memory has faded.' })
    pushMemories(req.user.id)
    res.sendStatus(204)
  })

  // Calls run directly between the browsers in them. This keeps track of who is in which call
  // and passes along the messages that connect them. A tab in the call is addressed by its own id.
  const live = new Map() // call id -> { id, caller, person or room, video, people: Map of tab -> person }
  const roomCall = (roomId) => [...live.values()].find((call) => call.room?.id === roomId)

  function endCall(call, reason) {
    live.delete(call.id)
    db.prepare('UPDATE calls SET ended_at = ? WHERE id = ?').run(Date.now(), call.id)
    for (const { user_id } of db.prepare('SELECT user_id FROM call_people WHERE call_id = ?').all(call.id)) {
      push(user_id, { call: { id: call.id, type: 'end', reason } })
    }
  }

  function dropFromCalls(userId, matches = () => true) {
    for (const call of [...live.values()]) {
      for (const [tab, { id }] of [...call.people]) {
        if (id !== userId || !matches(call, tab)) continue
        for (const [other, person] of call.people) push(person.id, { call: { id: call.id, type: 'left', tab } }, other)
        call.people.delete(tab)
        if (call.person || !call.people.size) endCall(call)
      }
    }
  }

  // Puts this tab in the call and answers with the others already there. The newcomer then connects to each of them.
  function enterCall(req, res, call) {
    const { tab } = req.body
    const others = [...call.people].filter(([, person]) => person.id !== req.user.id).map(([tab, person]) => ({ tab, person }))
    if (call.person && others.length < call.people.size) return res.status(409).json({ error: 'You are already in this call in another tab.' })
    if (others.length >= MAX_IN_CALL) return res.status(409).json({ error: `This fireplace only fits ${MAX_IN_CALL} people.` })
    const person = publicPerson(req.user)
    call.people.set(tab, person)
    dropFromCalls(req.user.id, (its, itsTab) => its === call && itsTab !== tab)
    db.prepare("INSERT INTO call_people VALUES (?, ?, 'joined') ON CONFLICT DO UPDATE SET state = 'joined'").run(req.user.id, call.id)
    if (others.length) db.prepare('UPDATE calls SET answered_at = coalesce(answered_at, ?) WHERE id = ?').run(Date.now(), call.id)
    for (const other of others) push(other.person.id, { call: { id: call.id, type: 'joined', tab, person } }, other.tab)
    push(req.user.id, { call: { id: call.id, type: 'handled', tab } })
    res.json({ id: call.id, video: call.video, people: others })
  }

  // shortcut: only the latest 100 calls, add paging when people look further back
  app.get('/api/calls', (req, res) => {
    const rows = db
      .prepare(`
        SELECT calls.id AS callId, video, caller_id = :me AS mine, state, started_at AS startedAt, answered_at AS answeredAt, ended_at AS endedAt,
          room_id AS roomId, rooms.name AS roomName, crest, users.id, users.name, email, avatar
        FROM call_people
        JOIN calls ON calls.id = call_id
        LEFT JOIN rooms ON rooms.id = room_id
        LEFT JOIN users ON users.id = iif(caller_id = :me, person_id, caller_id)
        WHERE user_id = :me ORDER BY calls.id DESC LIMIT 100
      `)
      .all({ me: req.user.id })
    res.json(rows.map(({ callId, video, mine, state, startedAt, answeredAt, endedAt, roomId, roomName, crest, ...person }) => ({
      id: callId, video, mine, state, startedAt, answeredAt, endedAt,
      chat: roomId ? { id: roomId, name: roomName, crest, kind: 'room' } : publicPerson(person),
    })))
  })

  // Starts a call with { person } or { room }. A room that already has a call is joined instead.
  app.post('/api/calls', limitLookups, (req, res) => {
    const me = req.user.id
    if (!text(req.body?.tab) || !isListening(me, req.body.tab)) {
      return res.status(409).json({ error: 'The Floo has not reached you yet. Try again in a moment.' })
    }
    const video = !!req.body.video
    let person, room
    if (req.body.room) {
      room = roomOf(req.body.room, me)
      if (!room) return res.status(404).json({ error: 'You are not in that common room.' })
      const current = roomCall(room.id)
      if (current) return enterCall(req, res, current)
    } else {
      person = reachable(req, res, req.body.person)
      if (!person) return
      if (!db.prepare('SELECT 1 FROM messages WHERE sender_id = ? AND recipient_id = ?').get(person.id, me)) {
        return res.status(403).json({ error: `You can call ${person.name} once they have written back to you.` })
      }
    }
    // People in a room who blocked each other can still share a call, but do not ring each other.
    const rung = room ? membersOf(room.id).map(({ id }) => id).filter((id) => id !== me && !hasBlocked(id, me) && !hasBlocked(me, id)) : [person.id]
    const id = Number(
      db.prepare('INSERT INTO calls (caller_id, person_id, room_id, video, started_at) VALUES (?, ?, ?, ?, ?)')
        .run(me, person?.id ?? null, room?.id ?? null, video ? 1 : 0, Date.now()).lastInsertRowid,
    )
    for (const userId of [me, ...rung]) db.prepare('INSERT INTO call_people (user_id, call_id) VALUES (?, ?)').run(userId, id)
    const call = { id, caller: me, person, room, video, people: new Map() }
    if (person && !isListening(person.id)) {
      endCall(call) // they find it among their missed calls
      return res.status(409).json({ error: `${person.name} is not near a fireplace right now. They will see that you called.` })
    }
    live.set(id, call)
    enterCall(req, res, call)
    for (const userId of rung) push(userId, { person: publicPerson(req.user), room, call: { id, type: 'ring', video } })
  })

  app.post('/api/calls/:id', limitLookups, (req, res) => {
    const me = req.user.id
    const { type, tab, to, description, candidate } = req.body ?? {}
    const call = live.get(Number(req.params.id))
    if (!call || !(call.room ? roomOf(call.room.id, me) : [call.caller, call.person.id].includes(me))) {
      return res.status(404).json({ error: 'That call is over.' })
    }
    if (type === 'join') {
      if (!text(tab) || !isListening(me, tab)) return res.status(409).json({ error: 'The Floo has not reached you yet. Try again in a moment.' })
      return enterCall(req, res, call)
    }
    if (type === 'decline' || type === 'busy') {
      if (type === 'decline') {
        db.prepare("UPDATE call_people SET state = 'declined' WHERE call_id = ? AND user_id = ? AND state = 'missed'").run(call.id, me)
        push(me, { call: { id: call.id, type: 'handled', tab } })
      }
      if (call.person && call.people.size < 2) endCall(call, type)
    } else if (call.people.get(tab)?.id !== me) {
      return res.status(409).json({ error: 'You are not in that call.' })
    } else if (type === 'leave') {
      dropFromCalls(me, (its, itsTab) => its === call && itsTab === tab)
    } else if (type === 'signal') {
      const target = call.people.get(to)
      if (target) push(target.id, { call: { id: call.id, type, tab, description, candidate } }, to)
    } else return res.status(400).json({ error: 'That call could not be read.' })
    res.sendStatus(204)
  })

  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err)
    const status = err.status ?? 500
    if (status >= 500) console.error(err)
    const error =
      status === 413 ? 'That parcel is too heavy. The limit is 10 MB.'
      : status < 500 ? 'That request could not be read.'
      : 'A spell backfired on our side. Try again in a moment.'
    res.status(status).json({ error })
  })

  return { app, db }
}
