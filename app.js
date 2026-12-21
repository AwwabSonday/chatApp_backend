import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { promisify } from 'node:util'
import express from 'express'

const SESSION_MS = 30 * 24 * 60 * 60 * 1000
const WINDOW_MS = 15 * 60 * 1000
const MAX_ATTEMPTS = 20
const CRESTS = ['gryffindor', 'slytherin', 'ravenclaw', 'hufflepuff']
const MAX_FILE = 10 * 1024 * 1024
const IMAGES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp']
const SIGNALS = ['ring', 'accept', 'decline', 'busy', 'end', 'offer', 'answer', 'candidate']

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
  `)

  // Databases from before letters could be burned lack this column.
  for (const table of ['messages', 'room_messages']) {
    if (!db.prepare('SELECT 1 FROM pragma_table_info(?) WHERE name = ?').get(table, 'deleted')) {
      db.exec(`ALTER TABLE ${table} ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0`)
    }
  }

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
      db.prepare('INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)')
        .run(name, email, hash, Date.now())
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

  // Open live streams: response -> { userId, tokenHash }
  // shortcut: only reaches people connected to this process, use a shared pub/sub before running more than one
  const streams = new Map()
  const push = (userId, event) => {
    for (const [res, stream] of streams) if (stream.userId === userId) res.write(`data: ${JSON.stringify(event)}\n\n`)
  }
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
      .prepare('SELECT users.id, name, email FROM users JOIN sessions ON user_id = users.id WHERE token_hash = ? AND expires_at > ?')
      .get(sha256(readToken(req)), Date.now())
    if (!req.user) return res.status(401).json({ error: 'You have been logged out. Log in again.' })
    next()
  })
  app.use(express.json({ limit: '14mb' })) // a 10 MB parcel in base64

  const byUser = (req) => req.user.id
  const limitSending = limiter(60_000, 30, byUser, 'Your owl needs a rest. Try again in a minute.')
  const limitLookups = limiter(60_000, 200, byUser, 'That was a lot at once. Try again in a minute.')
  const limitPasswords = limiter(WINDOW_MS, MAX_ATTEMPTS, byUser, 'Too many tries. Come back in 15 minutes.')

  app.get('/api/me', (req, res) => res.json(req.user))

  app.get('/api/stream', (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform' })
    res.write(': connected\n\n')
    streams.set(res, { userId: req.user.id, tokenHash: sha256(readToken(req)) })
    res.on('close', () => streams.delete(res))
  })

  app.post('/api/account', (req, res) => {
    const name = text(req.body?.name).trim()
    if (!validName(name)) return res.status(400).json({ error: 'Use between 2 and 40 characters.' })
    db.prepare('UPDATE users SET name = ? WHERE id = ?').run(name, req.user.id)
    res.sendStatus(204)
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
  const publicPerson = ({ id, name, email }) => ({ id, name, email: email.replace(/^(.)[^@]*/, '$1•••') })
  const getPerson = (id) => db.prepare('SELECT id, name, email FROM users WHERE id = ?').get(Number(id) || 0)
  const hasBlocked = (blocker, blocked) =>
    !!db.prepare('SELECT 1 FROM blocks WHERE blocker_id = ? AND blocked_id = ?').get(blocker, blocked)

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
        SELECT id, name, email, match_score(:q, name, email) AS score FROM users
        WHERE id <> :me AND score > 0 AND NOT EXISTS (
          SELECT 1 FROM blocks WHERE (blocker_id = :me AND blocked_id = users.id) OR (blocker_id = users.id AND blocked_id = :me)
        )
        ORDER BY score DESC, name LIMIT 8
      `)
      .all({ q, me: req.user.id })
    res.json(rows.map(publicPerson))
  })

  app.get('/api/blocks', (req, res) => {
    res.json(db.prepare('SELECT id, name, email FROM users JOIN blocks ON blocked_id = id WHERE blocker_id = ? ORDER BY name').all(req.user.id).map(publicPerson))
  })
  app.post('/api/blocks/:personId', (req, res) => {
    const person = getPerson(req.params.personId)
    if (!person || person.id === req.user.id) return res.status(404).json({ error: 'There is nobody to block.' })
    db.prepare('INSERT OR IGNORE INTO blocks VALUES (?, ?)').run(req.user.id, person.id)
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
        type: IMAGES.includes(file.type) ? file.type : 'application/octet-stream',
        data,
      },
    }
  }

  // shortcut: parcels live in the database with no total limit per person, move to file storage with a quota as it grows
  function saveLetter(insert, fileColumn, { body, file }) {
    const sentAt = Date.now()
    db.exec('BEGIN')
    try {
      const id = Number(insert(body, sentAt).lastInsertRowid)
      const message = { id, text: body, sentAt, deleted: 0 }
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

  const FILE_COLUMNS = 'files.id AS fileId, files.name AS fileName, type AS fileType, length(data) AS fileSize'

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
    res.set({ 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox", 'Cache-Control': 'private, max-age=3600' })
    if (!IMAGES.includes(file.type)) res.attachment(file.name)
    res.type(file.type).send(Buffer.from(file.data))
  })

  app.get('/api/conversations', (req, res) => {
    const rows = db
      .prepare(`
        SELECT users.id, name, email, text, sent_at AS sentAt, sender_id = :me AS mine, deleted,
          EXISTS (SELECT 1 FROM files WHERE message_id = last) AS parcel,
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
        SELECT messages.id, text, sent_at AS sentAt, sender_id = :me AS mine, deleted, ${FILE_COLUMNS}
        FROM messages LEFT JOIN files ON message_id = messages.id
        WHERE (sender_id = :me AND recipient_id = :person) OR (sender_id = :person AND recipient_id = :me)
        ORDER BY messages.id DESC LIMIT 200
      `)
      .all({ me: req.user.id, person: Number(req.params.personId) || 0 })
    res.json(rows.reverse())
  })

  app.post('/api/messages/:personId/read', (req, res) => {
    db.prepare('UPDATE messages SET read_at = ? WHERE sender_id = ? AND recipient_id = ? AND read_at IS NULL')
      .run(Date.now(), Number(req.params.personId) || 0, req.user.id)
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
    const insert = (body, sentAt) =>
      db.prepare('INSERT INTO messages (sender_id, recipient_id, text, sent_at) VALUES (?, ?, ?, ?)').run(req.user.id, person.id, body, sentAt)
    res.status(201).json(pushToPair(req, person, saveLetter(insert, 'message_id', letter)))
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
    res.json(pushToPair(req, person, { id, text: '', sentAt: row.sentAt, deleted: 1 }))
  })

  app.get('/api/rooms', (req, res) => {
    const rows = db
      .prepare(`
        SELECT rooms.id, rooms.name, crest, 'room' AS kind, text, sender.name AS "from", sender_id = :me AS mine, deleted,
          coalesce(sent_at, rooms.created_at) AS sentAt,
          EXISTS (SELECT 1 FROM files WHERE room_message_id = latest.id) AS parcel,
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
    res.json(rows)
  })

  const addMember = (userId, roomId) =>
    db.prepare('INSERT OR IGNORE INTO room_members SELECT ?, ?, coalesce(max(id), 0) FROM room_messages WHERE room_id = ?')
      .run(userId, roomId, roomId).changes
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

  // Everything under a room needs the user to be a member of it.
  app.use('/api/rooms/:roomId', (req, res, next) => {
    req.room = db
      .prepare("SELECT id, name, crest, 'room' AS kind FROM rooms JOIN room_members ON room_id = rooms.id WHERE rooms.id = ? AND user_id = ?")
      .get(Number(req.params.roomId) || 0, req.user.id)
    if (!req.room) return res.status(404).json({ error: 'You are not in that common room.' })
    next()
  })

  app.post('/api/rooms/:roomId/members/:personId', limitSending, (req, res) => {
    const person = reachable(req, res, req.params.personId)
    if (!person) return
    if (!addMember(person.id, req.room.id)) return res.status(409).json({ error: `${person.name} is already in this room.` })
    pushToRoom(req.room, (userId) => ({ room: req.room, invitedBy: userId === person.id ? req.user.name : undefined }))
    res.sendStatus(204)
  })

  app.post('/api/rooms/:roomId/leave', (req, res) => {
    db.prepare('DELETE FROM room_members WHERE room_id = ? AND user_id = ?').run(req.room.id, req.user.id)
    db.prepare('DELETE FROM rooms WHERE id = ? AND NOT EXISTS (SELECT 1 FROM room_members WHERE room_id = rooms.id)').run(req.room.id)
    push(req.user.id, { room: req.room })
    pushToRoom(req.room, () => ({ room: req.room }))
    res.sendStatus(204)
  })

  // shortcut: only the latest 200 messages, as in one-to-one conversations above
  app.get('/api/rooms/:roomId/messages', (req, res) => {
    const rows = db
      .prepare(`
        SELECT room_messages.id, text, sent_at AS sentAt, sender_id = :me AS mine, deleted, users.name AS "from", sender_id AS fromId, ${FILE_COLUMNS}
        FROM room_messages JOIN users ON users.id = sender_id LEFT JOIN files ON room_message_id = room_messages.id
        WHERE room_id = :room ORDER BY room_messages.id DESC LIMIT 200
      `)
      .all({ me: req.user.id, room: req.room.id })
    res.json(rows.reverse())
  })

  app.post('/api/rooms/:roomId/messages/read', (req, res) => {
    db.prepare('UPDATE room_members SET last_read_id = (SELECT coalesce(max(id), 0) FROM room_messages WHERE room_id = ?) WHERE room_id = ? AND user_id = ?')
      .run(req.room.id, req.room.id, req.user.id)
    res.sendStatus(204)
  })

  function pushRoomMessage(req, message) {
    const event = (userId) => ({
      room: req.room,
      message: { ...message, mine: userId === req.user.id ? 1 : 0, from: req.user.name, fromId: req.user.id },
    })
    pushToRoom(req.room, event)
    return event(req.user.id)
  }

  app.post('/api/rooms/:roomId/messages', limitSending, (req, res) => {
    const letter = readLetter(req, res)
    if (!letter) return
    const insert = (body, sentAt) =>
      db.prepare('INSERT INTO room_messages (room_id, sender_id, text, sent_at) VALUES (?, ?, ?, ?)').run(req.room.id, req.user.id, body, sentAt)
    res.status(201).json(pushRoomMessage(req, saveLetter(insert, 'room_message_id', letter)))
  })

  app.delete('/api/rooms/:roomId/messages/:id', (req, res) => {
    const id = Number(req.params.id) || 0
    const row = db
      .prepare("UPDATE room_messages SET text = '', deleted = 1 WHERE id = ? AND sender_id = ? AND room_id = ? RETURNING sent_at AS sentAt")
      .get(id, req.user.id, req.room.id)
    if (!row) return res.status(404).json({ error: 'You can only burn letters you wrote.' })
    db.prepare('DELETE FROM files WHERE room_message_id = ?').run(id)
    res.json(pushRoomMessage(req, { id, text: '', sentAt: row.sentAt, deleted: 1 }))
  })

  // Calls run directly between the two browsers. This only passes along the messages that set them up.
  app.post('/api/calls/:personId', limitLookups, (req, res) => {
    const { id, type, video, description, candidate } = req.body ?? {}
    if (!SIGNALS.includes(type) || !text(id) || id.length > 64) return res.status(400).json({ error: 'That call could not be read.' })
    const person = reachable(req, res, req.params.personId)
    if (!person) return
    if (type === 'ring') {
      if (!db.prepare('SELECT 1 FROM messages WHERE sender_id = ? AND recipient_id = ?').get(person.id, req.user.id)) {
        return res.status(403).json({ error: `You can call ${person.name} once they have written back to you.` })
      }
      if (![...streams.values()].some((stream) => stream.userId === person.id)) {
        return res.status(409).json({ error: `${person.name} is not near a fireplace right now.` })
      }
    }
    const call = { id, type, video: !!video, description, candidate }
    push(person.id, { person: publicPerson(req.user), call })
    // Their other open tabs stop ringing.
    if (type === 'accept' || type === 'decline') push(req.user.id, { person: publicPerson(person), call: { id, type, mine: true } })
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
