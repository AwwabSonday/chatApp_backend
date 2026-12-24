// Copies the old SQLite database (chat.db) into MongoDB, once. Ids, passwords and open sessions carry over,
// so everyone stays logged in. It refuses to write into a database that already has accounts.
// Usage: npm run migrate [path to chat.db]
import { randomBytes } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { GridFSBucket, MongoClient } from 'mongodb'

export async function migrate(sqlitePath, uri) {
  const sqlite = new DatabaseSync(sqlitePath)
  const all = (sql, ...args) => sqlite.prepare(sql).all(...args)
  const hasColumn = (table, column) => !!sqlite.prepare('SELECT 1 FROM pragma_table_info(?) WHERE name = ?').get(table, column)
  const or = (table, column, fallback) => (hasColumn(table, column) ? column : `${fallback} AS ${column}`)
  const buffer = (bytes) => (bytes ? Buffer.from(bytes) : null)

  const client = await MongoClient.connect(uri, { serverSelectionTimeoutMS: 5000 })
  const db = client.db()
  try {
    if (await db.collection('users').countDocuments()) throw new Error('This MongoDB database already has accounts. Point MONGODB_URI at an empty one.')
    const blobs = new GridFSBucket(db, { bucketName: 'blobs' })
    const saveBlob = (id, data) => new Promise((resolve, reject) => blobs.openUploadStreamWithId(id, id).on('finish', resolve).on('error', reject).end(data))
    const insert = (name, docs) => docs.length && db.collection(name).insertMany(docs)

    // Parcels and reactions, by the letter they belong to.
    const files = { message_id: new Map(), room_message_id: new Map() }
    for (const file of all('SELECT id, message_id, room_message_id, name, type, data FROM files')) {
      await saveBlob(file.id, buffer(file.data))
      const meta = { id: file.id, name: file.name, type: file.type, size: file.data.length }
      if (file.message_id) files.message_id.set(file.message_id, meta)
      else files.room_message_id.set(file.room_message_id, meta)
    }
    const reactions = { message_id: new Map(), room_message_id: new Map() }
    for (const row of all('SELECT user_id, message_id, room_message_id, emoji FROM reactions ORDER BY rowid')) {
      const [column, id] = row.message_id ? ['message_id', row.message_id] : ['room_message_id', row.room_message_id]
      reactions[column].set(id, [...(reactions[column].get(id) ?? []), { userId: row.user_id, emoji: row.emoji }])
    }
    const extras = (column, id) => ({ reactions: reactions[column].get(id) ?? [], ...(files[column].has(id) && { file: files[column].get(id) }) })

    const users = all(`SELECT id, name, email, password_hash, created_at, ${or('users', 'avatar', 'NULL')}, ${or('users', 'avatar_data', 'NULL')},
      ${or('users', 'status', 'NULL')}, ${or('users', 'receipts', '1')} FROM users`)
    await insert('users', users.map((u) => ({
      _id: u.id, name: u.name, email: u.email, passwordHash: u.password_hash, createdAt: u.created_at,
      avatar: u.avatar, avatarData: buffer(u.avatar_data), status: u.status, receipts: u.receipts,
    })))
    await insert('sessions', all('SELECT token_hash, user_id, expires_at FROM sessions WHERE expires_at > ?', Date.now())
      .map((s) => ({ _id: s.token_hash, userId: s.user_id, expiresAt: new Date(s.expires_at) })))

    await insert('messages', all(`SELECT id, sender_id, recipient_id, text, sent_at, read_at, ${or('messages', 'deleted', '0')}, ${or('messages', 'reply_to', 'NULL')},
      ${or('messages', 'seen', '0')}, ${or('messages', 'delivered', 'read_at IS NOT NULL')} FROM messages`).map((m) => ({
      _id: m.id, from: m.sender_id, to: m.recipient_id, text: m.text, sentAt: m.sent_at, readAt: m.read_at, deleted: m.deleted,
      replyTo: m.reply_to, seen: m.seen, delivered: m.delivered, ...extras('message_id', m.id),
    })))

    const members = all(`SELECT room_id, user_id, last_read_id, ${or('room_members', 'seen_id', '0')}, ${or('room_members', 'delivered_id', 'last_read_id')}
      FROM room_members ORDER BY rowid`)
    await insert('rooms', all('SELECT id, name, crest, created_at FROM rooms').map((r) => ({
      _id: r.id, name: r.name, crest: r.crest, createdAt: r.created_at,
      members: members.filter((m) => m.room_id === r.id).map((m) => ({ userId: m.user_id, lastReadId: m.last_read_id, seenId: m.seen_id, deliveredId: m.delivered_id })),
    })))
    await insert('room_messages', all(`SELECT id, room_id, sender_id, text, sent_at, ${or('room_messages', 'deleted', '0')}, ${or('room_messages', 'reply_to', 'NULL')}
      FROM room_messages`).map((m) => ({
      _id: m.id, roomId: m.room_id, from: m.sender_id, text: m.text, sentAt: m.sent_at, deleted: m.deleted, replyTo: m.reply_to, ...extras('room_message_id', m.id),
    })))

    await insert('blocks', all('SELECT blocker_id, blocked_id FROM blocks').map((b) => ({ blocker: b.blocker_id, blocked: b.blocked_id })))
    const people = all('SELECT call_id, user_id, state FROM call_people')
    await insert('calls', all('SELECT * FROM calls').map((c) => ({
      _id: c.id, callerId: c.caller_id, personId: c.person_id, roomId: c.room_id, video: c.video, startedAt: c.started_at,
      answeredAt: c.answered_at, endedAt: c.ended_at ?? c.answered_at ?? c.started_at,
      people: people.filter((p) => p.call_id === c.id).map((p) => ({ userId: p.user_id, state: p.state })),
    })))

    const memories = []
    for (const m of all(`SELECT id, user_id, text, photo, ${or('memories', 'type', 'NULL')}, created_at FROM memories WHERE created_at > ?`, Date.now() - 24 * 60 * 60 * 1000)) {
      const media = m.photo && { id: randomBytes(16).toString('hex'), type: m.type ?? 'image/jpeg', size: m.photo.length }
      if (media) await saveBlob(media.id, buffer(m.photo))
      memories.push({ _id: m.id, userId: m.user_id, text: m.text, createdAt: m.created_at, ...(media && { media }) })
    }
    await insert('memories', memories)

    // Ids carry on from the highest ever given out, deleted accounts and rooms included.
    const highest = (sql) => sqlite.prepare(sql).get().n ?? 0
    const sequence = (table) => highest(`SELECT max(seq) AS n FROM sqlite_sequence WHERE name = '${table}'`)
    const counters = {
      users: Math.max(highest('SELECT max(id) AS n FROM users'), highest('SELECT max(id) AS n FROM retired_ids')),
      messages: highest('SELECT max(id) AS n FROM messages'),
      room_messages: highest('SELECT max(id) AS n FROM room_messages'),
      rooms: Math.max(highest('SELECT max(id) AS n FROM rooms'), sequence('rooms')),
      calls: Math.max(highest('SELECT max(id) AS n FROM calls'), sequence('calls')),
      memories: Math.max(highest('SELECT max(id) AS n FROM memories'), sequence('memories')),
    }
    await insert('counters', Object.entries(counters).map(([_id, seq]) => ({ _id, seq })))
  } finally {
    sqlite.close()
    await client.close()
  }
}

if (process.argv[1] === import.meta.filename) {
  const from = process.argv[2] ?? `${import.meta.dirname}/chat.db`
  const uri = process.env.MONGODB_URI ?? 'mongodb://localhost:27017/owl-post'
  try {
    await migrate(from, uri)
    console.log(`Copied ${from} into MongoDB. Start the API, check that everything is there, then keep chat.db as a backup or delete it.`)
  } catch (err) {
    console.error(`The copy stopped: ${err.message}\nIf some of it was copied, drop that MongoDB database before trying again.`)
    process.exit(1)
  }
}
