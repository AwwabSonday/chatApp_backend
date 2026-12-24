import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import express from 'express'
import { GridFSBucket, MongoClient } from 'mongodb'

const SESSION_MS = 30 * 24 * 60 * 60 * 1000
const WINDOW_MS = 15 * 60 * 1000
const MAX_ATTEMPTS = 20
const CRESTS = ['gryffindor', 'slytherin', 'ravenclaw', 'hufflepuff']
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


// Ids stay small whole numbers, as the pages expect, and are never given out twice.
// Without transactions (a single local server has none), every change is ordered so a crash leaves nothing that can be read wrongly.
export async function createApp(uri) {
  const client = await MongoClient.connect(uri, { promoteBuffers: true, serverSelectionTimeoutMS: 5000 })
  const db = client.db()
  const users = db.collection('users')
  const sessions = db.collection('sessions')
  const messages = db.collection('messages')
  const rooms = db.collection('rooms') // members inside, in the order they joined
  const roomMessages = db.collection('room_messages')
  const blocks = db.collection('blocks')
  const calls = db.collection('calls') // people inside
  const memories = db.collection('memories')
  const counters = db.collection('counters')
  // Parcels and Pensieve media. A video can be bigger than one document may be.
  const blobs = new GridFSBucket(db, { bucketName: 'blobs' })

  await Promise.all([
    users.createIndex({ email: 1 }, { unique: true }),
    users.createIndex({ avatar: 1 }),
    sessions.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
    sessions.createIndex({ userId: 1 }),
    messages.createIndex({ from: 1, to: 1, _id: -1 }),
    messages.createIndex({ to: 1, readAt: 1 }),
    messages.createIndex({ to: 1, delivered: 1 }),
    messages.createIndex({ 'file.id': 1 }, { sparse: true }),
    rooms.createIndex({ 'members.userId': 1 }),
    roomMessages.createIndex({ roomId: 1, _id: -1 }),
    roomMessages.createIndex({ 'file.id': 1 }, { sparse: true }),
    blocks.createIndex({ blocker: 1, blocked: 1 }, { unique: true }),
    blocks.createIndex({ blocked: 1 }),
    calls.createIndex({ 'people.userId': 1, _id: -1 }),
    memories.createIndex({ userId: 1 }),
    memories.createIndex({ createdAt: 1 }),
  ])
  // Calls cut off by a restart. Nobody knows how long they lasted.
  await calls.updateMany({ endedAt: null }, [{ $set: { endedAt: { $ifNull: ['$answeredAt', '$startedAt'] } } }])

  const nextId = async (name) => (await counters.findOneAndUpdate({ _id: name }, { $inc: { seq: 1 } }, { upsert: true, returnDocument: 'after' })).seq
  const saveBlob = (id, data) =>
    new Promise((resolve, reject) => blobs.openUploadStreamWithId(id, id).on('finish', resolve).on('error', reject).end(data))
  const deleteBlobs = (ids) => Promise.all(ids.filter(Boolean).map((id) => blobs.delete(id).catch(() => {}))) // already gone is fine

  async function startSession(res, userId) {
    const token = randomBytes(32).toString('base64url')
    // Expired ones are removed by the database itself.
    await sessions.insertOne({ _id: sha256(token), userId, expiresAt: new Date(Date.now() + SESSION_MS) })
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

  // For uptime checks and load balancers: no login, and it fails when the database does.
  app.get('/health', async (req, res) => {
    res.set('Cache-Control', 'no-store')
    try {
      await db.command({ ping: 1 })
      res.json({ status: 'ok', database: 'ok', uptime: Math.round(process.uptime()) })
    } catch {
      res.status(503).json({ status: 'error', database: 'unreachable', uptime: Math.round(process.uptime()) })
    }
  })
  app.use(['/api/v1/register', '/api/v1/login'], express.json({ limit: '10kb' }))

  app.post('/api/v1/register', limitAttempts, async (req, res) => {
    const name = text(req.body?.name).trim()
    const email = text(req.body?.email).trim().toLowerCase()
    const password = text(req.body?.password)

    const fields = {}
    if (!validName(name)) fields.name = 'Use between 2 and 40 characters.'
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fields.email = 'Enter an email, like harry@hogwarts.example.'
    if (!validPassword(password)) fields.password = 'Use between 8 and 128 characters.'
    if (Object.keys(fields).length) return res.status(400).json({ fields })

    const passwordHash = await hashPassword(password)
    try {
      // A fresh id every time, or a tab left open on a deleted account could write to a stranger.
      await users.insertOne({ _id: await nextId('users'), name, email, passwordHash, createdAt: Date.now(), avatar: null, avatarData: null, status: null, receipts: 1 })
    } catch (err) {
      if (err.code !== 11000) throw err
      return res.status(409).json({ fields: { email: 'This address already has an account. Log in instead.' } })
    }
    res.status(201).json({ name, email })
  })

  app.post('/api/v1/login', limitAttempts, async (req, res) => {
    const email = text(req.body?.email).trim().toLowerCase()
    const user = await users.findOne({ email })
    const matches = await passwordMatches(text(req.body?.password), user?.passwordHash ?? DUMMY_HASH)
    if (!user || !matches) {
      return res.status(401).json({ error: 'The portrait stays shut. Check your email and password, then try again.' })
    }
    await startSession(res, user._id)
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

  app.post('/api/v1/logout', async (req, res) => {
    const tokenHash = sha256(readToken(req))
    await sessions.deleteOne({ _id: tokenHash })
    closeStreams((stream) => stream.tokenHash === tokenHash)
    res.clearCookie('session', cookie).sendStatus(204)
  })

  const PERSON = { name: 1, email: 1, avatar: 1, status: 1, receipts: 1 }
  const asPerson = (user) => user && { id: user._id, name: user.name, email: user.email, avatar: user.avatar ?? null, status: user.status ?? null, receipts: user.receipts }

  // Everything below needs a logged-in user.
  app.use('/api/v1', async (req, res, next) => {
    const session = await sessions.findOne({ _id: sha256(readToken(req)), expiresAt: { $gt: new Date() } })
    req.user = session && asPerson(await users.findOne({ _id: session.userId }, { projection: PERSON }))
    if (!req.user) return res.status(401).json({ error: 'You have been logged out. Log in again.' })
    next()
  })
  app.use('/api/v1/memories', express.json({ limit: '42mb' })) // a 30 MB video in base64
  app.use(express.json({ limit: '14mb' })) // a 10 MB parcel in base64

  const byUser = (req) => req.user.id
  const limitSending = limiter(60_000, 30, byUser, 'Your owl needs a rest. Try again in a minute.')
  const limitLookups = limiter(60_000, 200, byUser, 'That was a lot at once. Try again in a minute.')
  const limitPasswords = limiter(WINDOW_MS, MAX_ATTEMPTS, byUser, 'Too many tries. Come back in 15 minutes.')

  app.get('/api/v1/me', (req, res) => res.json(req.user))

  app.get('/api/v1/stream', (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform' })
    res.write(': connected\n\n')
    const tab = text(req.query.tab)
    streams.set(res, { userId: req.user.id, tokenHash: sha256(readToken(req)), tab })
    deliverWaiting(req.user).catch(console.error)
    res.on('close', () => {
      streams.delete(res)
      setTimeout(() => {
        if (!isListening(req.user.id, tab)) dropFromCalls(req.user.id, (call, itsTab) => itsTab === tab).catch(console.error)
      }, GONE_MS).unref()
    })
  })

  const roomView = (room) => ({ id: room._id, name: room.name, crest: room.crest, kind: 'room' })
  const latestIn = async (roomId) => (await roomMessages.findOne({ roomId }, { sort: { _id: -1 }, projection: { _id: 1 } }))?._id ?? 0
  const setMember = (roomId, userId, fields) =>
    rooms.updateOne({ _id: roomId, 'members.userId': userId }, { $set: Object.fromEntries(Object.entries(fields).map(([key, value]) => [`members.$.${key}`, value])) })
  const deliverToRoom = async (roomId, userId) => setMember(roomId, userId, { deliveredId: await latestIn(roomId) })

  // A letter counts as delivered once a tab of its reader is connected. Tells the senders of those that were waiting.
  async function deliverWaiting(user) {
    const waiting = await messages.distinct('from', { to: user.id, delivered: 0 })
    if (waiting.length) await messages.updateMany({ to: user.id, delivered: 0 }, { $set: { delivered: 1 } })
    for (const id of waiting) push(id, { person: publicPerson(user), refresh: true })
    for (const room of await rooms.find({ 'members.userId': user.id }).toArray()) {
      const { deliveredId } = room.members.find((member) => member.userId === user.id)
      const senders = await roomMessages.distinct('from', { roomId: room._id, _id: { $gt: deliveredId }, from: { $ne: user.id } })
      if (!senders.length) continue
      await deliverToRoom(room._id, user.id)
      for (const id of senders) push(id, { room: roomView(room), refresh: true })
    }
  }

  // Everyone who has exchanged messages or shares a room with someone.
  async function contactsOf(userId) {
    const [sentTo, heardFrom, shared] = await Promise.all([
      messages.distinct('to', { from: userId }),
      messages.distinct('from', { to: userId }),
      rooms.find({ 'members.userId': userId }, { projection: { members: 1 } }).toArray(),
    ])
    const everyone = [...sentTo, ...heardFrom, ...shared.flatMap((room) => room.members.map((member) => member.userId))]
    return [...new Set(everyone)].filter((id) => id !== userId)
  }
  const tellContacts = async (userId) => {
    for (const id of await contactsOf(userId)) push(id, {})
  }

  app.post('/api/v1/account', async (req, res) => {
    const name = text(req.body?.name).trim()
    if (!validName(name)) return res.status(400).json({ error: 'Use between 2 and 40 characters.' })
    await users.updateOne({ _id: req.user.id }, { $set: { name } })
    await tellContacts(req.user.id)
    res.sendStatus(204)
  })

  app.post('/api/v1/account/status', async (req, res) => {
    const status = text(req.body?.status).replace(/[\p{Cc}\p{Cf}]/gu, '').trim() || null
    if (status?.length > 60) return res.status(400).json({ error: 'Keep your whereabouts to 60 characters.' })
    await users.updateOne({ _id: req.user.id }, { $set: { status } })
    await tellContacts(req.user.id)
    res.sendStatus(204)
  })

  app.post('/api/v1/account/receipts', async (req, res) => {
    await users.updateOne({ _id: req.user.id }, { $set: { receipts: req.body?.on ? 1 : 0 } })
    res.sendStatus(204)
  })

  async function setPicture(req, res, data) {
    await users.updateOne({ _id: req.user.id }, { $set: { avatar: data && randomBytes(16).toString('hex'), avatarData: data } })
    await tellContacts(req.user.id)
    res.sendStatus(204)
  }
  app.post('/api/v1/account/picture', limitSending, async (req, res) => {
    const data = Buffer.from(text(req.body?.data), 'base64')
    // The browser shrinks every picture to a small JPEG first.
    if (data.length > MAX_PICTURE || data.subarray(0, 3).toString('hex') !== 'ffd8ff') {
      return res.status(400).json({ error: 'That picture could not be used. Try another one.' })
    }
    await setPicture(req, res, data)
  })
  app.delete('/api/v1/account/picture', (req, res) => setPicture(req, res, null))

  app.get('/api/v1/avatars/:id', async (req, res) => {
    const user = await users.findOne({ avatar: req.params.id }, { projection: { avatarData: 1 } })
    if (!user) return res.status(404).json({ error: 'That portrait is gone.' })
    res.set({ 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, max-age=31536000, immutable' })
    res.type('image/jpeg').send(user.avatarData)
  })

  // Rooms with nobody left go, with everything said and every call made in them.
  async function deleteRooms(ids) {
    if (!ids.length) return
    const files = await roomMessages.distinct('file.id', { roomId: { $in: ids } })
    await rooms.deleteMany({ _id: { $in: ids } })
    await Promise.all([roomMessages.deleteMany({ roomId: { $in: ids } }), calls.deleteMany({ roomId: { $in: ids } })])
    await deleteBlobs(files)
  }

  app.post('/api/v1/account/delete', limitPasswords, async (req, res) => {
    const me = req.user.id
    const { passwordHash } = await users.findOne({ _id: me }, { projection: { passwordHash: 1 } })
    if (!(await passwordMatches(text(req.body?.password), passwordHash))) {
      return res.status(403).json({ error: 'That is not your password.' })
    }
    const contacts = await contactsOf(me)
    await dropFromCalls(me)
    for (const call of [...live.values()]) if (call.person?.id === me) await endCall(call)
    // Logged out first, and the account itself last, so a delete cut short can simply be tried again.
    await sessions.deleteMany({ userId: me })
    closeStreams((stream) => stream.userId === me)
    const [letterFiles, roomFiles, memoryFiles] = await Promise.all([
      messages.distinct('file.id', { $or: [{ from: me }, { to: me }] }),
      roomMessages.distinct('file.id', { from: me }),
      memories.distinct('media.id', { userId: me }),
    ])
    await Promise.all([
      messages.deleteMany({ $or: [{ from: me }, { to: me }] }), // both sides of their conversations
      roomMessages.deleteMany({ from: me }),
      memories.deleteMany({ userId: me }),
      messages.updateMany({ 'reactions.userId': me }, { $pull: { reactions: { userId: me } } }),
      roomMessages.updateMany({ 'reactions.userId': me }, { $pull: { reactions: { userId: me } } }),
      blocks.deleteMany({ $or: [{ blocker: me }, { blocked: me }] }),
      calls.deleteMany({ $or: [{ callerId: me }, { personId: me }] }),
      calls.updateMany({ 'people.userId': me }, { $pull: { people: { userId: me } } }),
      rooms.updateMany({ 'members.userId': me }, { $pull: { members: { userId: me } } }), // the next one in keeps the keys
    ])
    await deleteBlobs([...letterFiles, ...roomFiles, ...memoryFiles])
    await deleteRooms(await rooms.distinct('_id', { members: { $size: 0 } }))
    await users.deleteOne({ _id: me })
    for (const id of contacts) push(id, { gone: me })
    res.clearCookie('session', cookie).sendStatus(204)
  })

  app.post('/api/v1/account/password', limitPasswords, async (req, res) => {
    const next = text(req.body?.next)
    if (!validPassword(next)) return res.status(400).json({ error: 'The new password needs between 8 and 128 characters.' })
    const { passwordHash } = await users.findOne({ _id: req.user.id }, { projection: { passwordHash: 1 } })
    if (!(await passwordMatches(text(req.body?.current), passwordHash))) {
      return res.status(403).json({ error: 'That is not your current password.' })
    }
    await users.updateOne({ _id: req.user.id }, { $set: { passwordHash: await hashPassword(next) } })
    const tokenHash = sha256(readToken(req))
    await sessions.deleteMany({ userId: req.user.id, _id: { $ne: tokenHash } })
    closeStreams((stream) => stream.userId === req.user.id && stream.tokenHash !== tokenHash)
    res.sendStatus(204)
  })

  // What other people may see of someone. The full address stays private.
  const publicPerson = ({ id, name, email, avatar, status }) => ({ id, name, email: email.replace(/^(.)[^@]*/, '$1•••'), avatar, status })
  const getPerson = async (id) => asPerson(await users.findOne({ _id: Number(id) || 0 }, { projection: PERSON }))
  const hasBlocked = async (blocker, blocked) => !!(await blocks.findOne({ blocker, blocked }))
  // Everyone who blocked someone or was blocked by them.
  async function blockedEitherWay(me) {
    const rows = await blocks.find({ $or: [{ blocker: me }, { blocked: me }] }).toArray()
    return new Set(rows.map((row) => (row.blocker === me ? row.blocked : row.blocker)))
  }
  // Ids to people, keeping the order of the ids. Without status, as lists of strangers show it.
  async function peopleById(ids, projection = { name: 1, email: 1, avatar: 1 }) {
    const found = new Map((await users.find({ _id: { $in: ids } }, { projection }).toArray()).map((user) => [user._id, user]))
    return ids.map((id) => found.get(id)).filter(Boolean)
  }

  // Finds someone the user may reach, or answers with the reason they cannot.
  async function reachable(req, res, id) {
    const person = await getPerson(id)
    if (person && (await hasBlocked(req.user.id, person.id))) {
      res.status(403).json({ error: `You have blocked ${person.name}. Unblock them first.` })
    } else if (!person || person.id === req.user.id || (await hasBlocked(person.id, req.user.id))) {
      res.status(404).json({ error: 'No owl can reach them.' })
    } else return person
  }

  // shortcut: scores every account on each search, add a text index when there are tens of thousands
  app.post('/api/v1/people/search', limitLookups, async (req, res) => {
    const q = text(req.body?.q).trim().toLowerCase().slice(0, 254)
    if (!q) return res.json([])
    const me = req.user.id
    const [everyone, blocked] = await Promise.all([users.find({ _id: { $ne: me } }, { projection: { name: 1, email: 1, avatar: 1 } }).toArray(), blockedEitherWay(me)])
    const found = everyone
      .filter((user) => !blocked.has(user._id))
      .map((user) => ({ user, score: matchScore(q, user.name, user.email) }))
      .filter(({ score }) => score > 0)
      .sort((a, b) => b.score - a.score || (a.user.name < b.user.name ? -1 : a.user.name > b.user.name ? 1 : 0))
      .slice(0, 8)
    res.json(found.map(({ user }) => publicPerson({ id: user._id, name: user.name, email: user.email, avatar: user.avatar })))
  })

  app.get('/api/v1/blocks', async (req, res) => {
    const ids = await blocks.distinct('blocked', { blocker: req.user.id })
    const people = await users.find({ _id: { $in: ids } }, { projection: { name: 1, email: 1, avatar: 1 }, sort: { name: 1 } }).toArray()
    res.json(people.map((user) => publicPerson({ id: user._id, name: user.name, email: user.email, avatar: user.avatar })))
  })
  app.post('/api/v1/blocks/:personId', async (req, res) => {
    const person = await getPerson(req.params.personId)
    if (!person || person.id === req.user.id) return res.status(404).json({ error: 'There is nobody to block.' })
    await blocks.updateOne({ blocker: req.user.id, blocked: person.id }, { $setOnInsert: { blocker: req.user.id, blocked: person.id } }, { upsert: true })
    for (const call of [...live.values()]) {
      const pair = [call.caller, call.person?.id]
      if (pair.includes(req.user.id) && pair.includes(person.id)) await endCall(call)
    }
    res.sendStatus(204)
  })
  app.delete('/api/v1/blocks/:personId', async (req, res) => {
    await blocks.deleteOne({ blocker: req.user.id, blocked: Number(req.params.personId) || 0 })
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

  // The parcel is stored first, so a letter never points at a parcel that is not there.
  // shortcut: no total limit of parcels per person, add a quota when storage grows
  async function saveLetter(collection, fields, { body, file }, replyTo) {
    const message = { id: await nextId(collection.collectionName), text: body, sentAt: Date.now(), deleted: 0, replyTo, reactions: [] }
    const stored = file && { id: randomBytes(16).toString('hex'), name: file.name, type: file.type, size: file.data.length }
    if (stored) {
      await saveBlob(stored.id, file.data)
      Object.assign(message, { fileId: stored.id, fileName: stored.name, fileType: stored.type, fileSize: stored.size })
    }
    try {
      await collection.insertOne({ _id: message.id, ...fields, text: body, sentAt: message.sentAt, deleted: 0, replyTo, reactions: [], ...(stored && { file: stored }) })
    } catch (err) {
      await deleteBlobs([stored?.id])
      throw err
    }
    return message
  }

  const fileFields = (file) => ({ fileId: file?.id ?? null, fileName: file?.name ?? null, fileType: file?.type ?? null, fileSize: file?.size ?? null })

  // Adds the quoted letter and names the people who reacted, in a form that is the same for every reader.
  async function dress(collection, list) {
    const quotedIds = list.map((message) => message.replyTo).filter(Boolean)
    const quoted = new Map(
      (await collection.find({ _id: { $in: quotedIds } }, { projection: { text: 1, deleted: 1, from: 1, 'file.type': 1 } }).toArray()).map((q) => [q._id, q]),
    )
    const named = [...quoted.values()].map((q) => q.from).concat(list.flatMap((message) => (message.reactions ?? []).map((r) => r.userId)))
    const names = new Map((await peopleById([...new Set(named)], { name: 1 })).map((user) => [user._id, user.name]))
    return list.map((message) => {
      const q = message.replyTo && quoted.get(message.replyTo)
      return {
        ...message,
        reply: q ? { id: q._id, text: q.text, deleted: q.deleted, from: names.get(q.from), fromId: q.from, parcel: q.file?.type ?? null } : undefined,
        reactions: (message.reactions ?? []).map((r) => ({ emoji: r.emoji, name: names.get(r.userId), userId: r.userId })),
      }
    })
  }

  // A letter that can be answered or reacted to, only from inside its own chat.
  const pairLetter = async (me, person, id) =>
    (await messages.findOne({ _id: Number(id) || 0, deleted: 0, $or: [{ from: me, to: person }, { from: person, to: me }] }, { projection: { _id: 1 } }))?._id
  const roomLetter = async (roomId, id) => (await roomMessages.findOne({ _id: Number(id) || 0, deleted: 0, roomId }, { projection: { _id: 1 } }))?._id
  const LOST = 'That letter has been burned.'

  // One reaction per person and letter. No emoji takes it back. Returns whether anything was saved.
  async function react(req, res, collection, id) {
    const { emoji } = req.body ?? {}
    if (!id) return res.status(404).json({ error: LOST }) && false
    if (emoji && !/^\p{RGI_Emoji}$/v.test(text(emoji))) return res.status(400).json({ error: 'React with a single emoji.' }) && false
    const me = req.user.id
    // In one step, so two quick taps cannot leave two reactions from the same person.
    await collection.updateOne({ _id: id }, [{
      $set: {
        reactions: {
          $concatArrays: [
            { $filter: { input: { $ifNull: ['$reactions', []] }, cond: { $ne: ['$$this.userId', me] } } },
            { $literal: emoji ? [{ userId: me, emoji }] : [] },
          ],
        },
      },
    }])
    res.sendStatus(204)
    return true
  }

  // Safari only plays sound and video that it can fetch in pieces.
  function sendBlob(req, res, id, size) {
    res.set('Accept-Ranges', 'bytes')
    const range = req.range(size)
    if (range === -1) return res.status(416).set('Content-Range', `bytes */${size}`).end()
    const piece = range?.type === 'bytes' ? range[0] : undefined
    if (piece) res.status(206).set('Content-Range', `bytes ${piece.start}-${piece.end}/${size}`)
    res.set('Content-Length', piece ? piece.end - piece.start + 1 : size)
    blobs
      .openDownloadStream(id, piece && { start: piece.start, end: piece.end + 1 })
      .on('error', (err) => (res.headersSent ? res.destroy(err) : res.status(404).json({ error: 'That file is gone.' })))
      .pipe(res)
  }

  app.get('/api/v1/files/:id', async (req, res) => {
    const me = req.user.id
    const id = text(req.params.id)
    const myRooms = await rooms.distinct('_id', { 'members.userId': me })
    const letter =
      (await messages.findOne({ 'file.id': id, $or: [{ from: me }, { to: me }] }, { projection: { file: 1 } })) ??
      (await roomMessages.findOne({ 'file.id': id, roomId: { $in: myRooms } }, { projection: { file: 1 } }))
    if (!letter) return res.status(404).json({ error: 'That parcel is gone.' })
    const { file } = letter
    // Uploaded files must never run as a page on this site.
    res.set({ 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox", 'Cache-Control': 'private, max-age=3600', ETag: `"${id}"` })
    if (!INLINE.includes(file.type)) res.attachment(file.name)
    res.type(file.type)
    sendBlob(req, res, id, file.size)
  })

  app.get('/api/v1/conversations', async (req, res) => {
    const me = req.user.id
    const latest = await messages
      .aggregate([
        { $match: { $or: [{ from: me }, { to: me }] } },
        { $sort: { _id: -1 } },
        { $group: { _id: { $cond: [{ $eq: ['$from', me] }, '$to', '$from'] }, last: { $first: '$$ROOT' } } },
        { $sort: { 'last._id': -1 } },
      ])
      .toArray()
    const people = new Map((await peopleById(latest.map((row) => row._id), { name: 1, email: 1, avatar: 1, status: 1 })).map((user) => [user._id, user]))
    const unread = new Map(
      (await messages.aggregate([{ $match: { to: me, readAt: null, deleted: 0 } }, { $group: { _id: '$from', n: { $sum: 1 } } }]).toArray()).map((row) => [row._id, row.n]),
    )
    res.json(
      latest
        .filter((row) => people.has(row._id))
        .map(({ _id, last }) => {
          const user = people.get(_id)
          return {
            ...publicPerson({ id: _id, name: user.name, email: user.email, avatar: user.avatar ?? null, status: user.status ?? null }),
            text: last.text, sentAt: last.sentAt, mine: last.from === me ? 1 : 0, deleted: last.deleted,
            parcel: last.file?.type ?? null, unread: unread.get(_id) ?? 0,
          }
        }),
    )
  })

  // shortcut: only the latest 200 messages of a conversation can be read back, add paging when people reach that
  app.get('/api/v1/messages/:personId', async (req, res) => {
    const me = req.user.id
    const person = Number(req.params.personId) || 0
    const docs = await messages.find({ $or: [{ from: me, to: person }, { from: person, to: me }] }).sort({ _id: -1 }).limit(200).toArray()
    const rows = docs.reverse().map((doc) => ({
      id: doc._id, text: doc.text, sentAt: doc.sentAt, mine: doc.from === me ? 1 : 0, deleted: doc.deleted, replyTo: doc.replyTo ?? null,
      delivered: doc.delivered, seen: doc.seen && req.user.receipts ? 1 : 0, ...fileFields(doc.file), reactions: doc.reactions,
    }))
    res.json(await dress(messages, rows))
  })

  app.post('/api/v1/messages/:personId/read', async (req, res) => {
    const person = await getPerson(req.params.personId)
    if (!person) return res.sendStatus(204)
    // Receipts only work between two people who both have them on.
    const seen = req.user.receipts && person.receipts && !(await hasBlocked(req.user.id, person.id)) ? 1 : 0
    const { modifiedCount } = await messages.updateMany({ from: person.id, to: req.user.id, readAt: null }, { $set: { readAt: Date.now(), delivered: 1, seen } })
    if (seen && modifiedCount) push(person.id, { person: publicPerson(req.user), refresh: true })
    res.sendStatus(204)
  })

  // Tells both people about a new or changed message and returns the sender's view of it.
  function pushToPair(req, person, message) {
    push(person.id, { person: publicPerson(req.user), message: { ...message, mine: 0 } })
    const own = { person: publicPerson(person), message: { ...message, mine: 1 } }
    push(req.user.id, own)
    return own
  }

  app.post('/api/v1/messages/:personId', limitSending, async (req, res) => {
    const letter = readLetter(req, res)
    const person = letter && (await reachable(req, res, req.params.personId))
    if (!person) return
    const replyTo = req.body.replyTo ? await pairLetter(req.user.id, person.id, req.body.replyTo) : null
    if (replyTo === undefined) return res.status(404).json({ error: LOST })
    const delivered = isListening(person.id) ? 1 : 0
    const saved = await saveLetter(messages, { from: req.user.id, to: person.id, readAt: null, seen: 0, delivered }, letter, replyTo)
    const [message] = await dress(messages, [saved])
    res.status(201).json(pushToPair(req, person, { ...message, delivered }))
  })

  app.post('/api/v1/messages/:personId/:id/reaction', limitLookups, async (req, res) => {
    const person = await reachable(req, res, req.params.personId)
    if (!person || !(await react(req, res, messages, await pairLetter(req.user.id, person.id, req.params.id)))) return
    push(person.id, { person: publicPerson(req.user), refresh: true })
    push(req.user.id, { person: publicPerson(person), refresh: true })
  })

  // The letter stays so ids and read positions keep their meaning. Its words, parcel and reactions are gone for good.
  const BURN = { $set: { text: '', deleted: 1, reactions: [] }, $unset: { file: '' } }
  app.delete('/api/v1/messages/:personId/:id', async (req, res) => {
    const id = Number(req.params.id) || 0
    const person = await getPerson(req.params.personId)
    const before = await messages.findOneAndUpdate({ _id: id, from: req.user.id, to: person?.id ?? 0 }, BURN)
    if (!before) return res.status(404).json({ error: 'You can only burn letters you wrote.' })
    await deleteBlobs([before.file?.id])
    res.json(pushToPair(req, person, { id, text: '', sentAt: before.sentAt, deleted: 1 }))
  })

  app.get('/api/v1/rooms', async (req, res) => {
    const me = req.user.id
    const mine = await rooms.find({ 'members.userId': me }).toArray()
    const rows = await Promise.all(
      mine.map(async (room) => {
        const { lastReadId } = room.members.find((member) => member.userId === me)
        const [latest, members, unread] = await Promise.all([
          roomMessages.findOne({ roomId: room._id }, { sort: { _id: -1 } }),
          peopleById(room.members.map((member) => member.userId), { name: 1 }),
          roomMessages.countDocuments({ roomId: room._id, _id: { $gt: lastReadId }, from: { $ne: me }, deleted: 0 }),
        ])
        const sender = latest && members.find((user) => user._id === latest.from)
        return {
          ...roomView(room),
          text: latest?.text ?? null, from: sender?.name ?? null, mine: latest ? (latest.from === me ? 1 : 0) : null, deleted: latest?.deleted ?? null,
          sentAt: latest?.sentAt ?? room.createdAt, parcel: latest?.file?.type ?? null,
          people: members.map((user) => user.name).join(', '), unread,
          calling: roomCall(room._id)?.video, // undefined when nobody is in a call
        }
      }),
    )
    res.json(rows.sort((a, b) => b.sentAt - a.sentAt))
  })

  // Answers whether they were let in: in one step, so nobody is let in twice.
  async function addMember(userId, roomId) {
    const latest = await latestIn(roomId)
    const { modifiedCount } = await rooms.updateOne(
      { _id: roomId, 'members.userId': { $ne: userId } },
      { $push: { members: { userId, lastReadId: latest, seenId: 0, deliveredId: latest } } },
    )
    return modifiedCount
  }
  // Whether everyone else in the room has a letter. Never when nobody else is there.
  function deliveredToAll(room, me, id) {
    const others = room.members.filter((member) => member.userId !== me)
    return others.length && others.every((member) => member.deliveredId >= id) ? 1 : 0
  }
  async function pushToRoom(room, event) {
    const doc = await rooms.findOne({ _id: room.id }, { projection: { members: 1 } })
    for (const { userId } of doc?.members ?? []) push(userId, event(userId))
  }

  app.post('/api/v1/rooms', limitSending, async (req, res) => {
    const name = text(req.body?.name).trim()
    const { crest } = req.body ?? {}
    if (!validName(name)) return res.status(400).json({ error: 'Name the room with 2 to 40 characters.' })
    if (!CRESTS.includes(crest)) return res.status(400).json({ error: 'Choose one of the four crests.' })
    const id = await nextId('rooms')
    await rooms.insertOne({ _id: id, name, crest, createdAt: Date.now(), members: [{ userId: req.user.id, lastReadId: 0, seenId: 0, deliveredId: 0 }] })
    const room = { id, name, crest, kind: 'room' }
    push(req.user.id, { room })
    res.status(201).json(room)
  })

  const roomOf = async (roomId, userId) => {
    const room = await rooms.findOne({ _id: Number(roomId) || 0, 'members.userId': userId }, { projection: { name: 1, crest: 1 } })
    return room ? roomView(room) : undefined
  }

  // Everything under a room needs the user to be a member of it.
  app.use('/api/v1/rooms/:roomId', async (req, res, next) => {
    req.room = await roomOf(req.params.roomId, req.user.id)
    if (!req.room) return res.status(404).json({ error: 'You are not in that common room.' })
    next()
  })

  // In the order they joined. The first one keeps the keys, so a room always has a keeper.
  async function membersOf(roomId) {
    const room = await rooms.findOne({ _id: roomId }, { projection: { members: 1 } })
    const people = await peopleById(room?.members.map((member) => member.userId) ?? [], { name: 1, email: 1, avatar: 1, status: 1 })
    return people.map((user) => publicPerson({ id: user._id, name: user.name, email: user.email, avatar: user.avatar ?? null, status: user.status ?? null }))
  }

  app.get('/api/v1/rooms/:roomId/members', async (req, res) => res.json(await membersOf(req.room.id)))

  app.delete('/api/v1/rooms/:roomId/members/:personId', async (req, res) => {
    const members = await membersOf(req.room.id)
    if (members[0].id !== req.user.id) return res.status(403).json({ error: `Only ${members[0].name} can remove people from this room.` })
    const person = members.slice(1).find((member) => member.id === Number(req.params.personId))
    if (!person) return res.status(404).json({ error: 'They are not in this room.' })
    await removeMember(req.room, person.id)
    push(person.id, { room: req.room, removedBy: req.user.name })
    res.sendStatus(204)
  })

  async function removeMember(room, userId) {
    await dropFromCalls(userId, (call) => call.room?.id === room.id)
    await rooms.updateOne({ _id: room.id }, { $pull: { members: { userId } } })
    await pushToRoom(room, () => ({ room }))
  }

  app.post('/api/v1/rooms/:roomId/members/:personId', limitSending, async (req, res) => {
    const person = await reachable(req, res, req.params.personId)
    if (!person) return
    if (!(await addMember(person.id, req.room.id))) return res.status(409).json({ error: `${person.name} is already in this room.` })
    await pushToRoom(req.room, (userId) => ({ room: req.room, invitedBy: userId === person.id ? req.user.name : undefined }))
    res.sendStatus(204)
  })

  app.post('/api/v1/rooms/:roomId/leave', async (req, res) => {
    await removeMember(req.room, req.user.id)
    await deleteRooms(await rooms.distinct('_id', { _id: req.room.id, members: { $size: 0 } }))
    push(req.user.id, { room: req.room })
    res.sendStatus(204)
  })

  // shortcut: only the latest 200 messages, as in one-to-one conversations above
  app.get('/api/v1/rooms/:roomId/messages', async (req, res) => {
    const me = req.user.id
    const [room, docs] = await Promise.all([
      rooms.findOne({ _id: req.room.id }),
      roomMessages.find({ roomId: req.room.id }).sort({ _id: -1 }).limit(200).toArray(),
    ])
    const senders = new Map((await peopleById([...new Set(docs.map((doc) => doc.from))], { name: 1, avatar: 1 })).map((user) => [user._id, user]))
    const others = room.members.filter((member) => member.userId !== me)
    const rows = docs
      .reverse()
      .filter((doc) => senders.has(doc.from))
      .map((doc) => ({
        id: doc._id, text: doc.text, sentAt: doc.sentAt, mine: doc.from === me ? 1 : 0, deleted: doc.deleted,
        from: senders.get(doc.from).name, fromId: doc.from, avatar: senders.get(doc.from).avatar ?? null, replyTo: doc.replyTo ?? null,
        delivered: deliveredToAll(room, me, doc._id),
        seen: req.user.receipts && doc.from === me ? others.filter((member) => member.seenId >= doc._id).length : 0,
        ...fileFields(doc.file), reactions: doc.reactions,
      }))
    res.json(await dress(roomMessages, rows))
  })

  app.post('/api/v1/rooms/:roomId/messages/read', async (req, res) => {
    const { id: roomId } = req.room
    const me = req.user.id
    const [latest, room] = await Promise.all([latestIn(roomId), rooms.findOne({ _id: roomId }, { projection: { members: 1 } })])
    const { seenId } = room.members.find((member) => member.userId === me)
    // shortcut: one position per person, so the next receipt also covers what was read while receipts were off, store reads per message if that matters
    await setMember(roomId, me, { lastReadId: latest, deliveredId: latest, ...(req.user.receipts && { seenId: latest }) })
    if (req.user.receipts) {
      const senders = await roomMessages.distinct('from', { roomId, _id: { $gt: seenId }, from: { $ne: me } })
      for (const id of await users.distinct('_id', { _id: { $in: senders }, receipts: 1 })) push(id, { room: req.room, refresh: true })
    }
    res.sendStatus(204)
  })

  async function pushRoomMessage(req, message) {
    const event = (userId) => ({
      room: req.room,
      message: { ...message, mine: userId === req.user.id ? 1 : 0, from: req.user.name, fromId: req.user.id, avatar: req.user.avatar },
    })
    await pushToRoom(req.room, event)
    return event(req.user.id)
  }

  app.post('/api/v1/rooms/:roomId/messages', limitSending, async (req, res) => {
    const letter = readLetter(req, res)
    if (!letter) return
    const replyTo = req.body.replyTo ? await roomLetter(req.room.id, req.body.replyTo) : null
    if (replyTo === undefined) return res.status(404).json({ error: LOST })
    const saved = await saveLetter(roomMessages, { roomId: req.room.id, from: req.user.id }, letter, replyTo)
    const [message] = await dress(roomMessages, [saved])
    const members = await membersOf(req.room.id)
    await Promise.all(members.filter(({ id }) => isListening(id)).map(({ id }) => deliverToRoom(req.room.id, id)))
    const delivered = deliveredToAll(await rooms.findOne({ _id: req.room.id }), req.user.id, message.id)
    res.status(201).json(await pushRoomMessage(req, { ...message, delivered }))
  })

  app.post('/api/v1/rooms/:roomId/messages/:id/reaction', limitLookups, async (req, res) => {
    if (await react(req, res, roomMessages, await roomLetter(req.room.id, req.params.id))) await pushToRoom(req.room, () => ({ room: req.room, refresh: true }))
  })

  app.delete('/api/v1/rooms/:roomId/messages/:id', async (req, res) => {
    const id = Number(req.params.id) || 0
    const before = await roomMessages.findOneAndUpdate({ _id: id, from: req.user.id, roomId: req.room.id }, BURN)
    if (!before) return res.status(404).json({ error: 'You can only burn letters you wrote.' })
    await deleteBlobs([before.file?.id])
    res.json(await pushRoomMessage(req, { id, text: '', sentAt: before.sentAt, deleted: 1 }))
  })

  // The Pensieve: memories that everyone their owner has written to can see for 24 hours.
  async function fadeMemories() {
    const old = { createdAt: { $lte: Date.now() - MEMORY_MS } }
    const media = await memories.distinct('media.id', old)
    await memories.deleteMany(old)
    await deleteBlobs(media)
  }
  await fadeMemories()
  setInterval(() => fadeMemories().catch(console.error), 60_000).unref()
  // What the user may watch: their own, and those of people who wrote to them and are not blocked either way.
  async function visibleMemories(me) {
    const [wroteToMe, blocked] = await Promise.all([messages.distinct('from', { to: me }), blockedEitherWay(me)])
    return { createdAt: { $gt: Date.now() - MEMORY_MS }, userId: { $in: [me, ...wroteToMe.filter((id) => !blocked.has(id))] } }
  }
  async function pushMemories(me) {
    push(me, { memories: true })
    const blocked = await blockedEitherWay(me)
    for (const id of await messages.distinct('to', { from: me })) if (!blocked.has(id)) push(id, { memories: true })
  }

  app.get('/api/v1/memories', async (req, res) => {
    const docs = await memories.find(await visibleMemories(req.user.id)).sort({ _id: 1 }).toArray()
    const owners = new Map((await peopleById([...new Set(docs.map((doc) => doc.userId))])).map((user) => [user._id, user]))
    res.json(
      docs
        .filter((doc) => owners.has(doc.userId))
        .map((doc) => {
          const owner = owners.get(doc.userId)
          return {
            id: doc._id, text: doc.text, type: doc.media?.type ?? null, sentAt: doc.createdAt, fadesIn: doc.createdAt + MEMORY_MS - Date.now(),
            person: publicPerson({ id: owner._id, name: owner.name, email: owner.email, avatar: owner.avatar ?? null }),
          }
        }),
    )
  })

  app.get('/api/v1/memories/:id/media', async (req, res) => {
    const memory = await memories.findOne({ ...(await visibleMemories(req.user.id)), _id: Number(req.params.id) || 0, media: { $exists: true } })
    if (!memory) return res.status(404).json({ error: 'That memory has faded.' })
    res.set({ 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' }) // a faded memory must not linger
    res.type(memory.media.type)
    sendBlob(req, res, memory.media.id, memory.media.size)
  })

  // Judged by the first bytes, not by what the sender calls it. Photos arrive as JPEG, because the browser converts them.
  function mediaType(data) {
    if (data.subarray(0, 3).toString('hex') === 'ffd8ff') return 'image/jpeg'
    if (data.subarray(4, 8).toString('latin1') === 'ftyp') return 'video/mp4'
    if (data.subarray(0, 4).toString('hex') === '1a45dfa3') return 'video/webm'
  }

  app.post('/api/v1/memories', limitSending, async (req, res) => {
    const body = text(req.body?.text).trim()
    const media = Buffer.from(text(req.body?.media), 'base64')
    const type = mediaType(media) ?? null
    const mine = await memories.find({ userId: req.user.id }, { projection: { 'media.size': 1 } }).toArray()
    const bytes = mine.reduce((sum, memory) => sum + (memory.media?.size ?? 0), 0)
    let error
    if (body.length > 280 || (!body && !media.length)) error = 'A memory needs a photo, a video or up to 280 characters.'
    else if (media.length && (!type || media.length > (type === 'image/jpeg' ? MAX_PHOTO : MAX_VIDEO))) error = 'That photo or video could not be used. Try another one.'
    else if (mine.length >= 30 || bytes + media.length > MAX_PENSIEVE) error = 'Your Pensieve is full. Take a memory out first.'
    if (error) return res.status(400).json({ error })
    const stored = media.length ? { id: randomBytes(16).toString('hex'), type, size: media.length } : undefined
    if (stored) await saveBlob(stored.id, media)
    try {
      await memories.insertOne({ _id: await nextId('memories'), userId: req.user.id, text: body, createdAt: Date.now(), ...(stored && { media: stored }) })
    } catch (err) {
      await deleteBlobs([stored?.id])
      throw err
    }
    await pushMemories(req.user.id)
    res.sendStatus(204)
  })

  app.delete('/api/v1/memories/:id', async (req, res) => {
    const memory = await memories.findOneAndDelete({ _id: Number(req.params.id) || 0, userId: req.user.id })
    if (!memory) return res.status(404).json({ error: 'That memory has faded.' })
    await deleteBlobs([memory.media?.id])
    await pushMemories(req.user.id)
    res.sendStatus(204)
  })

  // Calls run directly between the browsers in them. This keeps track of who is in which call
  // and passes along the messages that connect them. A tab in the call is addressed by its own id.
  // call id -> { id, caller, person or room, video, people: Map of tab -> person, invited: ids of everyone it is recorded for }
  const live = new Map()
  const roomCall = (roomId) => [...live.values()].find((call) => call.room?.id === roomId)

  async function endCall(call, reason) {
    if (!live.delete(call.id) && call.ended) return
    call.ended = true
    await calls.updateOne({ _id: call.id }, { $set: { endedAt: Date.now() } })
    for (const userId of call.invited) push(userId, { call: { id: call.id, type: 'end', reason } })
  }

  async function dropFromCalls(userId, matches = () => true) {
    for (const call of [...live.values()]) {
      for (const [tab, { id }] of [...call.people]) {
        if (id !== userId || !matches(call, tab)) continue
        for (const [other, person] of call.people) push(person.id, { call: { id: call.id, type: 'left', tab } }, other)
        call.people.delete(tab)
        if (call.person || !call.people.size) await endCall(call)
      }
    }
  }

  // Puts this tab in the call and answers with the others already there. The newcomer then connects to each of them.
  async function enterCall(req, res, call) {
    const { tab } = req.body
    const me = req.user.id
    const others = [...call.people].filter(([, person]) => person.id !== me).map(([tab, person]) => ({ tab, person }))
    if (call.person && others.length < call.people.size) return res.status(409).json({ error: 'You are already in this call in another tab.' })
    if (others.length >= MAX_IN_CALL) return res.status(409).json({ error: `This fireplace only fits ${MAX_IN_CALL} people.` })
    const person = publicPerson(req.user)
    call.people.set(tab, person)
    call.invited.add(me)
    await dropFromCalls(me, (its, itsTab) => its === call && itsTab !== tab)
    const { matchedCount } = await calls.updateOne({ _id: call.id, 'people.userId': me }, { $set: { 'people.$.state': 'joined' } })
    if (!matchedCount) await calls.updateOne({ _id: call.id }, { $push: { people: { userId: me, state: 'joined' } } })
    if (others.length) await calls.updateOne({ _id: call.id, answeredAt: null }, { $set: { answeredAt: Date.now() } })
    for (const other of others) push(other.person.id, { call: { id: call.id, type: 'joined', tab, person } }, other.tab)
    push(me, { call: { id: call.id, type: 'handled', tab } })
    res.json({ id: call.id, video: call.video, people: others })
  }

  // shortcut: only the latest 100 calls, add paging when people look further back
  app.get('/api/v1/calls', async (req, res) => {
    const me = req.user.id
    const docs = await calls.find({ 'people.userId': me }).sort({ _id: -1 }).limit(100).toArray()
    const otherOf = (doc) => (doc.callerId === me ? doc.personId : doc.callerId)
    const [people, roomsById] = await Promise.all([
      peopleById([...new Set(docs.filter((doc) => !doc.roomId).map(otherOf))]),
      rooms.find({ _id: { $in: docs.map((doc) => doc.roomId).filter(Boolean) } }, { projection: { name: 1, crest: 1 } }).toArray(),
    ])
    const person = new Map(people.map((user) => [user._id, user]))
    const room = new Map(roomsById.map((r) => [r._id, r]))
    res.json(
      docs
        .filter((doc) => (doc.roomId ? room.has(doc.roomId) : person.has(otherOf(doc))))
        .map((doc) => {
          const other = person.get(otherOf(doc))
          return {
            id: doc._id, video: doc.video, mine: doc.callerId === me ? 1 : 0, state: doc.people.find((p) => p.userId === me).state,
            startedAt: doc.startedAt, answeredAt: doc.answeredAt, endedAt: doc.endedAt,
            chat: doc.roomId ? roomView(room.get(doc.roomId)) : publicPerson({ id: other._id, name: other.name, email: other.email, avatar: other.avatar ?? null }),
          }
        }),
    )
  })

  // Starts a call with { person } or { room }. A room that already has a call is joined instead.
  app.post('/api/v1/calls', limitLookups, async (req, res) => {
    const me = req.user.id
    if (!text(req.body?.tab) || !isListening(me, req.body.tab)) {
      return res.status(409).json({ error: 'The Floo has not reached you yet. Try again in a moment.' })
    }
    const video = !!req.body.video
    let person, room, rung
    if (req.body.room) {
      room = await roomOf(req.body.room, me)
      if (!room) return res.status(404).json({ error: 'You are not in that common room.' })
      const current = roomCall(room.id)
      if (current) return enterCall(req, res, current)
      // People in a room who blocked each other can still share a call, but do not ring each other.
      const blocked = await blockedEitherWay(me)
      rung = (await membersOf(room.id)).map(({ id }) => id).filter((id) => id !== me && !blocked.has(id))
    } else {
      person = await reachable(req, res, req.body.person)
      if (!person) return
      if (!(await messages.findOne({ from: person.id, to: me }, { projection: { _id: 1 } }))) {
        return res.status(403).json({ error: `You can call ${person.name} once they have written back to you.` })
      }
      rung = [person.id]
    }
    const id = await nextId('calls')
    // Someone else may have started a call in this room in the meantime.
    const current = room && roomCall(room.id)
    if (current) return enterCall(req, res, current)
    const call = { id, caller: me, person, room, video, people: new Map(), invited: new Set([me, ...rung]) }
    if (person && !isListening(person.id)) {
      await calls.insertOne(callRecord(call))
      await endCall(call) // they find it among their missed calls
      return res.status(409).json({ error: `${person.name} is not near a fireplace right now. They will see that you called.` })
    }
    live.set(id, call)
    await calls.insertOne(callRecord(call))
    await enterCall(req, res, call)
    for (const userId of rung) push(userId, { person: publicPerson(req.user), room, call: { id, type: 'ring', video } })
  })
  const callRecord = (call) => ({
    _id: call.id, callerId: call.caller, personId: call.person?.id ?? null, roomId: call.room?.id ?? null, video: call.video ? 1 : 0,
    startedAt: Date.now(), answeredAt: null, endedAt: null, people: [...call.invited].map((userId) => ({ userId, state: 'missed' })),
  })

  app.post('/api/v1/calls/:id', limitLookups, async (req, res) => {
    const me = req.user.id
    const { type, tab, to, description, candidate } = req.body ?? {}
    const call = live.get(Number(req.params.id))
    if (!call || !(call.room ? await roomOf(call.room.id, me) : [call.caller, call.person.id].includes(me))) {
      return res.status(404).json({ error: 'That call is over.' })
    }
    if (type === 'join') {
      if (!text(tab) || !isListening(me, tab)) return res.status(409).json({ error: 'The Floo has not reached you yet. Try again in a moment.' })
      return enterCall(req, res, call)
    }
    if (type === 'decline' || type === 'busy') {
      if (type === 'decline') {
        await calls.updateOne({ _id: call.id, people: { $elemMatch: { userId: me, state: 'missed' } } }, { $set: { 'people.$.state': 'declined' } })
        push(me, { call: { id: call.id, type: 'handled', tab } })
      }
      if (call.person && call.people.size < 2) await endCall(call, type)
    } else if (call.people.get(tab)?.id !== me) {
      return res.status(409).json({ error: 'You are not in that call.' })
    } else if (type === 'leave') {
      await dropFromCalls(me, (its, itsTab) => its === call && itsTab === tab)
    } else if (type === 'signal') {
      const target = call.people.get(to)
      if (target) push(target.id, { call: { id: call.id, type, tab, description, candidate } }, to)
    } else return res.status(400).json({ error: 'That call could not be read.' })
    res.sendStatus(204)
  })

  app.use((req, res) => res.status(404).json({ error: 'There is no such path in the castle.' }))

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

  return { app, db, client }
}
