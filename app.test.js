import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { MongoMemoryServer } from 'mongodb-memory-server'
import { createApp, matchScore } from './app.js'

const mongod = await MongoMemoryServer.create()
const { app, db, client } = await createApp(mongod.getUri('owl-post-test'))
const server = app.listen(0)
const root = `http://localhost:${server.address().port}`
const base = `${root}/api/v1`
after(async () => {
  server.closeAllConnections()
  server.close()
  await client.close()
  await mongod.stop()
})

const post = (path, body, cookie = '') =>
  fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json', cookie }, body: JSON.stringify(body) })
const me = (cookie) => fetch(`${base}/me`, { headers: { cookie } })
const sessionOf = (res) => res.headers.get('set-cookie').split(';')[0]

async function join(name) {
  const account = { name, email: `${name}@hogwarts.example`, password: 'alohomora' }
  await post('/register', account)
  return sessionOf(await post('/login', account))
}
const del = (path, cookie) => fetch(base + path, { method: 'DELETE', headers: { cookie } })
const get = async (path, cookie) => (await fetch(base + path, { headers: { cookie } })).json()

// A tab with its live stream open. next(type) waits for the next call event of that type.
async function listen(cookie, tab) {
  const res = await fetch(`${base}/stream?tab=${tab}`, { headers: { cookie } })
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader()
  await reader.read()
  let text = ''
  async function nextEvent() {
    while (!text.includes('\n\n')) {
      const { value, done } = await reader.read()
      if (done) throw new Error('The stream closed')
      text += value
    }
    const [event] = text.split('\n\n', 1)
    text = text.slice(event.length + 2)
    return JSON.parse(event.replace('data: ', ''))
  }
  async function next(type) {
    for (;;) {
      const event = await nextEvent()
      if (event.call?.type === type) return event
    }
  }
  return { next, nextEvent, close: () => reader.cancel() }
}

const harry = { name: 'Harry Potter', email: 'Harry@Hogwarts.example', password: 'caput draconis' }

test('register, log out, log in', async () => {
  const registered = await post('/register', harry)
  assert.equal(registered.status, 201)
  assert.equal(registered.headers.get('set-cookie'), null)
  const first = await post('/login', harry)
  assert.match(first.headers.get('set-cookie'), /HttpOnly; SameSite=Lax/)
  const cookie = sessionOf(first)
  assert.deepEqual(await (await me(cookie)).json(), { id: 1, name: 'Harry Potter', email: 'harry@hogwarts.example', avatar: null, status: null, receipts: 1 })

  assert.equal((await post('/logout', {}, cookie)).status, 204)
  assert.equal((await me(cookie)).status, 401)

  const loggedIn = await post('/login', harry)
  assert.equal(loggedIn.status, 200)
  assert.equal((await me(sessionOf(loggedIn))).status, 200)

  await db.collection('sessions').updateMany({}, { $set: { expiresAt: new Date(1) } })
  assert.equal((await me(sessionOf(loggedIn))).status, 401)
})

test('stores neither the password nor the session token', async () => {
  const dump = JSON.stringify([await db.collection('users').find().toArray(), await db.collection('sessions').find().toArray()])
  assert.ok(!dump.includes(harry.password))
  assert.match((await db.collection('users').findOne()).passwordHash, /^[0-9a-f]{32}:[0-9a-f]{128}$/)
  assert.match((await db.collection('sessions').findOne())._id, /^[0-9a-f]{64}$/)
})

test('rejects bad input', async () => {
  assert.equal((await post('/register', harry)).status, 409)
  const bad = await post('/register', { name: 'x', email: 'nope', password: ['a'] })
  assert.equal(bad.status, 400)
  assert.deepEqual(Object.keys((await bad.json()).fields), ['name', 'email', 'password'])

  const wrong = await post('/login', { ...harry, password: 'fortuna major' })
  const unknown = await post('/login', { email: 'tom@riddle.example', password: 'x' })
  assert.deepEqual([wrong.status, unknown.status], [401, 401])
  assert.deepEqual(await wrong.json(), await unknown.json())

  const malformed = await fetch(`${base}/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{' })
  assert.equal(malformed.status, 400)
})

test('sends messages between two people only', async () => {
  const [ron, luna, myrtle] = await Promise.all(['ron', 'luna', 'myrtle'].map(join))
  const ronId = (await get('/me', ron)).id
  const lunaId = (await get('/me', luna)).id

  assert.equal((await fetch(`${base}/conversations`)).status, 401)
  assert.equal((await fetch(`${base}/stream`)).status, 401)
  const stream = await fetch(`${base}/stream`, { headers: { cookie: luna } })
  const reader = stream.body.pipeThrough(new TextDecoderStream()).getReader()
  await reader.read()

  const letter = { text: ' Seen my rat? ' }
  const toLuna = `/messages/${lunaId}`
  assert.equal((await post(toLuna, letter)).status, 401)
  assert.equal((await post(toLuna, { text: '  ' }, ron)).status, 400)
  assert.equal((await post(toLuna, { text: 'x'.repeat(2001) }, ron)).status, 400)
  assert.equal((await post(`/messages/${ronId}`, letter, ron)).status, 404)
  assert.equal((await post(toLuna, letter, ron)).status, 201)

  const event = JSON.parse((await reader.read()).value.replace('data: ', ''))
  assert.deepEqual([event.person.name, event.message.text, event.message.mine], ['ron', 'Seen my rat?', 0])

  const [inbox] = await get('/conversations', luna)
  assert.deepEqual([inbox.name, inbox.text, inbox.mine, inbox.unread], ['ron', 'Seen my rat?', 0, 1])
  assert.equal((await get('/conversations', ron))[0].unread, 0)
  assert.equal((await get(`/messages/${lunaId}`, ron)).length, 1)
  assert.deepEqual(await get(`/messages/${lunaId}`, myrtle), [])
  assert.deepEqual(await get('/conversations', myrtle), [])

  await post(`/messages/${lunaId}/read`, {}, ron) // the sender cannot mark it read for luna
  assert.equal((await get('/conversations', luna))[0].unread, 1)
  await post(`/messages/${ronId}/read`, {}, luna)
  assert.equal((await get('/conversations', luna))[0].unread, 0)

  await post('/logout', {}, luna)
  assert.equal((await reader.read()).done, true)
})

test('keeps a common room to its members', async () => {
  const [minerva, seamus, draco] = await Promise.all(['minerva', 'seamus', 'draco'].map(join))
  assert.equal((await post('/rooms', { name: 'Tower', crest: 'durmstrang' }, minerva)).status, 400)
  assert.equal((await post('/rooms', { name: ' ', crest: 'gryffindor' }, minerva)).status, 400)
  const seamusId = (await get('/me', seamus)).id
  const room = await (await post('/rooms', { name: 'Tower', crest: 'gryffindor' }, minerva)).json()
  const path = `/rooms/${room.id}`
  assert.equal((await get('/rooms', minerva))[0].people, 'minerva')

  await post(`${path}/messages`, { text: 'Before Seamus' }, minerva)
  assert.equal((await post(`${path}/members/9999`, {}, minerva)).status, 404)
  assert.equal((await post(`${path}/members/${seamusId}`, {}, minerva)).status, 204)
  assert.equal((await post(`${path}/members/${seamusId}`, {}, minerva)).status, 409)
  assert.equal((await get('/rooms', seamus))[0].unread, 0)

  const stream = await fetch(`${base}/stream`, { headers: { cookie: seamus } })
  const reader = stream.body.pipeThrough(new TextDecoderStream()).getReader()
  await reader.read()
  assert.equal((await post(`${path}/messages`, { text: 'Curfew at nine' }, minerva)).status, 201)
  const event = JSON.parse((await reader.read()).value.replace('data: ', ''))
  assert.deepEqual([event.room.name, event.message.from, event.message.mine], ['Tower', 'minerva', 0])
  await reader.cancel()

  const [listed] = await get('/rooms', seamus)
  assert.deepEqual([listed.text, listed.from, listed.unread], ['Curfew at nine', 'minerva', 1])
  assert.equal((await get('/rooms', minerva))[0].unread, 0)
  await post(`${path}/messages/read`, {}, seamus)
  assert.equal((await get('/rooms', seamus))[0].unread, 0)

  for (const [action, body] of [['messages', { text: 'hi' }], ['messages/read', {}], ['members/1', {}], ['leave', {}]]) {
    assert.equal((await post(`${path}/${action}`, body, draco)).status, 404, action)
  }
  assert.equal((await fetch(`${base}${path}/messages`, { headers: { cookie: draco } })).status, 404)
  assert.deepEqual(await get('/rooms', draco), [])

  await post(`${path}/leave`, {}, seamus)
  assert.equal((await fetch(`${base}${path}/messages`, { headers: { cookie: seamus } })).status, 404)
  assert.equal((await get(`${path}/messages`, minerva)).length, 2)
  await post(`${path}/leave`, {}, minerva)
  assert.equal(await db.collection('room_messages').countDocuments(), 0)
})

test('suggests people by letters and similar spelling', async () => {
  assert.equal(matchScore('ro', 'Ron Weasley', 'ron@x.example'), 3)
  assert.equal(matchScore('weas', 'Ron Weasley', 'ron@x.example'), 3)
  assert.equal(matchScore('asl', 'Ron Weasley', 'ron@x.example'), 2)
  assert.ok(matchScore('hermoine', 'Hermione Granger', 'h@x.example') > 0)
  assert.ok(matchScore('wesley', 'Ron Weasley', 'ron@x.example') > 0)
  assert.equal(matchScore('xq', 'Ron Weasley', 'ron@x.example'), 0)
  assert.equal(matchScore('z', 'Ron Weasley', 'ron@x.example'), 0)

  const [cho, cedric] = await Promise.all(['cho', 'cedric'].map(join))
  const search = async (q, cookie) => (await post('/people/search', { q }, cookie)).json()
  const cedricId = (await get('/me', cedric)).id
  assert.deepEqual((await search('ced', cho))[0], { id: cedricId, name: 'cedric', email: 'c•••@hogwarts.example', avatar: null })
  assert.ok(!(await search('cho', cho)).some((person) => person.name === 'cho'))
  assert.deepEqual(await search(' ', cho), [])
  assert.equal((await post('/people/search', { q: 'ced' })).status, 401)
})

test('delivers, protects and burns parcels', async () => {
  const [fred, george, percy] = await Promise.all(['fred', 'george', 'percy'].map(join))
  const [fredId, georgeId] = [(await get('/me', fred)).id, (await get('/me', george)).id]
  const send = (file, text = '') => post(`/messages/${georgeId}`, { text, file }, fred)
  const page = { name: 'joke\r\n.html', type: 'text/html', data: Buffer.from('<script>1</script>').toString('base64') }

  assert.equal((await send({ ...page, data: '' })).status, 400)
  assert.equal((await send({ ...page, data: Buffer.alloc(10 * 1024 * 1024 + 1).toString('base64') })).status, 400)
  assert.equal((await send({ ...page, data: 'A'.repeat(15 * 1024 * 1024) })).status, 413)

  const { message } = await (await send(page)).json()
  assert.equal(message.fileName, 'joke.html')
  const open = (cookie) => fetch(`${base}/files/${message.fileId}`, { headers: { cookie } })
  const served = await open(george)
  assert.equal(await served.text(), '<script>1</script>')
  assert.equal(served.headers.get('content-type'), 'application/octet-stream')
  assert.match(served.headers.get('content-disposition'), /^attachment/)
  assert.equal(served.headers.get('x-content-type-options'), 'nosniff')
  assert.equal((await open(percy)).status, 404)
  assert.equal((await fetch(`${base}/files/${message.fileId}`)).status, 401)
  assert.equal((await get('/conversations', george))[0].parcel, 'application/octet-stream')

  assert.equal((await del(`/messages/${fredId}/${message.id}`, george)).status, 404)
  assert.equal((await del(`/messages/${georgeId}/${message.id}`, percy)).status, 404)
  assert.equal((await get('/conversations', george))[0].unread, 1)
  assert.equal((await del(`/messages/${georgeId}/${message.id}`, fred)).status, 200)
  assert.equal((await open(george)).status, 404)
  const [burned] = await get(`/messages/${fredId}`, george)
  assert.deepEqual([burned.text, burned.deleted, burned.fileId], ['', 1, null])
  assert.equal((await get('/conversations', george))[0].unread, 0)

  const howler = await (await send({ name: 'Howler.ogg', type: 'audio/ogg', data: Buffer.from('0123456789').toString('base64') })).json()
  const listen = (range) => fetch(`${base}/files/${howler.message.fileId}`, { headers: { cookie: george, range } })
  const piece = await listen('bytes=2-4')
  assert.deepEqual([piece.status, piece.headers.get('content-type'), piece.headers.get('content-range'), await piece.text()], [206, 'audio/ogg', 'bytes 2-4/10', '234'])
  assert.equal((await listen('bytes=50-')).status, 416)
  assert.equal((await del(`/messages/${georgeId}/${howler.message.id}`, fred)).status, 200)

  const room = await (await post('/rooms', { name: 'Shop', crest: 'gryffindor' }, fred)).json()
  await post(`/rooms/${room.id}/members/${georgeId}`, {}, fred)
  const sent = await (await post(`/rooms/${room.id}/messages`, { file: { ...page, name: 'a.png', type: 'image/png' } }, fred)).json()
  const roomFile = (cookie) => fetch(`${base}/files/${sent.message.fileId}`, { headers: { cookie } })
  assert.equal((await roomFile(george)).headers.get('content-type'), 'image/png')
  assert.equal((await roomFile(percy)).status, 404)
  assert.equal((await del(`/rooms/${room.id}/messages/${sent.message.id}`, george)).status, 404)
  await post(`/rooms/${room.id}/leave`, {}, george)
  assert.equal((await roomFile(george)).status, 404)
  await post(`/rooms/${room.id}/leave`, {}, fred)
  assert.equal(await db.collection('blobs.files').countDocuments(), 0)
  assert.equal(await db.collection('blobs.chunks').countDocuments(), 0)
})

test('blocks people and limits calls and sending', async () => {
  const [neville, gregory] = await Promise.all(['neville', 'gregory'].map(join))
  const [nevilleId, gregoryId] = [(await get('/me', neville)).id, (await get('/me', gregory)).id]
  const phone = await listen(gregory, 'gregory-tab')
  const ring = () => post('/calls', { person: nevilleId, tab: 'gregory-tab' }, gregory)
  const write = () => post(`/messages/${nevilleId}`, { text: 'hi' }, gregory)

  assert.equal((await write()).status, 201)
  assert.equal((await ring()).status, 403) // no reply yet
  await post(`/messages/${gregoryId}`, { text: 'What?' }, neville)
  assert.equal((await ring()).status, 409) // offline
  assert.equal((await get('/calls', neville))[0].state, 'missed')
  const bell = await listen(neville, 'neville-tab')
  const { id } = await (await ring()).json()
  assert.equal((await bell.next('ring')).person.name, 'gregory')
  assert.equal((await post(`/calls/${id}`, { type: 'explode', tab: 'gregory-tab' }, gregory)).status, 400)

  assert.equal((await post(`/blocks/${gregoryId}`, {}, neville)).status, 204)
  await bell.next('end') // blocking stops the ringing
  await bell.close()
  assert.equal((await write()).status, 404)
  assert.equal((await ring()).status, 404)
  await phone.close()
  assert.equal((await post(`/messages/${gregoryId}`, { text: 'hi' }, neville)).status, 403)
  const room = await (await post('/rooms', { name: 'Den', crest: 'slytherin' }, gregory)).json()
  assert.equal((await post(`/rooms/${room.id}/members/${nevilleId}`, {}, gregory)).status, 404)
  assert.deepEqual(await (await post('/people/search', { q: 'neville' }, gregory)).json(), [])
  assert.equal((await get('/blocks', neville))[0].name, 'gregory')
  await del(`/blocks/${gregoryId}`, neville)
  assert.equal((await write()).status, 201)

  const statuses = []
  for (let i = 0; i < 30; i++) statuses.push((await write()).status)
  assert.ok(statuses.includes(429))
})

test('changes name and password', async () => {
  const account = { email: 'dobby@hogwarts.example', password: 'alohomora' }
  const here = await join('dobby')
  const elsewhere = sessionOf(await post('/login', account))
  assert.equal((await post('/account', { name: 'x' }, here)).status, 400)
  assert.equal((await post('/account', { name: 'Free Dobby' }, here)).status, 204)
  assert.equal((await get('/me', here)).name, 'Free Dobby')

  const change = (current, next) => post('/account/password', { current, next }, here)
  assert.equal((await change('wrong', 'a new sock')).status, 403)
  assert.equal((await change('alohomora', 'short')).status, 400)
  assert.equal((await change('alohomora', 'a new sock')).status, 204)
  assert.equal((await me(here)).status, 200)
  assert.equal((await me(elsewhere)).status, 401)
  assert.equal((await post('/login', account)).status, 401)
  assert.equal((await post('/login', { ...account, password: 'a new sock' })).status, 200)
})

test('rings, connects and records calls', async () => {
  const names = ['parvati', 'padma', 'lavender', 'zabini']
  const [parvati, padma, lavender, zabini] = await Promise.all(names.map(join))
  const ids = await Promise.all([parvati, padma, lavender].map(async (cookie) => (await get('/me', cookie)).id))
  await post(`/messages/${ids[1]}`, { text: 'hi' }, parvati)
  await post(`/messages/${ids[0]}`, { text: 'hi' }, padma)
  const [a, b, c] = await Promise.all([listen(parvati, 'a'), listen(padma, 'b'), listen(lavender, 'c')])
  const act = (id, type, tab, cookie, extra) => post(`/calls/${id}`, { type, tab, ...extra }, cookie)

  assert.equal((await post('/calls', { person: ids[1], tab: 'b' }, parvati)).status, 409) // not their tab
  const pair = await (await post('/calls', { person: ids[1], tab: 'a', video: true }, parvati)).json()
  await b.next('ring')
  assert.equal((await act(pair.id, 'join', 'c', lavender)).status, 404)
  assert.equal((await act(pair.id, 'signal', 'b', padma, { to: 'a' })).status, 409) // not in it yet
  const joined = await (await act(pair.id, 'join', 'b', padma)).json()
  assert.deepEqual(joined.people.map(({ tab, person }) => [tab, person.name]), [['a', 'parvati']])
  assert.equal((await a.next('joined')).call.tab, 'b')
  await act(pair.id, 'signal', 'b', padma, { to: 'a', candidate: 'x' })
  assert.deepEqual((await a.next('signal')).call, { id: pair.id, type: 'signal', tab: 'b', candidate: 'x' })
  await act(pair.id, 'leave', 'a', parvati)
  await Promise.all([a.next('end'), b.next('end')])
  assert.equal((await act(pair.id, 'join', 'b', padma)).status, 404)
  const [record] = await get('/calls', padma)
  assert.deepEqual([record.chat.name, record.video, record.mine, record.state], ['parvati', 1, 0, 'joined'])
  assert.ok(record.answeredAt && record.endedAt)

  const refused = await (await post('/calls', { person: ids[1], tab: 'a' }, parvati)).json()
  await b.next('ring')
  await act(refused.id, 'decline', 'b', padma)
  assert.equal((await a.next('end')).call.reason, 'decline')
  assert.equal((await get('/calls', padma))[0].state, 'declined')

  const room = await (await post('/rooms', { name: 'Divination', crest: 'gryffindor' }, parvati)).json()
  for (const id of ids.slice(1)) await post(`/rooms/${room.id}/members/${id}`, {}, parvati)
  assert.equal((await post('/calls', { room: room.id, tab: 'z' }, zabini)).status, 409)
  const group = await (await post('/calls', { room: room.id, tab: 'a' }, parvati)).json()
  assert.equal((await b.next('ring')).room.name, 'Divination')
  await act(group.id, 'decline', 'b', padma) // the others carry on
  assert.equal((await get('/rooms', padma))[0].calling, false) // a call without video
  await act(group.id, 'join', 'c', lavender)
  const late = await (await post('/calls', { room: room.id, tab: 'b' }, padma)).json()
  assert.deepEqual([late.id, late.people.length], [group.id, 2])
  await act(group.id, 'leave', 'a', parvati)
  assert.equal((await b.next('left')).call.tab, 'a')
  await c.next('left')

  // Being removed from the room also ends your part in its call.
  assert.equal((await del(`/rooms/${room.id}/members/${ids[2]}`, padma)).status, 403)
  assert.equal((await del(`/rooms/${room.id}/members/${ids[0]}`, parvati)).status, 404)
  assert.equal((await del(`/rooms/${room.id}/members/${ids[2]}`, parvati)).status, 204)
  assert.equal((await c.next('left')).call.tab, 'c')
  assert.equal((await c.nextEvent()).removedBy, 'parvati')
  assert.equal((await act(group.id, 'join', 'c', lavender)).status, 404)
  assert.deepEqual(await get('/rooms', lavender), [])
  assert.deepEqual((await get(`/rooms/${room.id}/members`, padma)).map((person) => person.name), ['parvati', 'padma'])

  // The keys pass on when the keeper leaves.
  await post(`/rooms/${room.id}/leave`, {}, parvati)
  assert.equal((await get(`/rooms/${room.id}/members`, padma))[0].name, 'padma')
  await act(group.id, 'leave', 'b', padma)
  assert.equal((await get('/rooms', padma))[0].calling, undefined)
  await Promise.all([a, b, c].map((tab) => tab.close()))
})

test('shows a picture and forgets a deleted account', async () => {
  const [bill, fleur, viktor] = await Promise.all(['bill', 'fleur', 'viktor'].map(join))
  const [billId, fleurId] = [(await get('/me', bill)).id, (await get('/me', fleur)).id]
  const jpeg = Buffer.from('ffd8ffe0', 'hex')
  const picture = (data) => post('/account/picture', { data: data.toString('base64') }, bill)
  assert.equal((await picture(Buffer.from('<svg onload=alert(1)>'))).status, 400)
  assert.equal((await picture(Buffer.concat([jpeg, Buffer.alloc(300 * 1024)]))).status, 400)
  assert.equal((await picture(jpeg)).status, 204)
  const { avatar } = await get('/me', bill)
  const image = await fetch(`${base}/avatars/${avatar}`, { headers: { cookie: fleur } })
  assert.equal(image.headers.get('content-type'), 'image/jpeg')
  assert.deepEqual(Buffer.from(await image.arrayBuffer()), jpeg)
  assert.equal((await fetch(`${base}/avatars/${avatar}`)).status, 401)
  await del('/account/picture', bill)
  assert.equal((await fetch(`${base}/avatars/${avatar}`, { headers: { cookie: fleur } })).status, 404)

  const shared = await (await post('/rooms', { name: 'Shell Cottage', crest: 'ravenclaw' }, bill)).json()
  await post(`/rooms/${shared.id}/members/${fleurId}`, {}, bill)
  const alone = await (await post('/rooms', { name: 'Gringotts', crest: 'ravenclaw' }, bill)).json()
  await post(`/messages/${fleurId}`, { text: 'hello' }, bill)
  for (const text of ['one', 'two']) await post(`/rooms/${shared.id}/messages`, { text }, bill)
  await post(`/rooms/${shared.id}/messages/read`, {}, fleur)

  const tab = await listen(fleur, 'fleur-tab')
  assert.equal((await post('/account/delete', { password: 'wrong' }, bill)).status, 403)
  assert.equal((await post('/account/delete', { password: 'alohomora' }, bill)).status, 204)
  assert.equal((await tab.nextEvent()).gone, billId)
  await tab.close()
  assert.equal((await me(bill)).status, 401)
  assert.deepEqual(await get('/conversations', fleur), [])
  assert.deepEqual(await get(`/rooms/${shared.id}/messages`, fleur), [])
  assert.equal(await db.collection('rooms').countDocuments({ _id: alone.id }), 0)

  // Fleur is now the keeper, and new messages still count as unread for her.
  await post(`/rooms/${shared.id}/members/${(await get('/me', viktor)).id}`, {}, fleur)
  await post(`/rooms/${shared.id}/messages`, { text: 'three' }, viktor)
  assert.equal((await get('/rooms', fleur))[0].unread, 1)

  await db.collection('users').deleteMany({ _id: { $gt: billId } }) // even as the newest account, the id is not given out again
  assert.ok((await get('/me', await join('charlie'))).id > billId)
})

test('replies, reacts and shows what was read', async () => {
  const [hannah, ernie, susan] = await Promise.all(['hannah', 'ernie', 'susan'].map(join))
  const [hannahId, ernieId, susanId] = await Promise.all([hannah, ernie, susan].map(async (cookie) => (await get('/me', cookie)).id))
  const write = async (text, replyTo) => (await post(`/messages/${ernieId}`, { text, replyTo }, hannah)).json()
  const thread = () => get(`/messages/${ernieId}`, hannah)
  const read = () => post(`/messages/${hannahId}/read`, {}, ernie)

  const { message: first } = await write('one')
  const { message: answer } = await write('two', first.id)
  assert.deepEqual([answer.reply.text, answer.reply.from], ['one', 'hannah'])
  assert.equal((await post(`/messages/${susanId}`, { text: 'psst', replyTo: first.id }, hannah)).status, 404) // another chat

  const reactTo = (id, emoji, cookie, person = hannahId) => post(`/messages/${person}/${id}/reaction`, { emoji }, cookie)
  assert.equal((await reactTo(first.id, '<b>', ernie)).status, 400)
  assert.equal((await reactTo(first.id, '⚡', susan)).status, 404)
  assert.equal((await reactTo(first.id, '⚡', ernie)).status, 204)
  assert.equal((await reactTo(first.id, '❤️', ernie)).status, 204)
  assert.deepEqual((await thread())[0].reactions, [{ emoji: '❤️', name: 'ernie', userId: ernieId }])
  await reactTo(first.id, null, ernie)
  assert.deepEqual((await thread())[0].reactions, [])

  assert.equal((await thread())[0].delivered, 0)
  const tab = await listen(hannah, 'hannah-tab')
  const reader = await listen(ernie, 'ernie-tab')
  assert.equal((await tab.nextEvent()).refresh, true)
  assert.deepEqual((await thread()).map((m) => [m.delivered, m.seen]), [[1, 0], [1, 0]]) // connected, not read yet
  await read()
  assert.equal((await tab.nextEvent()).refresh, true)
  await tab.close()
  assert.deepEqual((await thread()).map((m) => m.seen), [1, 1])
  await post('/account/receipts', { on: false }, ernie)
  assert.equal((await write('three')).message.delivered, 1)
  await reader.close()
  await read()
  await post('/account/receipts', { on: true }, ernie)
  assert.equal((await thread())[2].seen, 0) // read while receipts were off stays private
  assert.equal((await get('/conversations', ernie))[0].unread, 0)
  await post('/account/receipts', { on: false }, hannah)
  assert.equal((await thread())[0].seen, 0) // hiding yours hides theirs
  await post('/account/receipts', { on: true }, hannah)

  await reactTo(first.id, '⚡', ernie)
  await del(`/messages/${ernieId}/${first.id}`, hannah)
  const [burned, quoting] = await thread()
  assert.deepEqual([burned.reactions, quoting.reply.text, quoting.reply.deleted], [[], '', 1])

  const room = `/rooms/${(await (await post('/rooms', { name: 'Kitchens', crest: 'hufflepuff' }, hannah)).json()).id}`
  await post(`${room}/members/${ernieId}`, {}, hannah)
  const { message: note } = await (await post(`${room}/messages`, { text: 'tea' }, hannah)).json()
  const inRoom = async () => (await get(`${room}/messages`, hannah))[0]
  assert.deepEqual([(await inRoom()).delivered, (await inRoom()).seen], [0, 0])
  await (await listen(ernie, 'ernie-again')).close()
  assert.equal((await inRoom()).delivered, 1)
  await post(`${room}/messages/read`, {}, ernie)
  assert.equal((await inRoom()).seen, 1)
  assert.equal((await post(`${room}/messages/${note.id}/reaction`, { emoji: '😂' }, susan)).status, 404)
  assert.equal((await post(`${room}/messages/${note.id}/reaction`, { emoji: '😂' }, ernie)).status, 204)
  assert.equal((await inRoom()).reactions[0].emoji, '😂')
  assert.equal((await (await post(`${room}/messages`, { text: 'yes', replyTo: note.id }, ernie)).json()).message.reply.from, 'hannah')
})

test('keeps memories for a day and shows whereabouts', async () => {
  const [tonks, remus, sirius] = await Promise.all(['tonks', 'remus', 'sirius'].map(join))
  const [tonksId, remusId] = [(await get('/me', tonks)).id, (await get('/me', remus)).id]
  await post(`/messages/${remusId}`, { text: 'wotcher' }, tonks)
  await post(`/messages/${tonksId}`, { text: 'hello?' }, sirius) // writing to Tonks does not show you Tonks's memories
  const photo = Buffer.from('ffd8ffe0', 'hex').toString('base64')
  assert.equal((await post('/memories', { text: ' ' }, tonks)).status, 400)
  assert.equal((await post('/memories', { media: Buffer.from('<svg>').toString('base64') }, tonks)).status, 400)
  assert.equal((await post('/memories', { text: 'pink hair', media: photo }, tonks)).status, 204)

  const [memory] = await get('/memories', remus)
  assert.deepEqual([memory.text, memory.type, memory.person.name], ['pink hair', 'image/jpeg', 'tonks'])
  assert.deepEqual(await get('/memories', sirius), [])
  const picture = async (cookie) => (await fetch(`${base}/memories/${memory.id}/media`, { headers: { cookie } })).status
  assert.deepEqual([await picture(remus), await picture(sirius)], [200, 404])
  const video = Buffer.concat([Buffer.from('00000018', 'hex'), Buffer.from('ftypmp42'), Buffer.alloc(11 * 1024 * 1024)]) // heavier than a parcel may be
  assert.equal((await post('/memories', { media: video.toString('base64') }, tonks)).status, 204)
  const film = (await get('/memories', remus))[1]
  const piece = await fetch(`${base}/memories/${film.id}/media`, { headers: { cookie: remus, range: 'bytes=4-7' } })
  assert.deepEqual([piece.status, piece.headers.get('content-type'), await piece.text()], [206, 'video/mp4', 'ftyp'])
  await post(`/blocks/${remusId}`, {}, tonks)
  assert.equal(await picture(remus), 404)
  await del(`/blocks/${remusId}`, tonks)
  assert.equal((await del(`/memories/${memory.id}`, remus)).status, 404)

  await db.collection('memories').updateMany({}, { $inc: { createdAt: -24 * 60 * 60 * 1000 } })
  assert.deepEqual([await get('/memories', remus), await picture(tonks)], [[], 404])

  assert.equal((await post('/account/status', { status: 'x'.repeat(61) }, tonks)).status, 400)
  assert.equal((await post('/account/status', { status: ' Hiding from Filch\u202e ' }, tonks)).status, 204)
  assert.equal((await get('/conversations', remus))[0].status, 'Hiding from Filch')
  await post('/account/status', { status: '' }, tonks)
  assert.equal((await get('/conversations', remus))[0].status, null)
})

test('answers health checks and unknown paths', async () => {
  const health = await fetch(`${root}/health`)
  assert.equal(health.status, 200)
  assert.deepEqual([(await health.json()).status, health.headers.get('cache-control')], ['ok', 'no-store'])
  assert.equal((await fetch(`${root}/api/me`)).status, 404) // only the versioned API exists
  const unknown = await fetch(`${root}/nowhere`)
  assert.deepEqual([unknown.status, (await unknown.json()).error], [404, 'There is no such path in the castle.'])
})

test('stops password guessing on one account only', async () => {
  const statuses = await Promise.all(Array.from({ length: 21 }, () => post('/login', { email: 'peeves@hogwarts.example' }).then((res) => res.status)))
  assert.equal(statuses.filter((status) => status === 429).length, 1)
  assert.equal((await post('/login', harry)).status, 200)
})
