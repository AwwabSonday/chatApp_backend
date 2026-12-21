import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createApp, matchScore } from './app.js'

const { app, db } = createApp(':memory:')
const server = app.listen(0)
const base = `http://localhost:${server.address().port}/api`
after(() => server.close())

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

const harry = { name: 'Harry Potter', email: 'Harry@Hogwarts.example', password: 'caput draconis' }

test('register, log out, log in', async () => {
  const registered = await post('/register', harry)
  assert.equal(registered.status, 201)
  assert.equal(registered.headers.get('set-cookie'), null)
  const first = await post('/login', harry)
  assert.match(first.headers.get('set-cookie'), /HttpOnly; SameSite=Lax/)
  const cookie = sessionOf(first)
  assert.deepEqual(await (await me(cookie)).json(), { id: 1, name: 'Harry Potter', email: 'harry@hogwarts.example' })

  assert.equal((await post('/logout', {}, cookie)).status, 204)
  assert.equal((await me(cookie)).status, 401)

  const loggedIn = await post('/login', harry)
  assert.equal(loggedIn.status, 200)
  assert.equal((await me(sessionOf(loggedIn))).status, 200)

  db.exec('UPDATE sessions SET expires_at = 1')
  assert.equal((await me(sessionOf(loggedIn))).status, 401)
})

test('stores neither the password nor the session token', () => {
  const dump = JSON.stringify([db.prepare('SELECT * FROM users').all(), db.prepare('SELECT * FROM sessions').all()])
  assert.ok(!dump.includes(harry.password))
  assert.match(db.prepare('SELECT password_hash FROM users').get().password_hash, /^[0-9a-f]{32}:[0-9a-f]{128}$/)
  assert.match(db.prepare('SELECT token_hash FROM sessions').get().token_hash, /^[0-9a-f]{64}$/)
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
  assert.equal(db.prepare('SELECT count(*) AS n FROM room_messages').get().n, 0)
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
  assert.deepEqual((await search('ced', cho))[0], { id: cedricId, name: 'cedric', email: 'c•••@hogwarts.example' })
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
  assert.equal((await get('/conversations', george))[0].parcel, 1)

  assert.equal((await del(`/messages/${fredId}/${message.id}`, george)).status, 404)
  assert.equal((await del(`/messages/${georgeId}/${message.id}`, percy)).status, 404)
  assert.equal((await get('/conversations', george))[0].unread, 1)
  assert.equal((await del(`/messages/${georgeId}/${message.id}`, fred)).status, 200)
  assert.equal((await open(george)).status, 404)
  const [burned] = await get(`/messages/${fredId}`, george)
  assert.deepEqual([burned.text, burned.deleted, burned.fileId], ['', 1, null])
  assert.equal((await get('/conversations', george))[0].unread, 0)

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
  assert.equal(db.prepare('SELECT count(*) AS n FROM files').get().n, 0)
})

test('blocks people and limits calls and sending', async () => {
  const [neville, gregory] = await Promise.all(['neville', 'gregory'].map(join))
  const [nevilleId, gregoryId] = [(await get('/me', neville)).id, (await get('/me', gregory)).id]
  const ring = () => post(`/calls/${nevilleId}`, { id: 'c1', type: 'ring' }, gregory)
  const write = () => post(`/messages/${nevilleId}`, { text: 'hi' }, gregory)

  assert.equal((await write()).status, 201)
  assert.equal((await ring()).status, 403) // no reply yet
  await post(`/messages/${gregoryId}`, { text: 'What?' }, neville)
  assert.equal((await ring()).status, 409) // offline
  const stream = await fetch(`${base}/stream`, { headers: { cookie: neville } })
  const reader = stream.body.pipeThrough(new TextDecoderStream()).getReader()
  await reader.read()
  assert.equal((await ring()).status, 204)
  assert.equal(JSON.parse((await reader.read()).value.replace('data: ', '')).call.type, 'ring')
  assert.equal((await post(`/calls/${nevilleId}`, { id: 'c1', type: 'explode' }, gregory)).status, 400)
  await reader.cancel()

  assert.equal((await post(`/blocks/${gregoryId}`, {}, neville)).status, 204)
  assert.equal((await write()).status, 404)
  assert.equal((await ring()).status, 404)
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

test('stops password guessing on one account only', async () => {
  const statuses = await Promise.all(Array.from({ length: 21 }, () => post('/login', { email: 'peeves@hogwarts.example' }).then((res) => res.status)))
  assert.equal(statuses.filter((status) => status === 429).length, 1)
  assert.equal((await post('/login', harry)).status, 200)
})
