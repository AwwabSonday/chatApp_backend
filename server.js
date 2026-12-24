import { createApp } from './app.js'

const port = process.env.PORT ?? 5000
const uri = process.env.MONGODB_URI ?? 'mongodb://localhost:27017/owl-post'

let app
try {
  ;({ app } = await createApp(uri))
} catch (err) {
  console.error(`Could not reach MongoDB at ${uri.replace(/\/\/[^@/]*@/, '//***@')}. Is it running?\n${err.message}`)
  process.exit(1)
}

app.listen(port, (err) => {
  if (err) throw err
  console.log(`API on http://localhost:${port}`)
})
