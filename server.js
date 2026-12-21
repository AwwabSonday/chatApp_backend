import { createApp } from './app.js'

const port = process.env.PORT ?? 4000
const { app } = createApp(process.env.DB_PATH ?? `${import.meta.dirname}/chat.db`)

app.listen(port, (err) => {
  if (err) throw err
  console.log(`API on http://localhost:${port}`)
})
