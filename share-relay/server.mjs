// Starts the share-link relay: `node share-relay/server.mjs` (PORT, default 8790; HOST, default 127.0.0.1).
// Put it behind an HTTPS front (nginx, Caddy, a tunnel) before giving links to anyone; set
// TRUST_PROXY=1 only when that front sets X-Forwarded-For, so the per-address limit sees real addresses.
// CREATES_PER_HOUR (default 30) is how many links one sender may make in an hour.
// The relay also passes messages between a PC and an iPhone that reads a Japanese My Number card to unlock
// a vault (card-box.mjs). It holds only ciphertext, for three minutes. CARD_BOXES=0 turns that part off.
import { createShareRelay } from './relay.mjs'

const port = Number(process.env.PORT ?? 8790)
const host = process.env.HOST ?? '127.0.0.1'
const createsPerHour = Number(process.env.CREATES_PER_HOUR ?? 30)
if (!Number.isSafeInteger(createsPerHour) || createsPerHour < 1) throw new Error('CREATES_PER_HOUR must be a whole number of 1 or more')
const relay = createShareRelay({
  trustProxy: process.env.TRUST_PROXY === '1',
  createLimit: { windowMs: 3_600_000, max: createsPerHour },
  cardBoxes: process.env.CARD_BOXES !== '0',
})
const bound = await relay.listen(port, host)
console.log(`share relay listening on http://${host}:${bound}`)
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => { void relay.close().then(() => process.exit(0)) })
