import { createServer, type IncomingHttpHeaders, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

export interface RecordedRequest { method: string; url: string; headers: IncomingHttpHeaders }

const servers: Server[] = []

/** A real local HTTP server that answers in order (the last answer repeats) and keeps every request line and header. */
export async function recordingServer(answers: { headers?: Record<string, string>; body?: unknown }[]) {
  const requests: RecordedRequest[] = []
  const server = createServer((request, response) => {
    const answer = answers[Math.min(requests.length, answers.length - 1)]!
    requests.push({ method: request.method!, url: request.url!, headers: request.headers })
    request.resume()
    response.writeHead(200, { 'Content-Type': 'application/json', ...answer.headers })
    response.end(answer.body === undefined ? undefined : JSON.stringify(answer.body))
  })
  servers.push(server)
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, requests }
}

export async function closeRecordingServers(): Promise<void> {
  for (const server of servers.splice(0)) {
    server.closeAllConnections()
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }
}
