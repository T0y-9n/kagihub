import { randomBytes } from 'node:crypto'
import * as z from 'zod/v4'
import type { sshProbeStatusSchema } from './ssh-probe-contract.js'
import { BrokerError } from './store.js'

export const sshProbeDecisionSchema = z.strictObject({ decision: z.enum(['approve', 'deny']) })
export const sshProbeResultSchema = z.strictObject({ status: z.enum(['CONNECTED', 'FAILED', 'CANCELLED']) })
export const envProbeResultSchema = z.strictObject({ status: z.enum(['SUCCEEDED', 'FAILED', 'CANCELLED']) })

const TTL_MS = 120_000
const MAX_RETAINED = 128

type ProbeResult = z.infer<typeof sshProbeResultSchema | typeof envProbeResultSchema>['status']
type ConnectionProbeView = z.infer<typeof sshProbeStatusSchema>
type ProbeView = Omit<ConnectionProbeView, 'status'> & { status: ConnectionProbeView['status'] | 'SUCCEEDED' }
export type ProbeRequester = 'code-rei-adapter-host' | 'key-vault-cli'
interface ProbeRequest extends ProbeView { operationKey: string; requester: ProbeRequester }

export class SshProbeQueue {
  private readonly requests = new Map<string, ProbeRequest>()

  constructor(private readonly now: () => number = Date.now) {}

  enqueue(requester: ProbeRequester, operationKey: string): ProbeView {
    const now = this.now()
    for (const [handle, request] of this.requests) {
      if (now >= request.expiresAt + TTL_MS) this.requests.delete(handle)
    }
    const existing = [...this.requests.values()].find(request => request.requester === requester && request.operationKey === operationKey)
    if (existing) return this.view(existing)
    if (this.requests.size >= MAX_RETAINED) throw new BrokerError('RATE_LIMITED')
    const request: ProbeRequest = {
      operationKey,
      requester,
      requestHandle: randomBytes(32).toString('base64url'),
      status: 'PENDING_LOCAL_APPROVAL',
      expiresAt: now + TTL_MS,
    }
    this.requests.set(request.requestHandle, request)
    return this.view(request)
  }

  pending(): Array<ProbeView & { requester: ProbeRequester }> {
    return [...this.requests.values()].map(request => ({ ...this.view(request), requester: request.requester }))
      .filter(request => request.status === 'PENDING_LOCAL_APPROVAL')
  }

  status(requester: ProbeRequester, handle: string): ProbeView {
    const request = this.require(handle)
    if (request.requester !== requester) throw new BrokerError('REQUEST_NOT_FOUND')
    return this.view(request)
  }

  decide(handle: string, decision: 'approve' | 'deny'): ProbeView {
    const request = this.require(handle)
    if (this.view(request).status !== 'PENDING_LOCAL_APPROVAL') throw new BrokerError('INVALID_STATE_TRANSITION')
    request.status = decision === 'approve' ? 'EXECUTING' : 'DENIED'
    return this.view(request)
  }

  complete(handle: string, result: ProbeResult): ProbeView {
    const request = this.require(handle)
    const status = this.view(request).status
    if (status === result) return this.view(request)
    if (status !== 'EXECUTING') throw new BrokerError('INVALID_STATE_TRANSITION')
    request.status = result
    return this.view(request)
  }

  private require(handle: string): ProbeRequest {
    const request = this.requests.get(handle)
    if (!request || this.now() >= request.expiresAt + TTL_MS) throw new BrokerError('REQUEST_NOT_FOUND')
    return request
  }

  private view(request: ProbeRequest): ProbeView {
    if (this.now() >= request.expiresAt && (request.status === 'PENDING_LOCAL_APPROVAL' || request.status === 'EXECUTING')) {
      request.status = 'EXPIRED'
    }
    return { requestHandle: request.requestHandle, status: request.status, expiresAt: request.expiresAt }
  }
}
