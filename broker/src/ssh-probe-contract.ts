import * as z from 'zod/v4'

export const SSH_PROBE_PATH = '/v1/ssh/probe'
export const HTTPS_PROBE_PATH = '/v1/https/probe'
export const ENV_PROBE_PATH = '/v1/env/probe'
export const sshProbeHandleSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/u)
export const sshProbeRequestSchema = z.strictObject({ operationKey: z.uuid() })
export const sshProbeStatusSchema = z.strictObject({
  requestHandle: sshProbeHandleSchema,
  status: z.enum(['PENDING_LOCAL_APPROVAL', 'EXECUTING', 'DENIED', 'EXPIRED', 'CONNECTED', 'FAILED', 'CANCELLED']),
  expiresAt: z.number().int().positive(),
})
export const envProbeStatusSchema = sshProbeStatusSchema.extend({
  status: z.enum(['PENDING_LOCAL_APPROVAL', 'EXECUTING', 'DENIED', 'EXPIRED', 'SUCCEEDED', 'FAILED', 'CANCELLED']),
})
