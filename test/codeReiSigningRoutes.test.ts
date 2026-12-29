// CR-BUG-0170: the desktop signer must accept every kernel path in signing-routes.json,
// the list the Code:Rei adapter host, the broker and the Rust bridge are held to.
// Each route is signed with one method only: GET for get_routes, POST for the rest.
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import { allowedRoute } from '../src/core/codeReiSigningBridge'

const SAMPLE_UUID = '10000000-0000-4000-8000-000000000001'
const contract = JSON.parse(
  readFileSync(new URL('../signing-routes.json', import.meta.url), 'utf8'),
) as { routes: string[]; get_routes?: string[]; rejected: string[] }
const concrete = (route: string) => route.replaceAll('{uuid}', SAMPLE_UUID)
const getRoutes = new Set(contract.get_routes ?? [])
const methodOf = (route: string) => (getRoutes.has(route) ? 'GET' : 'POST')
const otherMethod = (route: string) => (getRoutes.has(route) ? 'POST' : 'GET')

describe('desktop Code:Rei signing routes', () => {
  it('accepts every contract route with its method', () => {
    expect(contract.routes.filter((route) => !allowedRoute(concrete(route), methodOf(route)))).toEqual([])
  })

  it('refuses every contract route with the other method', () => {
    expect(contract.routes.filter((route) => allowedRoute(concrete(route), otherMethod(route)))).toEqual([])
  })

  it('accepts the memory recall search as GET', () => {
    expect(allowedRoute('/v1/memory/search', 'GET')).toBe(true)
  })

  it('refuses the rejected routes', () => {
    expect(contract.rejected.filter((route) => allowedRoute(concrete(route), 'POST'))).toEqual([])
  })
})
