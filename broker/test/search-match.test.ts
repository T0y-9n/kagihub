import { expect, it } from 'vitest'
import type { SearchMetadata } from '../../shared/search-contract.js'
import { scoreSearchMetadata } from '../src/search-match.js'

// The broker matches a free-text query against the non-secret search metadata of one entry.
// These are the ways an AI or a person phrases a query that the old whole-string substring match missed.
const xserver: SearchMetadata = { title: 'XServer 契約', aliases: ['API キー', 'サーバー管理'], purpose: '本番の更新', hosts: ['secure.xserver.ne.jp'] }
const gmail: SearchMetadata = { title: 'メール', aliases: ['gmail'], purpose: '', hosts: ['accounts.google.com'] }

it('keeps the old exact and contained matches with their reasons', () => {
  expect(scoreSearchMetadata('xserver 契約', xserver)?.reasons).toEqual(['title', 'host'])
  expect(scoreSearchMetadata('api キー', xserver)?.reasons).toEqual(['alias'])
  expect(scoreSearchMetadata('https://www.secure.xserver.ne.jp/login', xserver)?.reasons).toEqual(['host'])
})

it('matches a query of several words when every word hits some field', () => {
  expect(scoreSearchMetadata('xserver api', xserver)?.reasons).toEqual(['title', 'alias', 'host'])
  expect(scoreSearchMetadata('xserver 給与', xserver)).toBeNull()
})

it('ignores katakana against hiragana and the spaces and separators between letters', () => {
  expect(scoreSearchMetadata('さーばーかんり', { ...xserver, aliases: ['サーバーカンリ'] })?.reasons).toEqual(['alias'])
  expect(scoreSearchMetadata('x-server', xserver)?.reasons).toEqual(['title', 'host'])
  expect(scoreSearchMetadata('apiキー', xserver)?.reasons).toEqual(['alias'])
  expect(scoreSearchMetadata('ＧＭＡＩＬ', gmail)?.reasons).toEqual(['alias'])
})

it('accepts one mistyped letter in a word of four or more, and ranks it below a real match', () => {
  const typo = scoreSearchMetadata('gmial', gmail)
  const exact = scoreSearchMetadata('gmail', gmail)
  expect(typo?.reasons).toEqual(['alias'])
  expect(exact!.score).toBeGreaterThan(typo!.score)
  expect(scoreSearchMetadata('xsever', xserver)?.reasons).toEqual(['title', 'host'])
})

it('does not stretch short words or two mistakes into a match', () => {
  expect(scoreSearchMetadata('gmil', { ...gmail, aliases: ['gmai'] })).toBeNull()
  expect(scoreSearchMetadata('gmeil', { ...gmail, aliases: ['gmal'] })).toBeNull()
  expect(scoreSearchMetadata('gmxyl', gmail)).toBeNull()
  expect(scoreSearchMetadata('zzz', gmail)).toBeNull()
})
