export interface SearchMetadata {
  title: string
  aliases: string[]
  purpose: string
  hosts: string[]
}

export type SearchMatchReason = 'title' | 'alias' | 'purpose' | 'host'

export interface SearchCandidate {
  candidateLabel: string
  reasons: readonly [SearchMatchReason, ...SearchMatchReason[]]
}

/** Candidates are ordered by relevance. None of these states authorizes delivery. */
export type SearchCandidateResult =
  | { state: 'none'; candidates: readonly [] }
  | { state: 'single'; candidates: readonly [SearchCandidate] }
  | { state: 'multiple'; candidates: readonly [SearchCandidate, SearchCandidate, ...SearchCandidate[]] }
