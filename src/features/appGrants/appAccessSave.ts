import type { AppAccessState } from './appGrants'

export function applySavedAppAccess<Session>(
  before: Session,
  live: Session | null,
  saved: Session,
  state: AppAccessState,
  apply: (session: Session, access: AppAccessState) => void,
): AppAccessState {
  if (live !== before) throw new Error('Vault changed')
  apply(saved, state)
  return state
}
