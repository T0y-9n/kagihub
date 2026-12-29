/** How long a notice stays: three seconds, or longer when the text takes longer to read. */
export function noticeDuration(message: string): number {
  const readingMs = [...message].reduce((total, character) => total + (character.charCodeAt(0) < 0x2000 ? 60 : 150), 1500)
  return Math.min(15_000, Math.max(3_000, readingMs))
}

export function VaultStatusNotice({ message }: { message: string }) {
  return <div className="notice-toast" role="status">{message}</div>
}
