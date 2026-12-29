/** A name that cannot replace the file it came from: the synced copy leaves out the KeePass recycle bin. */
export function syncedFileName(source: string): string {
  return `${source.replace(/\.kdbx$/i, '')}-synced.kdbx`
}
