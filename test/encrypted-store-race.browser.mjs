// Each instance belongs to a different tab in the same isolated HTTPS origin.
// The trial vault's generated unlock material stays in those tabs.
export function vaultRaceFixture(api, label) {
  const channel = new BroadcastChannel('key-vault-storage-race')
  let passphrase, key, session, expectedRevision
  const draft = () => api.draftToEntry({
    kind: 'group', title: label, space: 'personal', parentId: null, url: '', username: '', password: '',
    tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false,
  })
  const unlock = () => api.unlockLocalVault(passphrase, key)
  return {
    listen() {
      channel.onmessage = async ({ data }) => {
        passphrase = data.passphrase
        key = data.key
        session = (await unlock()).session
        expectedRevision = session.personal.revision
        channel.postMessage('ready')
      }
    },
    async create() {
      passphrase = crypto.randomUUID()
      key = await api.generateKeyFile()
      session = await api.createLocalVault(passphrase, key)
      expectedRevision = session.personal.revision
      const ready = new Promise(resolve => { channel.onmessage = ({ data }) => { if (data === 'ready') resolve() } })
      channel.postMessage({ passphrase, key })
      await ready
    },
    async write(refreshSession = false) {
      const current = refreshSession ? (await unlock()).session : session
      try {
        await api.saveLocalVault([draft()], current, undefined, undefined, {
          space: 'personal', signal: new AbortController().signal, expectedRevision,
        })
        return 'saved'
      } catch (error) {
        return error.name
      }
    },
    async read() {
      const { entries, session: current } = await unlock()
      return { titles: entries.map(entry => entry.title), revisionAdvance: current.personal.revision - expectedRevision }
    },
    close() {
      channel.close()
      api.clearVaultSession(session)
    },
  }
}
