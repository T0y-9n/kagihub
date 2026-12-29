import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { parentPort } from 'node:worker_threads'
import type { VaultExportWorkerRequest, VaultExportWorkerResponse } from './vaultExport'

const port = parentPort
if (!port) throw new Error('Vault export worker needs a parent port')
Object.assign(globalThis, { DOMParser, XMLSerializer })

const processRequest = import('./vaultExport').then(({ processVaultExportWorkerRequest }) => processVaultExportWorkerRequest)

port.on('message', (request: VaultExportWorkerRequest) => {
  void processRequest
    .then((processVaultExportWorkerRequest) => processVaultExportWorkerRequest(request))
    .then((response) => {
      if (response.ok) port.postMessage(response, [response.data])
      else port.postMessage(response)
    })
    .catch(() => port.postMessage({ ok: false, message: 'KeePass export failed' } satisfies VaultExportWorkerResponse))
})
