/// <reference lib="webworker" />

import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import type { VaultExportWorkerRequest, VaultExportWorkerResponse } from './vaultExport'

const scope = self as DedicatedWorkerGlobalScope
Object.assign(globalThis, { DOMParser, XMLSerializer })

const processRequest = import('./vaultExport').then(({ processVaultExportWorkerRequest }) => processVaultExportWorkerRequest)

scope.onmessage = (event: MessageEvent<VaultExportWorkerRequest>) => {
  void processRequest
    .then((processVaultExportWorkerRequest) => processVaultExportWorkerRequest(event.data))
    .then((response: VaultExportWorkerResponse) => {
      if (response.ok) scope.postMessage(response, [response.data])
      else scope.postMessage(response)
    })
    .catch(() => scope.postMessage({ ok: false, message: 'KeePass export failed' } satisfies VaultExportWorkerResponse))
}
