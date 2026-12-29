export interface Cdp {
  send<T = unknown>(method: string, params?: Record<string, unknown>): Promise<T>
  close(): void
}

export interface ChromiumProcess {
  debugPort: number
  shutdown(options?: { beforeRemove?: (profileDirectory: string) => void | Promise<void> }): Promise<void>
}

export function freePort(): Promise<number>
export function retry<T>(task: () => T | Promise<T>, message: string, timeoutMs?: number): Promise<T>
export function evaluate<T = unknown>(client: Cdp, expression: string): Promise<T>
export function openTarget(debugPort: number, url: string): Promise<{ webSocketDebuggerUrl: string }>
export function attach(target: { webSocketDebuggerUrl: string }, clients: Cdp[], domains?: string[]): Promise<Cdp>
export function launchChromium(options: {
  profilePrefix: string
  clients: Cdp[]
  headless?: boolean
  visible?: boolean
  withExtension?: boolean
}): Promise<ChromiumProcess>
