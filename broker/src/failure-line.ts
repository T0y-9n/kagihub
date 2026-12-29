/**
 * One line for a log: the kind of the error, its fixed code and where it was thrown.
 * The message is left out because it can quote request data.
 */
export function describeFailure(error: unknown): string {
  if (!(error instanceof Error)) return 'unknown error'
  const code = (error as NodeJS.ErrnoException).code
  const place = error.stack?.split('\n').filter(line => /^\s+at /u.test(line))
    .map(line => /([^\\/():]+\.[cm]?[jt]s):(\d+):\d+\)?$/u.exec(line)).find(match => match !== null)
  return `${error.name}${typeof code === 'string' && /^[A-Z_0-9]+$/u.test(code) ? ` ${code}` : ''}${place ? ` at ${place[1]}:${place[2]}` : ''}`
}

/** The configuration checks throw plain errors with fixed texts; anything else may quote a value. */
export function describeConfigFailure(error: unknown): string {
  return error instanceof Error && error.name === 'Error' && (error as NodeJS.ErrnoException).code === undefined
    ? error.message : describeFailure(error)
}
