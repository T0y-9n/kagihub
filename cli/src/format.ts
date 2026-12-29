export interface CliCredential {
  id: string
  name: string
  username: string
  url: string
  fields: Record<string, string>
}

export function formatCredentialList(credentials: CliCredential[]): string {
  const clean = (value: string) => value.replace(/[\t\r\n]/gu, ' ')
  return credentials
    .map(({ name, username, url }) => [name, username, url].map(clean).join('\t'))
    .join('\n')
}

export function selectCredentialField(credential: CliCredential, field: string): string {
  const value = credential.fields[field]
  if (value === undefined) throw new Error('FIELD_NOT_FOUND')
  return value
}
