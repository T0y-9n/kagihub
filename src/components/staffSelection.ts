/** The list is read again while it is open; the person already chosen stays chosen as long as they are still in it. */
export function keptStaffSelection(staff: readonly { id: string; status: string }[], current: string): string {
  if (staff.some((user) => user.id === current)) return current
  return staff.find((user) => user.status === 'active')?.id ?? staff[0]?.id ?? ''
}
