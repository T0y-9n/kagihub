/**
 * Files dragged onto the window (1Password / KeePassXC "drop a file to attach").
 *
 * The desktop window hands drops to the WebView as HTML5 drag events (tauri.conf.json
 * `dragDropEnabled: false`), the same as the browser build, so a dropped file arrives as a File and
 * goes through the same attach path as the file picker (limits, encryption into the space pool).
 * Only the attachments section of the edit dialog takes a drop; everywhere else the window guard
 * below refuses it, so the WebView never opens or navigates to a dropped file.
 */

/** True when the drag carries files from the OS (not text or a link dragged inside the page). */
export function hasDraggedFiles(data: DataTransfer | null): boolean {
  return Boolean(data && [...data.types].includes('Files'))
}

/**
 * The files of a drop, and how many folders were left out. A folder shows up as a File with no
 * readable content, so it is recognised through its entry and not attached.
 */
export function droppedFiles(data: DataTransfer): { files: File[]; folders: number } {
  const files: File[] = []
  let folders = 0
  const items = [...data.items].filter((item) => item.kind === 'file')
  if (items.length === 0) return { files: [...data.files], folders }
  for (const item of items) {
    if (item.webkitGetAsEntry?.()?.isDirectory) { folders += 1; continue }
    const file = item.getAsFile()
    if (file) files.push(file)
  }
  return { files, folders }
}

/**
 * Refuse file drops the page did not take, so dropping a file outside the attachments section does
 * nothing instead of opening the file in the window. Returns the function that removes the guard.
 */
export function installFileDropGuard(target: Window): () => void {
  const refuse = (event: DragEvent) => {
    if (event.defaultPrevented || !hasDraggedFiles(event.dataTransfer)) return
    event.preventDefault()
    if (event.dataTransfer) event.dataTransfer.dropEffect = 'none'
  }
  target.addEventListener('dragover', refuse)
  target.addEventListener('drop', refuse)
  return () => {
    target.removeEventListener('dragover', refuse)
    target.removeEventListener('drop', refuse)
  }
}
