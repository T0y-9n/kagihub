import { decodeQrImage, rgbaToGrayscale } from '../../core'
import { t } from '../../i18n/translate'

/**
 * Shared QR reading for the recovery sheet and device pairing.
 * Prefers the platform `BarcodeDetector` when the browser ships one; otherwise
 * the in-repo decoder (`core/qr.ts`) runs on the pixels. There is exactly one
 * decoder path so both features behave the same way.
 */

interface BarcodeDetectorLike {
  detect(source: ImageBitmapSource): Promise<Array<{ rawValue: string; format: string }>>
}
interface BarcodeDetectorConstructor {
  new (options?: { formats?: string[] }): BarcodeDetectorLike
  getSupportedFormats?(): Promise<string[]>
}

let platformDetector: BarcodeDetectorLike | null | undefined

async function nativeDetector(): Promise<BarcodeDetectorLike | null> {
  if (platformDetector !== undefined) return platformDetector
  platformDetector = null
  const constructor = (globalThis as { BarcodeDetector?: BarcodeDetectorConstructor }).BarcodeDetector
  if (constructor) {
    try {
      const formats = constructor.getSupportedFormats ? await constructor.getSupportedFormats() : ['qr_code']
      if (formats.includes('qr_code')) platformDetector = new constructor({ formats: ['qr_code'] })
    } catch { platformDetector = null }
  }
  return platformDetector
}

export const CAMERA_VIDEO_CONSTRAINTS = {
  facingMode: { ideal: 'environment' },
  width: { ideal: 2560 },
  height: { ideal: 1440 },
  frameRate: { ideal: 30 },
} satisfies MediaTrackConstraints

export function cameraFrameCrop(sourceWidth: number, sourceHeight: number) {
  const inset = 0.12
  return {
    x: Math.round(sourceWidth * inset),
    y: Math.round(sourceHeight * inset),
    width: Math.max(1, Math.round(sourceWidth * (1 - inset * 2))),
    height: Math.max(1, Math.round(sourceHeight * (1 - inset * 2))),
  }
}

function pixelsOf(source: HTMLVideoElement | ImageBitmap | HTMLImageElement, options: { maxSide?: number; cropToViewfinder?: boolean } = {}): ImageData {
  const sourceWidth = 'videoWidth' in source ? source.videoWidth : source.width
  const sourceHeight = 'videoHeight' in source ? source.videoHeight : source.height
  if (!sourceWidth || !sourceHeight) throw new Error('Frame is not ready')
  const crop = options.cropToViewfinder
    ? cameraFrameCrop(sourceWidth, sourceHeight)
    : { x: 0, y: 0, width: sourceWidth, height: sourceHeight }
  const maxSide = options.maxSide ?? 1600
  const scale = Math.min(1, maxSide / Math.max(crop.width, crop.height))
  const canvas = document.createElement('canvas')
  canvas.width = Math.max(1, Math.round(crop.width * scale))
  canvas.height = Math.max(1, Math.round(crop.height * scale))
  const context = canvas.getContext('2d', { willReadFrequently: true })
  if (!context) throw new Error('Canvas is unavailable')
  context.drawImage(source, crop.x, crop.y, crop.width, crop.height, 0, 0, canvas.width, canvas.height)
  return context.getImageData(0, 0, canvas.width, canvas.height)
}

/** Decodes one QR text from a drawable source; returns null when no symbol is visible. */
export async function readQrFromSource(source: HTMLVideoElement | ImageBitmap | HTMLImageElement, cropToViewfinder = false): Promise<string | null> {
  const native = await nativeDetector()
  if (native) {
    try {
      const results = await native.detect(source)
      const hit = results.find((result) => result.rawValue)
      if (hit) return hit.rawValue
    } catch { /* fall through to the in-repo decoder */ }
  }
  const pixels = pixelsOf(source, { cropToViewfinder })
  try { return decodeQrImage(rgbaToGrayscale(pixels.data, pixels.width, pixels.height)).text }
  catch { return null }
}

/** Decodes a QR symbol from a picked image file (camera roll or a scanned recovery sheet). */
export async function readQrFromFile(file: File): Promise<string> {
  if (!file.type.startsWith('image/')) throw new Error(t('画像ファイルを選んでください。'))
  let bitmap: ImageBitmap
  try { bitmap = await createImageBitmap(file) }
  catch { throw new Error(t('画像を読めませんでした。別の画像を選んでください。')) }
  try {
    const text = await readQrFromSource(bitmap)
    if (!text) throw new Error(t('画像からQRコードを読み取れませんでした。'))
    return text
  } finally { bitmap.close() }
}

export interface CameraScan {
  stop(): void
}

/**
 * Starts the rear camera into `video` and polls frames until a QR symbol is accepted.
 * `onResult` receives the decoded text; the stream is stopped only after it resolves (accepted).
 * When `onResult` throws (e.g. a recovery payload that fails verification) the camera keeps running so
 * the user can simply re-aim; the same text is not delivered again until a different symbol is seen.
 */
export async function startCameraScan(video: HTMLVideoElement, onResult: (text: string) => void | Promise<void>, intervalMs = 200): Promise<CameraScan> {
  if (!navigator.mediaDevices?.getUserMedia) throw new Error(t('この端末ではカメラを使えません。画像ファイルから読み取ってください。'))
  let stream: MediaStream
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: CAMERA_VIDEO_CONSTRAINTS, audio: false })
  } catch (caught) {
    const name = caught instanceof Error ? caught.name : ''
    if (name === 'NotAllowedError' || name === 'SecurityError') throw new Error(t('カメラの使用が許可されていません。画像ファイルから読み取ってください。'))
    if (name === 'NotFoundError' || name === 'OverconstrainedError') throw new Error(t('カメラが見つかりません。画像ファイルから読み取ってください。'))
    throw new Error(t('カメラを開けませんでした。画像ファイルから読み取ってください。'))
  }
  const release = () => {
    for (const track of stream.getTracks()) track.stop()
    video.srcObject = null
  }
  video.srcObject = stream
  video.setAttribute('playsinline', 'true')
  video.muted = true
  // The caller has nothing to stop yet, so a failed start must turn the camera off here.
  try { await video.play() }
  catch { release(); throw new Error(t('カメラを開けませんでした。画像ファイルから読み取ってください。')) }
  const track = stream.getVideoTracks()[0]
  if (track?.getCapabilities) {
    const capabilities = track.getCapabilities() as MediaTrackCapabilities & { focusMode?: string[] }
    if (capabilities.focusMode?.includes('continuous')) {
      try {
        await track.applyConstraints({ advanced: [{ focusMode: 'continuous' } as unknown as MediaTrackConstraintSet] })
      } catch { /* fixed-focus cameras continue with their negotiated settings */ }
    }
  }
  let active = true
  let timer = 0
  const stop = () => {
    if (!active) return
    active = false
    window.clearTimeout(timer)
    release()
  }
  let rejectedText = ''
  const tick = async () => {
    if (!active) return
    try {
      if (video.readyState >= 2) {
        const text = await readQrFromSource(video, true)
        if (text && text !== rejectedText) {
          try { await onResult(text); stop(); return }
          catch { rejectedText = text } // verification failed: keep the camera open for another attempt
        }
        if (!text) rejectedText = ''
      }
    } catch { /* keep polling */ }
    if (active) timer = window.setTimeout(() => void tick(), intervalMs)
  }
  timer = window.setTimeout(() => void tick(), intervalMs)
  return { stop }
}
