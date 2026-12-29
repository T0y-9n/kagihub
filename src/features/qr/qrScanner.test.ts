import { describe, expect, it } from 'vitest'
import { CAMERA_VIDEO_CONSTRAINTS, cameraFrameCrop } from './qrScanner'

describe('QR camera capture profile', () => {
  it('uses the available 2K camera resolution instead of limiting capture to 720p', () => {
    expect(CAMERA_VIDEO_CONSTRAINTS.width).toEqual({ ideal: 2560 })
    expect(CAMERA_VIDEO_CONSTRAINTS.height).toEqual({ ideal: 1440 })
    expect(CAMERA_VIDEO_CONSTRAINTS.frameRate).toEqual({ ideal: 30 })
  })

  it('scans the visible center frame at higher effective QR resolution', () => {
    expect(cameraFrameCrop(2560, 1440)).toEqual({ x: 307, y: 173, width: 1946, height: 1094 })
  })
})
