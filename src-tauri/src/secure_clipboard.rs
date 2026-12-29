use sha2::{Digest, Sha256};
use std::{
    ptr, slice,
    sync::{Mutex, PoisonError},
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{GlobalFree, HGLOBAL},
    System::{
        DataExchange::{
            CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable,
            OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
        },
        Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT},
        Ole::CF_UNICODETEXT,
    },
};

const OPEN_ATTEMPTS: usize = 5;
const OPEN_RETRY_DELAY: Duration = Duration::from_millis(10);
const EXCLUDE_FROM_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";
const INCLUDE_IN_HISTORY: &str = "CanIncludeInClipboardHistory";
const UPLOAD_TO_CLOUD: &str = "CanUploadToCloudClipboard";

struct SensitiveBytes(Vec<u8>);

impl SensitiveBytes {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SensitiveBytes {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

struct SensitiveWide(Vec<u16>);

impl Drop for SensitiveWide {
    fn drop(&mut self) {
        wipe_wide(&mut self.0);
    }
}

/// Overwrites every byte with volatile stores so the wipe of a buffer that is
/// about to be freed cannot be removed as a dead store.
fn wipe_bytes(buffer: &mut [u8]) {
    for byte in buffer.iter_mut() {
        unsafe { ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// UTF-16 counterpart of `wipe_bytes`.
fn wipe_wide(buffer: &mut [u16]) {
    for unit in buffer.iter_mut() {
        unsafe { ptr::write_volatile(unit, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

struct ClipboardGuard;

impl ClipboardGuard {
    fn open() -> Result<Self, String> {
        for attempt in 0..OPEN_ATTEMPTS {
            if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
                return Ok(Self);
            }
            if attempt + 1 < OPEN_ATTEMPTS {
                thread::sleep(OPEN_RETRY_DELAY);
            }
        }
        Err("CLIPBOARD_BUSY".into())
    }

    fn close(self) -> Result<(), String> {
        if unsafe { CloseClipboard() } == 0 {
            return Err("CLIPBOARD_CLOSE_FAILED".into());
        }
        std::mem::forget(self);
        Ok(())
    }
}

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        unsafe { CloseClipboard() };
    }
}

struct OwnedGlobal {
    handle: HGLOBAL,
    size: usize,
}

impl OwnedGlobal {
    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let size = bytes.len().max(1);
        let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, size) };
        if handle.is_null() {
            return Err("CLIPBOARD_ALLOCATION_FAILED".into());
        }
        let destination = unsafe { GlobalLock(handle) };
        if destination.is_null() {
            unsafe { GlobalFree(handle) };
            return Err("CLIPBOARD_MEMORY_LOCK_FAILED".into());
        }
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), destination.cast::<u8>(), bytes.len()) };
        unsafe { GlobalUnlock(handle) };
        Ok(Self { handle, size })
    }

    fn transfer(mut self, format: u32) -> Result<(), String> {
        if unsafe { SetClipboardData(format, self.handle) }.is_null() {
            return Err("CLIPBOARD_SET_DATA_FAILED".into());
        }
        self.handle = ptr::null_mut();
        self.size = 0;
        Ok(())
    }
}

impl Drop for OwnedGlobal {
    fn drop(&mut self) {
        if self.handle.is_null() {
            return;
        }
        let memory = unsafe { GlobalLock(self.handle) };
        if !memory.is_null() {
            unsafe { ptr::write_bytes(memory.cast::<u8>(), 0, self.size) };
            unsafe { GlobalUnlock(self.handle) };
        }
        unsafe { GlobalFree(self.handle) };
    }
}

struct ClipboardFormats {
    exclude_from_monitor: u32,
    include_in_history: u32,
    upload_to_cloud: u32,
}

impl ClipboardFormats {
    fn register() -> Result<Self, String> {
        Ok(Self {
            exclude_from_monitor: register_format(EXCLUDE_FROM_MONITOR)?,
            include_in_history: register_format(INCLUDE_IN_HISTORY)?,
            upload_to_cloud: register_format(UPLOAD_TO_CLOUD)?,
        })
    }
}

fn register_format(name: &str) -> Result<u32, String> {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let format = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
    if format == 0 {
        Err("CLIPBOARD_FORMAT_REGISTRATION_FAILED".into())
    } else {
        Ok(format)
    }
}

fn write_secret_bytes(secret: &SensitiveBytes) -> Result<(), String> {
    let text = std::str::from_utf8(secret.as_slice()).map_err(|_| "CLIPBOARD_TEXT_INVALID")?;
    let wide = SensitiveWide(text.encode_utf16().chain([0]).collect());
    let wide_bytes = unsafe {
        slice::from_raw_parts(
            wide.0.as_ptr().cast::<u8>(),
            wide.0.len() * size_of::<u16>(),
        )
    };
    let formats = ClipboardFormats::register()?;
    let clipboard = ClipboardGuard::open()?;
    if unsafe { EmptyClipboard() } == 0 {
        return Err("CLIPBOARD_EMPTY_FAILED".into());
    }

    let write_result = (|| {
        OwnedGlobal::from_bytes(&[0])?.transfer(formats.exclude_from_monitor)?;
        OwnedGlobal::from_bytes(&0u32.to_ne_bytes())?.transfer(formats.include_in_history)?;
        OwnedGlobal::from_bytes(&0u32.to_ne_bytes())?.transfer(formats.upload_to_cloud)?;
        OwnedGlobal::from_bytes(wide_bytes)?.transfer(CF_UNICODETEXT as u32)
    })();
    if write_result.is_err() {
        unsafe { EmptyClipboard() };
    }
    let close_result = clipboard.close();
    write_result.and(close_result)
}

fn read_clipboard_utf8_from_open() -> Result<Option<SensitiveBytes>, String> {
    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT as u32) } == 0 {
        return Ok(None);
    }
    let handle = unsafe { GetClipboardData(CF_UNICODETEXT as u32) } as HGLOBAL;
    if handle.is_null() {
        return Err("CLIPBOARD_READ_FAILED".into());
    }
    let byte_size = unsafe { GlobalSize(handle) };
    if byte_size < size_of::<u16>() {
        return Err("CLIPBOARD_TEXT_INVALID".into());
    }
    let memory = unsafe { GlobalLock(handle) };
    if memory.is_null() {
        return Err("CLIPBOARD_MEMORY_LOCK_FAILED".into());
    }
    let wide = unsafe { slice::from_raw_parts(memory.cast::<u16>(), byte_size / size_of::<u16>()) };
    let terminator = wide.iter().position(|unit| *unit == 0);
    let decoded = terminator
        .ok_or_else(|| "CLIPBOARD_TEXT_INVALID".to_string())
        .and_then(|end| {
            String::from_utf16(&wide[..end]).map_err(|_| "CLIPBOARD_TEXT_INVALID".into())
        });
    unsafe { GlobalUnlock(handle) };
    decoded.map(|value| Some(SensitiveBytes(value.into_bytes())))
}

fn parse_sha256(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err("CLIPBOARD_HASH_INVALID".into());
    }
    let mut output = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or("CLIPBOARD_HASH_INVALID")?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or("CLIPBOARD_HASH_INVALID")?;
        output[index] = ((high << 4) | low) as u8;
    }
    Ok(output)
}

/// SHA-256 of the secret last written here. The page's timer that empties the clipboard ends with
/// the app, so the exit has to know what to look for. The hash never leaves this process.
static LAST_WRITTEN: Mutex<Option<[u8; 32]>> = Mutex::new(None);

#[tauri::command]
pub(crate) fn secure_clipboard_write(text: String) -> Result<(), String> {
    let secret = SensitiveBytes(text.into_bytes());
    write_secret_bytes(&secret)?;
    *LAST_WRITTEN.lock().unwrap_or_else(PoisonError::into_inner) =
        Some(Sha256::digest(secret.as_slice()).into());
    Ok(())
}

/// Empties the clipboard when the app ends, if it still holds the secret last copied from here.
pub(crate) fn clear_on_exit() {
    let last = LAST_WRITTEN.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(expected) = last {
        let _ = clear_if(expected);
    }
}

#[tauri::command]
pub(crate) fn secure_clipboard_clear_if(expected_sha256: String) -> Result<(), String> {
    clear_if(parse_sha256(&expected_sha256)?)
}

fn clear_if(expected: [u8; 32]) -> Result<(), String> {
    let clipboard = ClipboardGuard::open()?;
    let current = read_clipboard_utf8_from_open()?;
    let Some(current) = current else {
        return clipboard.close();
    };
    let actual = Sha256::digest(current.as_slice());
    let difference = actual
        .iter()
        .zip(expected)
        .fold(0u8, |state, (left, right)| state | (left ^ right));
    if difference == 0 && unsafe { EmptyClipboard() } == 0 {
        return Err("CLIPBOARD_EMPTY_FAILED".into());
    }
    clipboard.close()
}

#[cfg(all(test, windows))]
fn read_clipboard_utf8() -> Result<Option<SensitiveBytes>, String> {
    let clipboard = ClipboardGuard::open()?;
    let value = read_clipboard_utf8_from_open()?;
    clipboard.close()?;
    Ok(value)
}

#[cfg(all(test, windows))]
fn restore_clipboard_text(text: Option<&SensitiveBytes>) -> Result<(), String> {
    if let Some(text) = text {
        return write_secret_bytes(text);
    }
    let clipboard = ClipboardGuard::open()?;
    if unsafe { EmptyClipboard() } == 0 {
        return Err("CLIPBOARD_EMPTY_FAILED".into());
    }
    clipboard.close()
}

#[cfg(all(test, windows))]
mod tests {
    use super::{
        read_clipboard_utf8, restore_clipboard_text, secure_clipboard_clear_if,
        secure_clipboard_write, SensitiveBytes, CF_UNICODETEXT,
    };
    use sha2::{Digest, Sha256};
    use std::{mem::size_of, ptr, slice, thread, time::Duration};
    use windows_sys::Win32::{
        Foundation::HGLOBAL,
        System::{
            DataExchange::{
                CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
                RegisterClipboardFormatW,
            },
            Memory::{GlobalLock, GlobalSize, GlobalUnlock},
        },
    };

    const MARKERS: [(&str, Option<u32>); 3] = [
        ("ExcludeClipboardContentFromMonitorProcessing", None),
        ("CanIncludeInClipboardHistory", Some(0)),
        ("CanUploadToCloudClipboard", Some(0)),
    ];

    struct ClipboardSnapshot {
        text: Option<SensitiveBytes>,
        restored: bool,
    }

    impl ClipboardSnapshot {
        fn capture() -> Self {
            Self {
                text: read_clipboard_utf8().expect("元のクリップボードを読めません"),
                restored: false,
            }
        }

        fn restore(&mut self) {
            restore_clipboard_text(self.text.as_ref()).expect("元のクリップボードを戻せません");
            self.restored = true;
        }
    }

    impl Drop for ClipboardSnapshot {
        fn drop(&mut self) {
            if !self.restored {
                let _ = restore_clipboard_text(self.text.as_ref());
            }
        }
    }

    struct OpenClipboardGuard;

    impl OpenClipboardGuard {
        fn open() -> Self {
            for attempt in 0..5 {
                if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
                    return Self;
                }
                if attempt < 4 {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            panic!("試験でクリップボードを開けません");
        }
    }

    impl Drop for OpenClipboardGuard {
        fn drop(&mut self) {
            unsafe { CloseClipboard() };
        }
    }

    fn wide_name(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    fn marker_value(name: &str) -> Option<u32> {
        let format = unsafe { RegisterClipboardFormatW(wide_name(name).as_ptr()) };
        assert_ne!(format, 0, "印の形式を登録できません");
        let _clipboard = OpenClipboardGuard::open();
        assert_ne!(
            unsafe { IsClipboardFormatAvailable(format) },
            0,
            "{name} が在りません"
        );
        let handle = unsafe { GetClipboardData(format) } as HGLOBAL;
        if handle.is_null() || unsafe { GlobalSize(handle) } < size_of::<u32>() {
            return None;
        }
        let locked = unsafe { GlobalLock(handle) };
        if locked.is_null() {
            return None;
        }
        let value = unsafe {
            ptr::read_unaligned(
                slice::from_raw_parts(locked.cast::<u8>(), 4)
                    .as_ptr()
                    .cast::<u32>(),
            )
        };
        unsafe { GlobalUnlock(handle) };
        Some(value)
    }

    fn clipboard_text() -> Option<String> {
        let _clipboard = OpenClipboardGuard::open();
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT as u32) } == 0 {
            return None;
        }
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT as u32) } as HGLOBAL;
        assert!(!handle.is_null(), "CF_UNICODETEXTを読めません");
        let locked = unsafe { GlobalLock(handle) };
        assert!(!locked.is_null(), "CF_UNICODETEXTを固定できません");
        let wide = unsafe {
            slice::from_raw_parts(locked.cast::<u16>(), GlobalSize(handle) / size_of::<u16>())
        };
        let end = wide
            .iter()
            .position(|unit| *unit == 0)
            .expect("文字の終端が在りません");
        let text = String::from_utf16(&wide[..end]).expect("CF_UNICODETEXTが壊れています");
        unsafe { GlobalUnlock(handle) };
        Some(text)
    }

    fn sha256_hex(value: &str) -> String {
        Sha256::digest(value.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn wipe_helpers_zero_every_element_of_secret_buffers() {
        let mut bytes = b"kv-wipe-check".to_vec();
        super::wipe_bytes(&mut bytes);
        assert!(bytes.iter().all(|byte| *byte == 0));
        let mut wide: Vec<u16> = "鍵の値".encode_utf16().collect();
        super::wipe_wide(&mut wide);
        assert!(wide.iter().all(|unit| *unit == 0));
    }

    #[test]
    fn writes_history_and_cloud_markers_and_clears_only_the_matching_text() {
        let mut original = ClipboardSnapshot::capture();
        let guarded = format!("履歴から除く-{}", std::process::id());
        let later = format!("利用者が後から写した物-{}", std::process::id());

        secure_clipboard_write(guarded.clone()).expect("印を付けて写せません");
        assert_eq!(clipboard_text().as_deref(), Some(guarded.as_str()));
        for (name, expected) in MARKERS {
            assert_eq!(marker_value(name), expected, "{name} の中身が違います");
        }

        secure_clipboard_clear_if(sha256_hex(&guarded)).expect("一致する値を消せません");
        assert!(clipboard_text().is_none());

        secure_clipboard_write(guarded.clone()).expect("二度目を写せません");
        secure_clipboard_write(later.clone()).expect("後から写した物を置けません");
        secure_clipboard_clear_if(sha256_hex(&guarded)).expect("不一致の照合に失敗しました");
        assert_eq!(clipboard_text().as_deref(), Some(later.as_str()));

        // Quitting the app ends the page's timer, so the exit empties what was copied last.
        super::clear_on_exit();
        assert!(clipboard_text().is_none());
        secure_clipboard_write(guarded.clone()).expect("終了の前に写せません");
        super::write_secret_bytes(&SensitiveBytes(later.clone().into_bytes()))
            .expect("ほかの写しを置けません");
        super::clear_on_exit();
        assert_eq!(clipboard_text().as_deref(), Some(later.as_str()));

        original.restore();
    }
}
