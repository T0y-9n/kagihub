use serde_json::Value;
use std::io::{self, Read, Write};

const MAX_FRAME_BYTES: usize = 64 * 1024;

pub fn read_frame(input: impl Read) -> io::Result<Value> {
    read_frame_with_limit(input, MAX_FRAME_BYTES)
}

pub(crate) fn read_frame_with_limit(mut input: impl Read, limit: usize) -> io::Result<Value> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid passkey frame length",
        ));
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

pub fn write_frame(output: impl Write, message: &Value) -> io::Result<()> {
    write_frame_with_limit(output, message, MAX_FRAME_BYTES)
}

pub(crate) fn write_frame_with_limit(
    mut output: impl Write,
    message: &Value,
    limit: usize,
) -> io::Result<()> {
    let body = serde_json::to_vec(message)?;
    if body.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passkey frame too large",
        ));
    }
    output.write_all(&(body.len() as u32).to_le_bytes())?;
    output.write_all(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_one_message_at_a_time_from_the_stream() {
        let request = json!({ "type": "passkey.get", "request_id": "first" });
        let answer = json!({ "status": "fallback", "request_id": "first" });
        let mut wire = Vec::new();
        write_frame(&mut wire, &request).unwrap();
        write_frame(&mut wire, &answer).unwrap();
        let mut stream = wire.as_slice();
        assert_eq!(read_frame(&mut stream).unwrap(), request);
        assert_eq!(read_frame(&mut stream).unwrap(), answer);
        assert!(stream.is_empty());
    }

    #[test]
    fn rejects_an_oversize_header_before_reading_a_body() {
        let header = ((MAX_FRAME_BYTES + 1) as u32).to_le_bytes();
        assert_eq!(
            read_frame(header.as_slice()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(write_frame(Vec::new(), &json!("x".repeat(MAX_FRAME_BYTES))).is_err());
    }

    #[test]
    fn rejects_a_truncated_frame() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &json!({ "status": "fallback" })).unwrap();
        wire.pop();
        assert_eq!(
            read_frame(wire.as_slice()).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
