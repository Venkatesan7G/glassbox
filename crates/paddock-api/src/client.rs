use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::{Request, Response, Role, API_VERSION};

/// Largest request the core accepts.
pub const MAX_REQUEST: usize = 1024 * 1024;
/// Largest response a client accepts.
pub const MAX_RESPONSE: usize = 64 * 1024 * 1024;

/// Writes one message as a JSON line.
pub fn write_message<T: Serialize>(out: &mut impl Write, message: &T) -> io::Result<()> {
    let mut data = serde_json::to_vec(message)?;
    data.push(b'\n');
    out.write_all(&data)?;
    out.flush()
}

/// Reads one JSON line of at most `max` bytes. `Ok(None)` means a clean end.
pub fn read_message<T: DeserializeOwned>(
    input: &mut impl BufRead,
    max: usize,
) -> io::Result<Option<T>> {
    let mut data = Vec::new();
    let n = input.take(max as u64 + 1).read_until(b'\n', &mut data)?;
    if n == 0 {
        return Ok(None);
    }
    if data.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            if data.len() > max {
                "message is too large"
            } else {
                "connection closed in the middle of a message"
            },
        ));
    }
    Ok(Some(serde_json::from_slice(&data)?))
}

#[derive(Debug)]
pub enum ClientError {
    /// The core could not be reached.
    Connect(io::Error),
    Io(io::Error),
    /// The core refused the request.
    Refused {
        message: String,
        suggested_fix: String,
    },
    Protocol(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::Connect(e) => write!(f, "cannot reach the glassbox service: {e}"),
            ClientError::Io(e) => write!(f, "lost contact with the glassbox service: {e}"),
            ClientError::Refused { message, .. } => f.write_str(message),
            ClientError::Protocol(m) => write!(f, "unexpected answer from the service: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        ClientError::Io(e)
    }
}

pub struct Client {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    /// The role the core granted to this connection.
    pub role: Role,
}

impl Client {
    pub fn connect(path: &Path, role: Role) -> Result<Client, ClientError> {
        let writer = UnixStream::connect(path).map_err(ClientError::Connect)?;
        let reader = BufReader::new(writer.try_clone().map_err(ClientError::Connect)?);
        let mut client = Client {
            reader,
            writer,
            role,
        };
        match client.call(&Request::Hello {
            version: API_VERSION,
            role,
        })? {
            Response::Hello { role, .. } => {
                client.role = role;
                Ok(client)
            }
            other => Err(ClientError::Protocol(format!("{other:?}"))),
        }
    }

    pub fn send(&mut self, request: &Request) -> Result<(), ClientError> {
        write_message(&mut self.writer, request)?;
        Ok(())
    }

    /// The next response; an error response becomes [`ClientError::Refused`].
    pub fn receive(&mut self) -> Result<Response, ClientError> {
        match read_message::<Response>(&mut self.reader, MAX_RESPONSE)? {
            Some(Response::Error {
                message,
                suggested_fix,
            }) => Err(ClientError::Refused {
                message,
                suggested_fix,
            }),
            Some(response) => Ok(response),
            None => Err(ClientError::Protocol("the connection was closed".into())),
        }
    }

    pub fn call(&mut self, request: &Request) -> Result<Response, ClientError> {
        self.send(request)?;
        self.receive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_and_truncated_messages_are_errors() {
        let long = format!("\"{}\"\n", "a".repeat(100));
        let mut input = BufReader::new(long.as_bytes());
        assert!(read_message::<String>(&mut input, 10).is_err());
        let mut input = BufReader::new(&b"\"half"[..]);
        assert!(read_message::<String>(&mut input, 100).is_err());
        let mut input = BufReader::new(&b""[..]);
        assert!(read_message::<String>(&mut input, 100).unwrap().is_none());
    }
}
