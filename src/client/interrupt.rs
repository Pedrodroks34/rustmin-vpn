use std::collections::HashMap;
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Default)]
struct OpenStreams {
    closed: bool,
    next: u64,
    streams: HashMap<u64, TcpStream>,
}

/// Lets a thread that does not own a session end its blocking I/O.
#[derive(Clone, Default)]
pub struct ControlStreams(Arc<Mutex<OpenStreams>>);

pub struct RegisteredStream {
    owner: ControlStreams,
    id: u64,
}

impl ControlStreams {
    fn lock(&self) -> MutexGuard<'_, OpenStreams> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn register(&self, stream: &TcpStream) -> std::io::Result<RegisteredStream> {
        let stream = stream.try_clone()?;
        let mut open = self.lock();
        if open.closed {
            let _ = stream.shutdown(Shutdown::Both);
        }
        let id = open.next;
        open.next += 1;
        open.streams.insert(id, stream);
        Ok(RegisteredStream {
            owner: self.clone(),
            id,
        })
    }

    pub fn interrupt(&self) {
        for stream in self.lock().streams.values() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// Interrupts the open streams and every stream registered later.
    pub fn close(&self) {
        self.lock().closed = true;
        self.interrupt();
    }

    pub fn reopen(&self) {
        self.lock().closed = false;
    }

    pub fn len(&self) -> usize {
        self.lock().streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for RegisteredStream {
    fn drop(&mut self) {
        self.owner.lock().streams.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn interrupt_ends_a_blocked_read_and_drop_unregisters() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let streams = ControlStreams::default();
        let registered = streams.register(&stream).unwrap();
        let reader = std::thread::spawn(move || stream.read(&mut [0u8; 1]));
        streams.interrupt();
        assert_eq!(reader.join().unwrap().unwrap(), 0);
        drop(registered);
        assert!(streams.is_empty());
    }

    #[test]
    fn a_stream_registered_after_the_close_is_interrupted() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let streams = ControlStreams::default();
        streams.close();
        let interrupted = streams.register(&stream).unwrap();
        assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
        drop(interrupted);
        streams.reopen();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _registered = streams.register(&stream).unwrap();
        assert!((&stream).write_all(b"open").is_ok());
    }
}
