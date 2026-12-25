use std::io::{BufRead, IsTerminal, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicPtr, Ordering};

const MAX_PASSWORD_LEN: usize = 1024;
const FATAL_SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

struct Terminal {
    fd: i32,
    original: libc::termios,
}

static TERMINAL: AtomicPtr<Terminal> = AtomicPtr::new(std::ptr::null_mut());

extern "C" fn restore_echo(signal: libc::c_int) {
    // SAFETY: the pointer is null or a leaked `Terminal`. Both calls are async-signal-safe, and
    // SA_RESETHAND makes the raised signal end the process as usual.
    unsafe {
        if let Some(terminal) = TERMINAL.load(Ordering::SeqCst).as_ref() {
            libc::tcsetattr(terminal.fd, libc::TCSANOW, &terminal.original);
        }
        libc::raise(signal);
    }
}

struct EchoOff {
    terminal: &'static Terminal,
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl EchoOff {
    fn new(fd: i32) -> std::io::Result<Self> {
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Leaked: a signal handler can still read it on another thread.
        let terminal = Box::leak(Box::new(Terminal { fd, original }));
        TERMINAL.store(terminal, Ordering::SeqCst);
        let mut guard = Self {
            terminal,
            previous: Vec::new(),
        };
        for signal in FATAL_SIGNALS {
            guard.handle(signal)?;
        }
        let mut silent = original;
        silent.c_lflag &= !libc::ECHO;
        silent.c_lflag |= libc::ECHONL;
        // Ctrl+Z would give the shell a stopped prompt that comes back with the echo on.
        silent.c_cc[libc::VSUSP] = 0;
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &silent) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(guard)
    }

    /// A signal that the caller ignores, as under `nohup`, stays ignored.
    fn handle(&mut self, signal: libc::c_int) -> std::io::Result<()> {
        // SAFETY: both structures are valid for the calls, and the handler is async-signal-safe.
        unsafe {
            let mut previous: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(signal, std::ptr::null(), &mut previous) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if previous.sa_sigaction == libc::SIG_IGN {
                return Ok(());
            }
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = restore_echo as extern "C" fn(libc::c_int) as usize;
            action.sa_flags = libc::SA_RESETHAND;
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            self.previous.push((signal, previous));
        }
        Ok(())
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: the values come from `tcgetattr` and `sigaction` on this process.
        unsafe {
            libc::tcsetattr(self.terminal.fd, libc::TCSAFLUSH, &self.terminal.original);
            for (signal, previous) in &self.previous {
                libc::sigaction(*signal, previous, std::ptr::null_mut());
            }
        }
        TERMINAL.store(std::ptr::null_mut(), Ordering::SeqCst);
    }
}

/// Without a terminal and without `from_stdin` the password is empty, and the daemon refuses it.
pub fn read(from_stdin: bool) -> std::io::Result<String> {
    let stdin = std::io::stdin();
    if from_stdin {
        return first_line(stdin.lock());
    }
    if !stdin.is_terminal() {
        return Ok(String::new());
    }
    let mut stderr = std::io::stderr();
    write!(stderr, "Password of the network: ")?;
    stderr.flush()?;
    let _echo_off = EchoOff::new(stdin.as_raw_fd())?;
    first_line(stdin.lock())
}

fn first_line(input: impl BufRead) -> std::io::Result<String> {
    let mut line = String::new();
    let with_line_ending = MAX_PASSWORD_LEN as u64 + 2;
    input.take(with_line_ending).read_line(&mut line)?;
    let end = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(end);
    if line.len() > MAX_PASSWORD_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("the password is longer than {MAX_PASSWORD_LEN} bytes"),
        ));
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_line_ending_is_removed() {
        assert_eq!(first_line(&b" abc \r\nrest"[..]).unwrap(), " abc ");
        assert_eq!(first_line(&b"abc"[..]).unwrap(), "abc");
        assert_eq!(first_line(&b""[..]).unwrap(), "");
    }

    #[test]
    fn a_password_over_the_limit_is_an_error() {
        let endless = vec![b'x'; 10_000];
        assert_eq!(
            first_line(&endless[..]).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        let mut longest = vec![b'x'; MAX_PASSWORD_LEN];
        longest.extend(b"\r\n");
        assert_eq!(first_line(&longest[..]).unwrap().len(), MAX_PASSWORD_LEN);
    }
}
