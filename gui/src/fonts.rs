//! The fonts of the desktop, by name.
//!
//! Slint picks a default font from the rules of fontconfig when it starts. If the rules can't be
//! read at that moment, every request ends in the same arbitrary font and the whole window may
//! open in a monospaced one. A family that is named is found without the rules. `fc-match` reads
//! the same rules and fails in the same way, without an error, so one answer is not enough.

use crate::children::wait_while;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const ATTEMPTS: usize = 5;
/// For all attempts together. One takes some milliseconds, but much longer on a busy computer,
/// such as right after the login.
const TIME_LIMIT: Duration = Duration::from_secs(20);
const MAX_ANSWER: u64 = 4096;
/// After so many equal answers, one font for both requests is the rule of this desktop.
const SAME_FONT: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fonts {
    pub interface: String,
    pub monospace: String,
}

/// Looks for the fonts beside the start of the window, and ends with it.
pub struct Search {
    stopped: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Search {
    /// Without a clear answer `found` is dropped, and the choice stays with Slint.
    pub fn start(found: impl FnOnce(Fonts) + Send + 'static) -> Self {
        Self::run(found, ask)
    }

    fn run(
        found: impl FnOnce(Fonts) + Send + 'static,
        ask: impl Fn(&dyn Fn() -> bool) -> Option<Fonts> + Send + 'static,
    ) -> Self {
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let thread = std::thread::Builder::new()
            .name("fonts".into())
            .spawn(move || {
                let end = Instant::now() + TIME_LIMIT;
                let go_on = || Instant::now() < end && !stop.load(Ordering::Relaxed);
                let answers = (0..ATTEMPTS).map_while(|_| go_on().then(|| ask(&go_on)));
                if let Some(fonts) = confirmed(answers) {
                    found(fonts);
                }
            });
        Self {
            stopped,
            thread: thread.ok(),
        }
    }
}

impl Drop for Search {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The first answer that comes twice in a row. The same font for both requests is no answer: it
/// means that no rule was read.
fn confirmed(answers: impl Iterator<Item = Option<Fonts>>) -> Option<Fonts> {
    let mut previous = None;
    let mut times = 0;
    for answer in answers {
        times = if answer == previous { times + 1 } else { 1 };
        match &answer {
            Some(fonts) if fonts.interface != fonts.monospace && times == 2 => return answer,
            Some(fonts) if fonts.interface == fonts.monospace && times == SAME_FONT => return None,
            _ => previous = answer,
        }
    }
    None
}

fn ask(go_on: &dyn Fn() -> bool) -> Option<Fonts> {
    let start = |family| {
        Command::new("fc-match")
            .args(["-f", "%{family[0]}", family])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
    };
    let interface = start("system-ui");
    let monospace = start("monospace");
    let name = |child: std::io::Result<Child>| family_name(&output_while(child.ok()?, go_on)?);
    // Both are waited for, so that no process stays behind.
    let (interface, monospace) = (name(interface), name(monospace));
    Some(Fonts {
        interface: interface?,
        monospace: monospace?,
    })
}

/// What a program wrote, if it ended in time. Else it is ended here.
fn output_while(mut child: Child, go_on: &dyn Fn() -> bool) -> Option<Vec<u8>> {
    wait_while(&mut child, Duration::from_millis(1), go_on)?;
    let mut output = Vec::new();
    let mut pipe = child.stdout.take()?.take(MAX_ANSWER);
    pipe.read_to_end(&mut output).ok()?;
    Some(output)
}

fn family_name(output: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(output).ok()?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fonts(interface: &str, monospace: &str) -> Fonts {
        Fonts {
            interface: interface.into(),
            monospace: monospace.into(),
        }
    }

    #[test]
    fn a_reading_without_rules_is_not_believed() {
        let right = || Some(fonts("Noto Sans", "Noto Sans Mono"));
        let both_failed = || Some(fonts("Adwaita Mono", "Adwaita Mono"));
        let one_failed = || Some(fonts("Noto Sans", "Adwaita Mono"));
        let read = |answers: Vec<Option<Fonts>>| confirmed(answers.into_iter());
        assert_eq!(read(vec![right(), right()]), right());
        assert_eq!(read(vec![one_failed(), right(), right()]), right());
        assert_eq!(
            read(vec![right(), both_failed(), right(), right()]),
            right()
        );
        let failed_twice = vec![both_failed(), both_failed(), right(), right()];
        assert_eq!(read(failed_twice), right());
        let one_font = std::cell::Cell::new(0);
        let answers = std::iter::repeat_with(|| {
            one_font.set(one_font.get() + 1);
            both_failed()
        });
        assert_eq!(confirmed(answers.take(ATTEMPTS)), None);
        assert_eq!(one_font.get(), SAME_FONT, "no more questions than needed");
        assert_eq!(read(vec![right(), one_failed(), right(), None]), None);
        assert_eq!(read(vec![None, None]), None);
    }

    #[test]
    fn a_program_that_hangs_does_not_keep_the_window_waiting() {
        let start = |arguments: [&str; 2]| {
            let mut command = Command::new(arguments[0]);
            command.arg(arguments[1]).stdout(Stdio::piped());
            command.spawn().unwrap()
        };
        let begin = Instant::now();
        let soon = begin + Duration::from_millis(50);
        assert_eq!(
            output_while(start(["sleep", "20"]), &|| Instant::now() < soon),
            None
        );
        assert!(begin.elapsed() < Duration::from_secs(10));
        let later = Instant::now() + Duration::from_secs(20);
        assert_eq!(
            output_while(start(["echo", "Noto Sans"]), &|| Instant::now() < later).as_deref(),
            Some(&b"Noto Sans\n"[..])
        );
    }

    #[test]
    fn a_search_ends_with_the_window() {
        let begin = Instant::now();
        let hangs = || {
            Command::new("sleep")
                .arg("60")
                .stdout(Stdio::piped())
                .spawn()
        };
        drop(Search::run(
            |_| {},
            move |go_on| output_while(hangs().ok()?, go_on).and(None),
        ));
        assert!(begin.elapsed() < TIME_LIMIT / 2);
    }

    #[test]
    fn an_empty_or_broken_answer_is_no_name() {
        assert_eq!(family_name(b"Noto Sans\n").as_deref(), Some("Noto Sans"));
        assert_eq!(family_name(b" \n"), None);
        assert_eq!(family_name(&[0xff, 0xfe]), None);
    }
}
