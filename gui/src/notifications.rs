use crate::backend::format::strip_display_controls;
use crate::brand;
use crate::children::wait_while;
use crate::labels;
use crate::preferences::Language;
use crate::presenter::{ActivityEvent, EventKind};
use std::process::{Command, Stdio};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_AT_ONCE: usize = 5;
const MAX_WAITING: usize = 2 * (MAX_AT_ONCE + 1);
/// For one notice.
const TIME_LIMIT: Duration = Duration::from_secs(5);
/// For the notice that is on its way when the program ends.
const LAST_NOTICE: Duration = Duration::from_millis(300);

/// What the desktop says about new events. The rest is only in the history.
pub fn texts<'a>(
    language: Language,
    events: impl Iterator<Item = &'a ActivityEvent>,
) -> Vec<String> {
    let mut texts: Vec<String> = events
        .filter(|event| worth_telling(event))
        .map(|event| labels::event_text(language, event))
        .collect();
    let more = texts.len().saturating_sub(MAX_AT_ONCE);
    texts.truncate(MAX_AT_ONCE);
    if more > 0 {
        texts.push(labels::more_changes(language, more));
    }
    texts
}

fn worth_telling(event: &ActivityEvent) -> bool {
    match event.kind {
        EventKind::ChannelEstablished
        | EventKind::ChannelLost
        | EventKind::ServerLost
        | EventKind::VpnTurnedOff
        | EventKind::VpnInterrupted
        | EventKind::DaemonLost => true,
        // Only an attempt of the user is awaited.
        EventKind::ConnectionFailed | EventKind::OperationFailed => event.asked,
        _ => false,
    }
}

pub fn arguments(body: &str) -> Vec<String> {
    vec![
        format!("--app-name={}", brand::NAME),
        "--icon=rustmin-vpn".to_string(),
        "--".to_string(),
        brand::NAME.to_string(),
        // `notify-send` decodes C escapes such as `\074` in the body after this step.
        escape_markup(&strip_display_controls(body)).replace('\\', r"\\"),
    ]
}

pub fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Shows the notices one after the other. A desktop that does not answer holds one program for
/// some seconds and never more, and the window does not wait for it.
pub struct Notifier {
    queue: Option<SyncSender<String>>,
    ending: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Notifier {
    pub fn start() -> Self {
        Self::with(TIME_LIMIT, |body| {
            let mut command = Command::new("notify-send");
            command.args(arguments(body));
            command
        })
    }

    fn with(limit: Duration, program: impl Fn(&str) -> Command + Send + 'static) -> Self {
        let (queue, waiting) = sync_channel::<String>(MAX_WAITING);
        let ending = Arc::new(AtomicBool::new(false));
        let ended = ending.clone();
        let work = move || {
            for body in waiting {
                if ended.load(Ordering::Relaxed) {
                    return;
                }
                let child = program(&body)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                if let Ok(mut child) = child {
                    let start = Instant::now();
                    wait_while(&mut child, Duration::from_millis(10), || {
                        let ending = ended.load(Ordering::Relaxed);
                        start.elapsed() < if ending { LAST_NOTICE } else { limit }
                    });
                }
            }
        };
        let worker = std::thread::Builder::new()
            .name("notices".into())
            .spawn(work);
        Self {
            queue: Some(queue),
            ending,
            worker: worker.ok(),
        }
    }

    /// A notice that finds no room is left out. The history of the window has it.
    pub fn show(&self, body: &str) {
        if let Some(queue) = &self.queue {
            let _ = queue.try_send(body.to_string());
        }
    }
}

impl Drop for Notifier {
    fn drop(&mut self) {
        self.ending.store(true, Ordering::Relaxed);
        self.queue = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_desktop_that_hangs_holds_one_program_and_nobody_waits() {
        let started = Arc::new(AtomicUsize::new(0));
        let count = started.clone();
        let notifier = Notifier::with(Duration::from_secs(60), move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            let mut command = Command::new("sleep");
            command.arg("60");
            command
        });
        let begin = Instant::now();
        for _ in 0..100 {
            notifier.show("text");
        }
        assert!(begin.elapsed() < Duration::from_secs(1));
        while started.load(Ordering::Relaxed) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(notifier);
        assert!(begin.elapsed() < Duration::from_secs(20), "it did not end");
        assert_eq!(started.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_program_that_takes_too_long_makes_room_for_the_next() {
        let started = Arc::new(AtomicUsize::new(0));
        let count = started.clone();
        let notifier = Notifier::with(Duration::from_millis(30), move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            let mut command = Command::new("sleep");
            command.arg("60");
            command
        });
        notifier.show("one");
        notifier.show("two");
        let begin = Instant::now();
        while started.load(Ordering::Relaxed) < 2 {
            assert!(begin.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
