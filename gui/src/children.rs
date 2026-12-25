//! Programs that this one starts and must also end.

use std::process::{Child, ExitStatus};
use std::time::Duration;

/// Waits for `child` and looks at it after each `pause`. When `patience` answers false, the
/// program is ended here, so that none stays behind.
pub fn wait_while(
    child: &mut Child,
    pause: Duration,
    patience: impl Fn() -> bool,
) -> Option<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if patience() => std::thread::sleep(pause),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}
