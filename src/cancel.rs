//! 從別條執行緒叫停正在等的工作：睡著的會醒來，正在讀寫的 socket 會被關掉。

use std::net::{Shutdown, TcpStream};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[derive(Default)]
struct State {
    cancelled: bool,
    next: u64,
    sockets: Vec<(u64, TcpStream)>,
}

#[derive(Default)]
pub struct Cancel {
    state: Mutex<State>,
    signal: Condvar,
}

impl Cancel {
    pub fn new() -> Cancel {
        Cancel::default()
    }

    fn locked(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// 只有第一次有作用，之後無法恢復。
    pub fn cancel(&self) {
        let mut state = self.locked();
        state.cancelled = true;
        for (_, tcp) in &state.sockets {
            let _ = tcp.shutdown(Shutdown::Both);
        }
        state.sockets.clear();
        drop(state);
        self.signal.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.locked().cancelled
    }

    /// 睡到 `deadline`；中途被叫停就提早回來並回 true。
    pub fn wait_until(&self, deadline: Instant) -> bool {
        let mut state = self.locked();
        loop {
            if state.cancelled {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            state = match self.signal.wait_timeout(state, left) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    pub fn sleep(&self, time: Duration) -> bool {
        self.wait_until(Instant::now() + time)
    }

    /// 登記一條使用中的 socket；已經叫停時回 `None`，呼叫端就不該再用它。
    pub(crate) fn watch(&self, tcp: TcpStream) -> Option<u64> {
        let mut state = self.locked();
        if state.cancelled {
            let _ = tcp.shutdown(Shutdown::Both);
            return None;
        }
        state.next += 1;
        let id = state.next;
        state.sockets.push((id, tcp));
        Some(id)
    }

    /// 用完歸還；回 false 代表期間已被叫停，socket 不能再用。
    pub(crate) fn release(&self, id: u64) -> bool {
        let mut state = self.locked();
        state.sockets.retain(|(other, _)| *other != id);
        !state.cancelled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn wakes_a_sleeper() {
        let cancel = Arc::new(Cancel::new());
        let other = Arc::clone(&cancel);
        let sleeper = thread::spawn(move || {
            let started = Instant::now();
            (other.sleep(Duration::from_secs(20)), started.elapsed())
        });
        thread::sleep(Duration::from_millis(20));
        cancel.cancel();
        let (stopped, elapsed) = sleeper.join().unwrap();
        assert!(stopped);
        assert!(elapsed < Duration::from_secs(5));
        assert!(cancel.sleep(Duration::from_secs(20)));
    }

    #[test]
    fn sleeps_the_whole_time_when_nobody_cancels() {
        let started = Instant::now();
        assert!(!Cancel::new().sleep(Duration::from_millis(15)));
        assert!(started.elapsed() >= Duration::from_millis(15));
    }
}
