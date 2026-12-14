//! Bounded wake/deadline queue. Tokens contain no identity, request or policy.
//! One dispatcher waits for all tokens; no native or Python waiter per token.
use std::{
    collections::BTreeMap,
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

struct Entry {
    armed: Option<Instant>,
    notified: bool,
}
struct State {
    stopped: bool,
    next: u64,
    entries: BTreeMap<u64, Entry>,
}
pub struct DeadlineQueue {
    capacity: usize,
    state: Mutex<State>,
    changed: Condvar,
}

#[no_mangle]
pub extern "C" fn drlink_deadline_queue_new_v1(capacity: usize) -> *mut DeadlineQueue {
    if !(1..=4096).contains(&capacity) {
        return std::ptr::null_mut();
    }
    Box::into_raw(Box::new(DeadlineQueue {
        capacity,
        state: Mutex::new(State {
            stopped: false,
            next: 1,
            entries: BTreeMap::new(),
        }),
        changed: Condvar::new(),
    }))
}

// All calls borrow a live queue; free is permitted only once all callers exit.
#[no_mangle]
pub unsafe extern "C" fn drlink_deadline_queue_reserve_v1(queue: *const DeadlineQueue) -> u64 {
    let Some(q) = queue.as_ref() else { return 0 };
    let Ok(mut s) = q.state.lock() else { return 0 };
    if s.stopped || s.entries.len() >= q.capacity || s.next == u64::MAX {
        return 0;
    }
    let id = s.next;
    s.next += 1;
    s.entries.insert(
        id,
        Entry {
            armed: None,
            notified: false,
        },
    );
    id
}

#[no_mangle]
pub unsafe extern "C" fn drlink_deadline_queue_arm_v1(
    queue: *const DeadlineQueue,
    id: u64,
    delay_ms: u64,
) -> i32 {
    let Some(q) = queue.as_ref() else { return 0 };
    let Ok(mut s) = q.state.lock() else { return 0 };
    if s.stopped || delay_ms > 60000 {
        return 0;
    }
    let Some(e) = s.entries.get_mut(&id) else {
        return 0;
    };
    if e.armed.is_some() {
        return 0;
    }
    e.armed = Some(Instant::now() + Duration::from_millis(delay_ms));
    q.changed.notify_one();
    1
}

#[no_mangle]
pub unsafe extern "C" fn drlink_deadline_queue_notify_v1(
    queue: *const DeadlineQueue,
    id: u64,
) -> i32 {
    let Some(q) = queue.as_ref() else { return 0 };
    let Ok(mut s) = q.state.lock() else { return 0 };
    if s.stopped {
        return 0;
    }
    let Some(e) = s.entries.get_mut(&id) else {
        return 0;
    };
    e.notified = true;
    q.changed.notify_one();
    1
}

// Taking a ready token disarms it, but does not release capacity. A later
// wake is retained until rearm, and cannot create a second concurrent owner.
#[no_mangle]
pub unsafe extern "C" fn drlink_deadline_queue_take_v1(queue: *const DeadlineQueue) -> u64 {
    let Some(q) = queue.as_ref() else { return 0 };
    let Ok(mut s) = q.state.lock() else { return 0 };
    loop {
        if s.stopped {
            return 0;
        }
        let now = Instant::now();
        let ready = s
            .entries
            .iter()
            .filter_map(|(&id, e)| e.armed.filter(|d| e.notified || *d <= now).map(|d| (d, id)))
            .min();
        if let Some((_, id)) = ready {
            let e = s.entries.get_mut(&id).unwrap();
            e.armed = None;
            e.notified = false;
            return id;
        }
        let earliest = s.entries.values().filter_map(|e| e.armed).min();
        s = if let Some(d) = earliest {
            match q.changed.wait_timeout(s, d.saturating_duration_since(now)) {
                Ok((guard, _)) => guard,
                Err(_) => return 0,
            }
        } else {
            match q.changed.wait(s) {
                Ok(guard) => guard,
                Err(_) => return 0,
            }
        };
    }
}

#[no_mangle]
pub unsafe extern "C" fn drlink_deadline_queue_remove_v1(
    queue: *const DeadlineQueue,
    id: u64,
) -> i32 {
    let Some(q) = queue.as_ref() else { return 0 };
    let Ok(mut s) = q.state.lock() else { return 0 };
    let existed = s.entries.remove(&id).is_some();
    q.changed.notify_one();
    i32::from(existed)
}

#[no_mangle]
pub unsafe extern "C" fn drlink_deadline_queue_stop_v1(queue: *const DeadlineQueue) {
    if let Some(q) = queue.as_ref() {
        if let Ok(mut s) = q.state.lock() {
            s.stopped = true;
            q.changed.notify_all();
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn drlink_deadline_queue_free_v1(queue: *mut DeadlineQueue) {
    if !queue.is_null() {
        drop(Box::from_raw(queue));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn early_notifications_and_capacity_survive_take() {
        unsafe {
            let q = drlink_deadline_queue_new_v1(1);
            let a = drlink_deadline_queue_reserve_v1(q);
            assert_ne!(a, 0);
            assert_eq!(drlink_deadline_queue_reserve_v1(q), 0);
            assert_eq!(drlink_deadline_queue_notify_v1(q, a), 1);
            assert_eq!(drlink_deadline_queue_arm_v1(q, a, 10000), 1);
            assert_eq!(drlink_deadline_queue_take_v1(q), a);
            assert_eq!(drlink_deadline_queue_reserve_v1(q), 0);
            assert_eq!(drlink_deadline_queue_notify_v1(q, a), 1);
            assert_eq!(drlink_deadline_queue_arm_v1(q, a, 10000), 1);
            assert_eq!(drlink_deadline_queue_take_v1(q), a);
            assert_eq!(drlink_deadline_queue_remove_v1(q, a), 1);
            assert_ne!(drlink_deadline_queue_reserve_v1(q), a);
            drlink_deadline_queue_stop_v1(q);
            assert_eq!(drlink_deadline_queue_take_v1(q), 0);
            drlink_deadline_queue_free_v1(q);
        }
    }
    #[test]
    fn deadlines_and_removed_tokens() {
        unsafe {
            let q = drlink_deadline_queue_new_v1(2);
            let a = drlink_deadline_queue_reserve_v1(q);
            let b = drlink_deadline_queue_reserve_v1(q);
            assert_eq!(drlink_deadline_queue_arm_v1(q, a, 0), 1);
            assert_eq!(drlink_deadline_queue_remove_v1(q, a), 1);
            assert_eq!(drlink_deadline_queue_notify_v1(q, a), 0);
            assert_eq!(drlink_deadline_queue_arm_v1(q, b, 5), 1);
            assert_eq!(drlink_deadline_queue_take_v1(q), b);
            drlink_deadline_queue_stop_v1(q);
            drlink_deadline_queue_free_v1(q);
        }
    }
}
