//! Thread-local SIGIO scope shared by all leases in one capture worker.
use std::cell::RefCell;
use std::marker::PhantomData;
use std::rc::Rc;

use crate::DiscoveryError;

struct State {
    old: libc::sigset_t,
    set: libc::sigset_t,
    depth: usize,
}
thread_local! { static STATE: RefCell<Option<State>> = const { RefCell::new(None) }; }

pub(super) struct SignalScope {
    _thread_bound: PhantomData<Rc<()>>,
}

impl SignalScope {
    pub(super) fn acquire() -> Result<Self, DiscoveryError> {
        STATE.with(|cell| {
            let mut state = cell.borrow_mut();
            if let Some(inner) = state.as_mut() {
                inner.depth += 1;
                return Ok(Self {
                    _thread_bound: PhantomData,
                });
            }
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                let mut old: libc::sigset_t = std::mem::zeroed();
                let mut pending: libc::sigset_t = std::mem::zeroed();
                if libc::sigemptyset(&mut set) != 0
                    || libc::sigaddset(&mut set, libc::SIGIO) != 0
                    || libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old) != 0
                {
                    return Err(DiscoveryError::SessionSelectionChanged);
                }
                if libc::sigismember(&old, libc::SIGIO) != 0
                    || libc::sigpending(&mut pending) != 0
                    || libc::sigismember(&pending, libc::SIGIO) != 0
                {
                    libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
                    return Err(DiscoveryError::SessionSelectionChanged);
                }
                *state = Some(State { old, set, depth: 1 });
                Ok(Self {
                    _thread_bound: PhantomData,
                })
            }
        })
    }
}

impl Drop for SignalScope {
    fn drop(&mut self) {
        STATE.with(|cell| {
            let mut state = cell.borrow_mut();
            let inner = state.as_mut().expect("signal scope belongs to this thread");
            inner.depth -= 1;
            if inner.depth == 0 {
                unsafe {
                    let timeout = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    };
                    while libc::sigtimedwait(&inner.set, std::ptr::null_mut(), &timeout) >= 0 {}
                    libc::pthread_sigmask(libc::SIG_SETMASK, &inner.old, std::ptr::null_mut());
                }
                *state = None;
            }
        });
    }
}
