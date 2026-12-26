// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! Carry panics from callbacks across NSS.
//!
//! A panic cannot unwind out of an `extern "C"` function; trying aborts the process.
//! Unwinding through NSS would be no better, as NSS would not release its locks.
//! Instead, callbacks that run code from outside this crate use [`guard`] to catch panics
//! and tell NSS that they failed. Once NSS returns, [`resume_panic`] continues the panic.

use std::{
    any::Any,
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
};

thread_local! {
    /// NSS invokes callbacks on the thread that called it, so this doesn't need to be shared.
    static PANIC: Cell<Option<Box<dyn Any + Send>>> = const { Cell::new(None) };
}

/// Run `f` inside a callback from NSS.
///
/// This returns `None` if `f` panics, in which case the callback needs to report failure to NSS.
/// Any function that calls into NSS such that the callback might be invoked
/// needs to call [`resume_panic`] after NSS returns.
pub fn guard<F: FnOnce() -> T, T>(f: F) -> Option<T> {
    catch_unwind(AssertUnwindSafe(f))
        .map_err(|payload| {
            // Keep the first panic if there are several.
            let first = PANIC.take().unwrap_or(payload);
            PANIC.set(Some(first));
        })
        .ok()
}

/// Resume any panic that was caught by [`guard`].
///
/// Call this before acting on the result from NSS, so that an early return
/// can't leave the panic to be picked up by an unrelated call.
/// Don't call this from code that is used when dropping: a second panic aborts.
pub fn resume_panic() {
    if let Some(payload) = PANIC.take() {
        resume_unwind(payload);
    }
}
