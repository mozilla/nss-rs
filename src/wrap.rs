// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

/// Implement a smart pointer for NSS objects.
///
/// Most of the time the pointer is like a `Box`, but there are exceptions (e.g.
/// `PK11SymKey` is internally reference counted so its pointer is like an `Arc`.)
///
/// Named "scoped" because that is what NSS calls its `unique_ptr` typedefs.
///
/// The wrapper owns what it points to, so making one from a raw pointer is
/// unsafe. The caller has to ensure that nothing else will release the object.
/// This example gets that wrong:
///
/// ```no_run
/// use nss_rs::{
///     PublicKey,
///     ec::{Curve, ecdh_keygen},
/// };
///
/// let a = ecdh_keygen(Curve::X25519).unwrap().public;
/// let b = unsafe { PublicKey::from_ptr(*a) }.unwrap();
/// // bug: Dropping `a` and `b` will free the `PublicKey` twice.
/// ```
///
/// `IntoResult` is safe, so it is not implemented for these pointers:
///
/// ```compile_fail,E0599
/// use nss_rs::{IntoResult as _, ec::{Curve, ecdh_keygen}};
///
/// let a = ecdh_keygen(Curve::X25519).unwrap().public;
/// let b = (*a).into_result().unwrap();  // <-- not implemented
/// ```
#[macro_export]
macro_rules! scoped_ptr {
    ($name:ident, $target:ty, $dtor:path) => {
        pub struct $name {
            ptr: *mut $target,
        }

        impl $name {
            /// Create a new instance of `$name` from a pointer.
            ///
            /// This takes ownership of the object, or of one reference if the
            /// object is reference counted. It is released on drop.
            ///
            /// # Errors
            /// When passed a null pointer generates an error.
            ///
            /// # Safety
            /// `raw` must either be null or point to a valid object. The caller
            /// must own that object (or a reference to it) and must not release
            /// it, or pass it to `from_ptr` again, after this call.
            pub unsafe fn from_ptr(raw: *mut $target) -> Result<Self, $crate::err::Error> {
                let ptr = $crate::err::into_result(raw)?;
                Ok(Self { ptr })
            }
        }

        impl std::ops::Deref for $name {
            type Target = *mut $target;

            fn deref(&self) -> &*mut $target {
                &self.ptr
            }
        }

        // Original implements DerefMut, but is that really a good idea?

        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { _ = $dtor(self.ptr) };
            }
        }
    };
}

macro_rules! impl_clone {
    ($name:ty, $nss_fn:path) => {
        impl Clone for $name {
            fn clone(&self) -> Self {
                let ptr = unsafe { $nss_fn(self.ptr) };
                assert!(!ptr.is_null());
                Self { ptr }
            }
        }
    };
}
