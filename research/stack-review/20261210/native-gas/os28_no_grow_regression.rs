#![feature(allocator_api)]

// Isolated regression mechanism for OS #28's tail_ids allocation.
// NOT RUN in this review environment (Rust/Cargo unavailable).
// Run with the pinned nightly:
// rustc +nightly-2026-08-09 --test os28_no_grow_regression.rs -o os28-no-grow-tests
// ./os28-no-grow-tests
//
// This uses real Vec allocation with the proving allocator's grow prohibition.
// It tests the allocation mechanism; follow it with the actual generator/RV32 test.
use std::alloc::{AllocError, Allocator, Global, Layout};
use std::ptr::NonNull;

#[derive(Clone, Copy)]
struct NoGrow;

unsafe impl Allocator for NoGrow {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        Global.allocate(layout)
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        unsafe { Global.deallocate(ptr, layout) };
    }

    unsafe fn grow(
        &self,
        _ptr: NonNull<u8>,
        _old_layout: Layout,
        _new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        panic!("grow is not allowed");
    }
}

#[test]
#[should_panic(expected = "grow is not allowed")]
fn current_empty_tail_ids_panics_on_fifth_completed_tail() {
    let mut ids: Vec<[u8; 32], NoGrow> = Vec::new_in(NoGrow);
    for index in 0..4 {
        ids.push([index; 32]);
    }
    assert_eq!(ids.capacity(), 4);
    ids.push([4; 32]);
}

#[test]
fn bounded_preallocation_accepts_every_allowed_tail() {
    let mut ids: Vec<[u8; 32], NoGrow> = Vec::with_capacity_in(31, NoGrow);
    for index in 0..31 {
        ids.push([index; 32]);
    }
    assert_eq!(ids.len(), 31);
    assert_eq!(ids.capacity(), 31);
}

