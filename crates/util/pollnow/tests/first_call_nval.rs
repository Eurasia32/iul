//! Regression test run in its own process so `pollnow`'s sentinel pipe starts
//! uninitialized: asking about the next unopened descriptor number must still
//! report `POLLNVAL` rather than colliding with the lazily created pipe.

use std::os::fd::AsRawFd;

#[test]
fn first_call_does_not_mask_pollnval_with_sentinel_pipe() {
    // Probe the lowest free fd number, then close it so it is guaranteed
    // unopened when `poll_now` initializes its sentinel pipe.
    let (r, w) = rustix::pipe::pipe().unwrap();
    let free_fd = r.as_raw_fd();
    drop((r, w));

    let mut fds = [
        libc::pollfd { fd: free_fd, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: -1, events: 0, revents: 0 },
    ];
    assert_eq!(pollnow::poll_now(&mut fds, 1), 1);
    assert_eq!(fds[0].revents, libc::POLLNVAL);
}
