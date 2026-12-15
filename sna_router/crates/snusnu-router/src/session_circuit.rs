//! A SessionV1 circuit as the session relays see it, and an in-process pair.
//!
//! A carrier relays one LU-LU session per circuit (`session_relay`). Most
//! circuits run to the concentrator (`SessionWsPort`). A session between two
//! attachments of this router (an EE peer and an LLC guest) runs on a
//! `LoopCircuit` pair instead: the same events, in order, with no transport
//! between them. Each end sees the other's close after the events sent before
//! it.

use std::{cell::RefCell, collections::VecDeque, io, rc::Rc};

use transport_ws::wire;

use crate::remote::{SessionWsPort, SessionWsUpdate};

/// One end of a SessionV1 circuit.
pub(crate) trait SessionCircuit {
    /// The next update: opened, an event, or closed.
    fn poll(&mut self) -> io::Result<Option<SessionWsUpdate>>;
    /// True once the circuit has closed; queued events stay queued.
    fn poll_control(&mut self) -> io::Result<bool>;
    /// False when the circuit cannot take the event yet.
    fn send(&mut self, event: wire::SessionEvent) -> io::Result<bool>;
    /// The destination accepted `count` received events.
    fn complete_received(&mut self, count: usize) -> io::Result<()>;
    fn take_completed_send_count(&mut self) -> usize;
    fn close(&mut self) -> io::Result<()>;
}

impl SessionCircuit for SessionWsPort {
    fn poll(&mut self) -> io::Result<Option<SessionWsUpdate>> {
        SessionWsPort::poll(self)
    }

    fn poll_control(&mut self) -> io::Result<bool> {
        SessionWsPort::poll_control(self)
    }

    fn send(&mut self, event: wire::SessionEvent) -> io::Result<bool> {
        SessionWsPort::send(self, event)
    }

    fn complete_received(&mut self, count: usize) -> io::Result<()> {
        SessionWsPort::complete_received(self, count)
    }

    fn take_completed_send_count(&mut self) -> usize {
        SessionWsPort::take_completed_send_count(self)
    }

    fn close(&mut self) -> io::Result<()> {
        SessionWsPort::close(self)
    }
}

/// Events queued toward one end before `send` reports backpressure.
const MAX_QUEUED_EVENTS: usize = 64;

#[derive(Default)]
struct LoopState {
    /// Events toward end 0 and end 1.
    queues: [VecDeque<wire::SessionEvent>; 2],
    closed: bool,
}

/// One end of an in-process circuit made by [`loop_pair`].
pub(crate) struct LoopCircuit {
    state: Rc<RefCell<LoopState>>,
    side: usize,
    opened_reported: bool,
    closed_reported: bool,
}

/// Two connected circuit ends. Both are open at once.
pub(crate) fn loop_pair() -> (LoopCircuit, LoopCircuit) {
    let state = Rc::new(RefCell::new(LoopState::default()));
    let end = |side| LoopCircuit {
        state: Rc::clone(&state),
        side,
        opened_reported: false,
        closed_reported: false,
    };
    (end(0), end(1))
}

impl SessionCircuit for LoopCircuit {
    fn poll(&mut self) -> io::Result<Option<SessionWsUpdate>> {
        if self.closed_reported {
            return Ok(None);
        }
        if !self.opened_reported {
            self.opened_reported = true;
            return Ok(Some(SessionWsUpdate::Opened));
        }
        let mut state = self.state.borrow_mut();
        if let Some(event) = state.queues[self.side].pop_front() {
            return Ok(Some(SessionWsUpdate::Event(event)));
        }
        if state.closed {
            self.closed_reported = true;
            return Ok(Some(SessionWsUpdate::Closed));
        }
        Ok(None)
    }

    fn poll_control(&mut self) -> io::Result<bool> {
        Ok(self.state.borrow().closed)
    }

    fn send(&mut self, event: wire::SessionEvent) -> io::Result<bool> {
        let mut state = self.state.borrow_mut();
        if state.closed {
            // As on a closed WebSocket circuit: the event is gone.
            return Ok(true);
        }
        let queue = &mut state.queues[1 - self.side];
        if queue.len() >= MAX_QUEUED_EVENTS {
            return Ok(false);
        }
        queue.push_back(event);
        Ok(true)
    }

    fn complete_received(&mut self, _count: usize) -> io::Result<()> {
        Ok(())
    }

    fn take_completed_send_count(&mut self) -> usize {
        0
    }

    fn close(&mut self) -> io::Result<()> {
        self.state.borrow_mut().closed = true;
        Ok(())
    }
}

impl Drop for LoopCircuit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.try_borrow_mut() {
            state.closed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(bytes: &[u8]) -> wire::SessionEvent {
        wire::SessionEvent {
            event: Some(wire::session_event::Event::BindRequest(bytes.to_vec())),
        }
    }

    fn next_event(end: &mut LoopCircuit) -> Option<wire::SessionEvent> {
        loop {
            match end.poll().unwrap()? {
                SessionWsUpdate::Opened => continue,
                SessionWsUpdate::Event(event) => return Some(event),
                SessionWsUpdate::Closed => return None,
            }
        }
    }

    #[test]
    fn events_cross_in_order_and_close_follows_them() {
        let (mut a, mut b) = loop_pair();
        assert!(matches!(a.poll().unwrap(), Some(SessionWsUpdate::Opened)));
        assert!(a.send(event(&[1])).unwrap());
        assert!(a.send(event(&[2])).unwrap());
        a.close().unwrap();
        assert!(b.poll_control().unwrap());
        assert_eq!(next_event(&mut b), Some(event(&[1])));
        assert_eq!(next_event(&mut b), Some(event(&[2])));
        assert!(matches!(b.poll().unwrap(), Some(SessionWsUpdate::Closed)));
        assert!(b.poll().unwrap().is_none());
    }

    #[test]
    fn full_queue_is_backpressure_and_drop_closes() {
        let (mut a, mut b) = loop_pair();
        for index in 0..MAX_QUEUED_EVENTS {
            assert!(a.send(event(&[index as u8])).unwrap());
        }
        assert!(!a.send(event(&[0xff])).unwrap());
        assert!(next_event(&mut b).is_some());
        assert!(a.send(event(&[0xff])).unwrap());
        drop(a);
        assert!(b.poll_control().unwrap());
    }
}
