use futures::FutureExt;
use tokio::sync::mpsc::{Receiver, Sender, channel};

use crate::{ChannelId, ChannelMsg};

/// The queue of an open that its caller is still waiting on.
///
/// The caller may stop waiting at any point, also after the peer confirmed
/// the open and before the `Channel` exists. Nobody is left to close the
/// channel then, so dropping this does it.
pub(crate) struct PendingOpen<S: From<(ChannelId, ChannelMsg)> + Send + 'static> {
    /// Taken when the open is claimed.
    receiver: Option<Receiver<ChannelMsg>>,
    /// Set once the confirmation was read from the queue.
    opened: Option<ChannelId>,
    session: Sender<S>,
}

impl<S: From<(ChannelId, ChannelMsg)> + Send + 'static> PendingOpen<S> {
    pub(crate) fn new(receiver: Receiver<ChannelMsg>, session: Sender<S>) -> Self {
        Self {
            receiver: Some(receiver),
            opened: None,
            session,
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<ChannelMsg> {
        let msg = self.receiver.as_mut()?.recv().await;
        if let Some(ChannelMsg::Open { id, .. }) = &msg {
            self.opened = Some(*id);
        }
        msg
    }

    /// Hands the queue to the `Channel`, which is answerable for the close
    /// from here on.
    pub(crate) fn claim(mut self) -> Receiver<ChannelMsg> {
        // Always present: this is the only place that takes it, and it
        // consumes `self`. A closed queue stands in for the impossible case.
        self.receiver.take().unwrap_or_else(|| channel(1).1)
    }
}

impl<S: From<(ChannelId, ChannelMsg)> + Send + 'static> Drop for PendingOpen<S> {
    fn drop(&mut self) {
        let Some(mut receiver) = self.receiver.take() else {
            return;
        };
        // From here the session's send fails, and it closes the channel itself.
        receiver.close();
        let mut opened = self.opened;
        let session = self.session.clone();
        let mut closing = Box::pin(async move {
            // On a closed queue `recv` ends at once, unless the session is in
            // the middle of a send that began before the close. `try_recv`
            // would report that queue as empty and lose the message.
            while let Some(msg) = receiver.recv().await {
                if let ChannelMsg::Open { id, .. } = msg {
                    opened = Some(id);
                }
            }
            if let Some(id) = opened {
                // An error means the session is gone, and its records with it.
                let _ = session.send((id, ChannelMsg::Close).into()).await;
            }
        });
        if closing.as_mut().now_or_never().is_some() {
            return;
        }
        // The session's queue is full, or its send is not finished. The rest
        // runs as a task, as for a dropped `ChannelStream`. With no runtime to
        // run it, the record stays until the peer closes the channel or the
        // connection ends, and counts against the channel limit until then.
        #[cfg(not(target_arch = "wasm32"))]
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            drop(runtime.spawn(closing));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct ToSession(ChannelId, ChannelMsg);

    impl From<(ChannelId, ChannelMsg)> for ToSession {
        fn from((id, msg): (ChannelId, ChannelMsg)) -> Self {
            Self(id, msg)
        }
    }

    fn open(id: u32) -> ChannelMsg {
        ChannelMsg::Open {
            id: ChannelId(id),
            max_packet_size: 32768,
            window_size: 1 << 20,
        }
    }

    #[tokio::test]
    async fn close_waits_for_room_in_the_session_queue() {
        let (session, mut to_session) = channel(1);
        session
            .try_send(ToSession(ChannelId(1), ChannelMsg::Eof))
            .unwrap();
        let (sender, receiver) = channel(1);
        sender.try_send(open(7)).unwrap();

        drop(PendingOpen::new(receiver, session));

        assert!(matches!(
            to_session.recv().await,
            Some(ToSession(ChannelId(1), ChannelMsg::Eof))
        ));
        assert!(matches!(
            to_session.recv().await,
            Some(ToSession(ChannelId(7), ChannelMsg::Close))
        ));
    }

    #[tokio::test]
    async fn confirmation_in_the_middle_of_its_send_is_closed() {
        let (session, mut to_session) = channel(1);
        let (sender, receiver) = channel(1);
        let sending = sender.reserve().await.unwrap();

        drop(PendingOpen::<ToSession>::new(receiver, session));
        sending.send(open(7));

        assert!(matches!(
            to_session.recv().await,
            Some(ToSession(ChannelId(7), ChannelMsg::Close))
        ));
    }

    #[test]
    fn drop_outside_a_runtime_does_not_panic() {
        let (session, _to_session) = channel(1);
        session
            .try_send(ToSession(ChannelId(1), ChannelMsg::Eof))
            .unwrap();
        let (sender, receiver) = channel(1);
        sender.try_send(open(7)).unwrap();
        drop(PendingOpen::new(receiver, session));
    }
}
