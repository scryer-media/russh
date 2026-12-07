use std::collections::{HashMap, VecDeque};
use std::future::Future;

use futures::stream::{FuturesUnordered, StreamExt};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{OwnedPermit, Sender};

use super::ChannelMsg;
use crate::ChannelId;

/// A channel's held queue past this many messages is handed over while the
/// session waits. Held data is bounded by the channel window; this bounds a
/// peer that sends it in very small pieces, or sends requests without end.
const HELD_MESSAGES_MAX: usize = 1024;

/// Messages for a channel whose reader has not made room for them yet.
#[derive(Debug)]
struct Held {
    sender: Sender<ChannelMsg>,
    queue: VecDeque<ChannelMsg>,
    /// Data bytes in `queue`. The peer's window is not given these back until
    /// they are handed over.
    bytes: usize,
}

/// Hands channel messages to their readers without making the session wait
/// for a slow one.
///
/// A message goes straight to its channel when the channel has room.
/// Otherwise it is held here, in order, and the session carries on reading
/// its peer: a window adjustment, or traffic for another channel, is not
/// stuck behind it.
#[derive(Debug, Default)]
pub(crate) struct Deliveries {
    held: HashMap<ChannelId, Held>,
}

fn data_len(msg: &ChannelMsg) -> usize {
    match msg {
        ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => data.len(),
        _ => 0,
    }
}

impl Deliveries {
    /// Hands `msg` to the channel, or holds it behind what is already held.
    pub(crate) async fn deliver(
        &mut self,
        id: ChannelId,
        sender: &Sender<ChannelMsg>,
        msg: ChannelMsg,
    ) {
        if let Some(held) = self.held.get_mut(&id) {
            if held.sender.same_channel(sender) && held.queue.len() < HELD_MESSAGES_MAX {
                held.bytes += data_len(&msg);
                held.queue.push_back(msg);
                return;
            }
            // The queue is full, or the id now names a new channel. Either
            // way what is held goes first, and the session waits for it.
            self.finish_channel(id).await;
        }
        match sender.try_send(msg) {
            Ok(()) | Err(TrySendError::Closed(_)) => {}
            Err(TrySendError::Full(msg)) => {
                let bytes = data_len(&msg);
                self.held.insert(
                    id,
                    Held {
                        sender: sender.clone(),
                        queue: VecDeque::from([msg]),
                        bytes,
                    },
                );
            }
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Data bytes held for the channel.
    pub(crate) fn held_bytes(&self, id: ChannelId) -> u32 {
        self.held
            .get(&id)
            .map_or(0, |held| u32::try_from(held.bytes).unwrap_or(u32::MAX))
    }

    /// Resolves when a channel with held messages has room for one, with the
    /// room; `None` in its place means the channel's reader is gone. Never
    /// resolves while nothing is held.
    pub(crate) fn ready(
        &self,
    ) -> impl Future<Output = (ChannelId, Option<OwnedPermit<ChannelMsg>>)> + Send + 'static + use<>
    {
        let mut waiting: FuturesUnordered<_> = self
            .held
            .iter()
            .map(|(id, held)| {
                let id = *id;
                let sender = held.sender.clone();
                async move { (id, sender.reserve_owned().await.ok()) }
            })
            .collect();
        async move {
            match waiting.next().await {
                Some(ready) => ready,
                None => std::future::pending().await,
            }
        }
    }

    /// Hands over what the channel has room for, starting with `permit`.
    pub(crate) fn hand_over(&mut self, id: ChannelId, permit: Option<OwnedPermit<ChannelMsg>>) {
        let Some(held) = self.held.get_mut(&id) else {
            return;
        };
        let Some(permit) = permit else {
            self.held.remove(&id);
            return;
        };
        if let Some(msg) = held.queue.pop_front() {
            held.bytes -= data_len(&msg);
            permit.send(msg);
        }
        while let Some(msg) = held.queue.pop_front() {
            let bytes = data_len(&msg);
            match held.sender.try_send(msg) {
                Ok(()) => held.bytes -= bytes,
                Err(TrySendError::Full(msg)) => {
                    held.queue.push_front(msg);
                    break;
                }
                Err(TrySendError::Closed(_)) => {
                    held.queue.clear();
                    break;
                }
            }
        }
        if held.queue.is_empty() {
            self.held.remove(&id);
        }
    }

    async fn finish_channel(&mut self, id: ChannelId) {
        if let Some(held) = self.held.remove(&id) {
            for msg in held.queue {
                if held.sender.send(msg).await.is_err() {
                    break;
                }
            }
        }
    }

    /// Hands over everything held, waiting for each reader.
    async fn finish(mut self) {
        let ids: Vec<ChannelId> = self.held.keys().copied().collect();
        for id in ids {
            self.finish_channel(id).await;
        }
    }

    /// For a session that is ending: its readers still get what arrived for
    /// them, each at its own pace, and the session does not wait for them.
    pub(crate) fn finish_in_background(&mut self) {
        let held = std::mem::take(self);
        if !held.is_empty() {
            drop(russh_util::runtime::spawn(held.finish()));
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tokio::sync::mpsc::channel;

    use super::*;

    fn data(byte: u8, len: usize) -> ChannelMsg {
        ChannelMsg::Data {
            data: Bytes::from(vec![byte; len]),
        }
    }

    fn first_byte(msg: Option<ChannelMsg>) -> Option<u8> {
        match msg {
            Some(ChannelMsg::Data { data }) => data.first().copied(),
            _ => None,
        }
    }

    #[tokio::test]
    async fn a_full_channel_holds_its_messages_in_order_and_counts_their_bytes() {
        let (sender, mut receiver) = channel(1);
        let id = ChannelId(7);
        let mut deliveries = Deliveries::default();

        deliveries.deliver(id, &sender, data(1, 10)).await;
        assert!(deliveries.is_empty());
        deliveries.deliver(id, &sender, data(2, 20)).await;
        deliveries.deliver(id, &sender, ChannelMsg::Eof).await;
        deliveries.deliver(id, &sender, data(3, 30)).await;
        assert_eq!(deliveries.held_bytes(id), 50);

        assert_eq!(first_byte(receiver.recv().await), Some(1));
        let (ready, room) = deliveries.ready().await;
        assert_eq!(ready, id);
        deliveries.hand_over(ready, room);
        assert_eq!(deliveries.held_bytes(id), 30);
        assert_eq!(first_byte(receiver.recv().await), Some(2));

        let (ready, room) = deliveries.ready().await;
        deliveries.hand_over(ready, room);
        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Eof)));
        let (ready, room) = deliveries.ready().await;
        deliveries.hand_over(ready, room);
        assert!(deliveries.is_empty());
        assert_eq!(deliveries.held_bytes(id), 0);
        assert_eq!(first_byte(receiver.recv().await), Some(3));
    }

    #[tokio::test]
    async fn a_reader_that_went_away_drops_what_was_held_for_it() {
        let (sender, receiver) = channel(1);
        let id = ChannelId(7);
        let mut deliveries = Deliveries::default();
        deliveries.deliver(id, &sender, data(1, 10)).await;
        deliveries.deliver(id, &sender, data(2, 20)).await;
        drop(receiver);

        let (ready, room) = deliveries.ready().await;
        assert!(room.is_none());
        deliveries.hand_over(ready, room);
        assert!(deliveries.is_empty());
    }

    #[tokio::test]
    async fn finish_hands_over_everything_held() {
        let (sender, mut receiver) = channel(1);
        let id = ChannelId(7);
        let mut deliveries = Deliveries::default();
        for byte in 1..=3 {
            deliveries.deliver(id, &sender, data(byte, 1)).await;
        }
        let reader = tokio::spawn(async move {
            let mut seen = Vec::new();
            while seen.len() < 3 {
                seen.push(first_byte(receiver.recv().await));
            }
            seen
        });
        deliveries.finish().await;
        assert_eq!(reader.await.unwrap(), vec![Some(1), Some(2), Some(3)]);
    }
}
