use std::collections::{HashMap, VecDeque};
use std::future::Future;

use bytes::{Buf, Bytes, BytesMut};
use futures::stream::{FuturesUnordered, StreamExt};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{OwnedPermit, Sender};

use super::{ChannelMsg, ChannelRef, Ordering};
use crate::ChannelId;

/// Bound control messages independently of data, which spends receive credit.
const HELD_MESSAGES_MAX: usize = 1024;

/// Messages for a channel whose reader has not made room for them yet.
#[derive(Debug)]
struct Held {
    sender: Sender<ChannelMsg>,
    queue: VecDeque<Entry>,
    /// Data bytes in `queue`. The peer's window is not given these back until
    /// they are handed over.
    bytes: usize,
}

/// Keep consecutive data in one slot, preserving packet boundaries and
/// extended-data codes. Each descriptor costs at least one byte of window.
#[derive(Debug)]
enum Entry {
    Single(ChannelMsg),
    Run(BytesMut, VecDeque<(usize, Option<u32>)>),
}

fn packet(msg: &ChannelMsg) -> Option<(&Bytes, Option<u32>)> {
    match msg {
        // Empty packets spend no window, so keep them in bounded single slots.
        ChannelMsg::Data { data } if !data.is_empty() => Some((data, None)),
        ChannelMsg::ExtendedData { data, ext } if !data.is_empty() => Some((data, Some(*ext))),
        _ => None,
    }
}

impl Held {
    fn append_data(&mut self, msg: &ChannelMsg) -> bool {
        let Some((data, ext)) = packet(msg) else {
            return false;
        };
        let Some(tail) = self.queue.back_mut() else {
            return false;
        };
        if let Entry::Single(previous) = tail {
            let Some((first, code)) = packet(previous) else {
                return false;
            };
            let mut buf = BytesMut::with_capacity(first.len() + data.len());
            buf.extend_from_slice(first);
            *tail = Entry::Run(buf, VecDeque::from([(first.len(), code)]));
        }
        if let Entry::Run(buf, packets) = tail {
            buf.extend_from_slice(data);
            packets.push_back((data.len(), ext));
            self.bytes += data.len();
            return true;
        }
        false
    }

    fn pop(&mut self) -> Option<ChannelMsg> {
        match self.queue.pop_front()? {
            Entry::Single(msg) => Some(msg),
            Entry::Run(mut buf, mut packets) => {
                let (len, ext) = packets.pop_front()?;
                // Do not let a reader holding one packet pin the whole run.
                let data = Bytes::copy_from_slice(buf.get(..len)?);
                buf.advance(len);
                if !packets.is_empty() {
                    self.queue.push_front(Entry::Run(buf, packets));
                }
                Some(match ext {
                    Some(ext) => ChannelMsg::ExtendedData { data, ext },
                    None => ChannelMsg::Data { data },
                })
            }
        }
    }
}

/// Hands channel messages to their readers without making the session wait
/// for a slow one.
///
/// A message goes straight to its channel when the channel has room.
/// Otherwise it is held here, in order, and the session carries on reading
/// its peer: a window adjustment, or traffic for another channel, is not
/// stuck behind it.
#[derive(Debug)]
pub(crate) struct Deliveries {
    held: HashMap<ChannelId, Held>,
    wake: tokio::sync::mpsc::UnboundedSender<ChannelId>,
    pub(crate) reads: tokio::sync::mpsc::UnboundedReceiver<ChannelId>,
}

impl Default for Deliveries {
    fn default() -> Self {
        let (wake, reads) = tokio::sync::mpsc::unbounded_channel();
        Self {
            held: HashMap::new(),
            wake,
            reads,
        }
    }
}

fn data_len(msg: &ChannelMsg) -> usize {
    match msg {
        ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => data.len(),
        _ => 0,
    }
}

impl Deliveries {
    /// Returns `false` if the channel's reader is gone.
    pub(crate) async fn deliver_to(
        &mut self,
        id: ChannelId,
        chan: &ChannelRef,
        msg: ChannelMsg,
    ) -> bool {
        if let Some((data, _)) = packet(&msg) {
            let credit = &chan.window_size.incoming;
            credit.wake.get_or_init(|| (id, self.wake.clone()));
            if chan.is_closed() {
                return false;
            }
            credit
                .unread
                .fetch_add(data.len() as u32, Ordering::Release);
        }
        self.deliver(id, chan, msg).await
    }

    pub(crate) fn unread(&self, id: ChannelId, chan: Option<&ChannelRef>) -> u32 {
        let Some(chan) = chan else { return 0 };
        if chan.is_closed() {
            return 0;
        }
        self.held_bytes(id)
            .max(chan.window_size.incoming.unread.load(Ordering::Acquire))
    }

    // Clear the pending flag before sampling unread, so a racing read
    // either contributes to that sample or schedules a fresh notification.
    pub(crate) fn acknowledge(chan: &ChannelRef) {
        chan.window_size
            .incoming
            .notified
            .swap(false, Ordering::AcqRel);
    }

    /// Hands `msg` to the channel, or holds it behind what is already held.
    /// Returns `false` if the channel's reader is gone.
    pub(crate) async fn deliver(
        &mut self,
        id: ChannelId,
        sender: &Sender<ChannelMsg>,
        msg: ChannelMsg,
    ) -> bool {
        if let Some(held) = self.held.get_mut(&id) {
            if held.sender.same_channel(sender) {
                if held.append_data(&msg) {
                    return true;
                }
                if held.queue.len() < HELD_MESSAGES_MAX {
                    held.bytes += data_len(&msg);
                    held.queue.push_back(Entry::Single(msg));
                    return true;
                }
            }
            // The queue is full, or the id now names a new channel. Either
            // way what is held goes first, and the session waits for it.
            self.finish_channel(id).await;
        }
        match sender.try_send(msg) {
            Ok(()) => true,
            Err(TrySendError::Closed(_)) => false,
            Err(TrySendError::Full(msg)) => {
                let bytes = data_len(&msg);
                self.held.insert(
                    id,
                    Held {
                        sender: sender.clone(),
                        queue: VecDeque::from([Entry::Single(msg)]),
                        bytes,
                    },
                );
                true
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
        if let Some(msg) = held.pop() {
            held.bytes -= data_len(&msg);
            permit.send(msg);
        }
        while !held.queue.is_empty() {
            let Ok(permit) = held.sender.clone().try_reserve_owned() else {
                break;
            };
            if let Some(msg) = held.pop() {
                held.bytes -= data_len(&msg);
                permit.send(msg);
            }
        }
        if held.queue.is_empty() {
            self.held.remove(&id);
        }
    }

    async fn finish_channel(&mut self, id: ChannelId) {
        if let Some(mut held) = self.held.remove(&id) {
            while let Some(msg) = held.pop() {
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
    async fn credit_waits_for_reads_and_is_released_on_drop() {
        use tokio::io::AsyncReadExt;
        let (tx, rx) = channel(2);
        let chan = ChannelRef::new(tx);
        let mut reader = super::super::ChannelReadHalf::new(rx, chan.window_size());
        let id = ChannelId(7);
        let mut deliveries = Deliveries::default();
        for size in [10, 20, 30] {
            deliveries.deliver_to(id, &chan, data(1, size)).await;
        }
        assert_eq!(deliveries.unread(id, Some(&chan)), 60);
        assert_eq!(first_byte(reader.wait().await), Some(1));
        assert_eq!(deliveries.unread(id, Some(&chan)), 50);
        let (_, permit) = deliveries.ready().await;
        deliveries.hand_over(id, permit);
        assert_eq!(deliveries.unread(id, Some(&chan)), 50);
        reader.make_reader().read_exact(&mut [0; 20]).await.unwrap();
        assert_eq!(deliveries.reads.try_recv().unwrap(), id);
        Deliveries::acknowledge(&chan);
        assert!(deliveries.reads.try_recv().is_err());
        assert_eq!(deliveries.unread(id, Some(&chan)), 30);
        drop(reader);
        assert_eq!(deliveries.reads.try_recv().unwrap(), id);
        assert_eq!(deliveries.unread(id, Some(&chan)), 0);
    }

    #[tokio::test]
    async fn empty_packets_keep_their_place_without_spending_credit() {
        let mut deliveries = Deliveries::default();
        let (tx, mut rx) = channel(1);
        let id = ChannelId(8);
        for size in [1, 0, 1] {
            deliveries.deliver(id, &tx, data(1, size)).await;
        }
        assert_eq!(deliveries.held_bytes(id), 1);
        assert_eq!(first_byte(rx.try_recv().ok()), Some(1));
        let (_, permit) = deliveries.ready().await;
        deliveries.hand_over(id, permit);
        assert!(matches!(rx.try_recv(), Ok(ChannelMsg::Data { data }) if data.is_empty()));
        let (_, permit) = deliveries.ready().await;
        deliveries.hand_over(id, permit);
        assert_eq!(first_byte(rx.try_recv().ok()), Some(1));
        assert!(deliveries.is_empty());
    }

    #[tokio::test]
    async fn small_packets_on_one_channel_do_not_block_another() {
        use futures::FutureExt;

        let mut deliveries = Deliveries::default();
        let (slow, mut slow_rx) = channel(1);
        let (fast, mut fast_rx) = channel(1);
        let id = ChannelId(1);
        let count = HELD_MESSAGES_MAX + 2;
        for i in 0..count {
            let msg = if i % 2 == 0 {
                data(i as u8, 1)
            } else {
                ChannelMsg::ExtendedData {
                    ext: 1,
                    data: Bytes::from(vec![i as u8]),
                }
            };
            deliveries.deliver(id, &slow, msg).now_or_never().unwrap();
        }
        deliveries
            .deliver(ChannelId(2), &fast, data(42, 1))
            .now_or_never()
            .unwrap();
        assert_eq!(first_byte(fast_rx.try_recv().ok()), Some(42));
        assert_eq!(deliveries.held_bytes(id) as usize, count - 1);

        let mut bytes = Vec::new();
        loop {
            let data = match slow_rx.try_recv().unwrap() {
                ChannelMsg::Data { data } if bytes.len() % 2 == 0 => data,
                ChannelMsg::ExtendedData { ext: 1, data } if bytes.len() % 2 == 1 => data,
                _ => panic!("unexpected packet order or type"),
            };
            assert_eq!(data.len(), 1);
            bytes.extend_from_slice(&data);
            if deliveries.is_empty() {
                break;
            }
            let (ready, permit) = deliveries.ready().await;
            assert_eq!(ready, id);
            deliveries.hand_over(ready, permit);
        }
        assert_eq!(bytes, (0..count).map(|i| i as u8).collect::<Vec<_>>());
        assert_eq!(deliveries.held_bytes(id), 0);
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
