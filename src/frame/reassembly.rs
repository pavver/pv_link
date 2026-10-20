use super::header::{ChunkHeader, ChunkKind, Priority};
use crate::error::TransportError;
use std::collections::{HashMap, HashSet};

/// Reassembly key. Chunks of one logical message never interleave inside one
/// priority level, so `(kind, priority, id)` is unique even for `id = 0` events.
type Key = (u8, u8, u32);

fn key_of(header: &ChunkHeader) -> Key {
    (header.kind as u8, header.priority as u8, header.id)
}

/// Result of feeding one chunk.
#[derive(Debug, PartialEq, Eq)]
pub enum Assembled {
    /// A complete logical message.
    Message {
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    },
    /// The message exceeded `max_message_size`; its remaining chunks are discarded.
    /// Reported once per message, as soon as the limit is crossed.
    TooLarge {
        kind: ChunkKind,
        priority: Priority,
        id: u32,
    },
}

/// Collects chunks into logical messages.
pub struct Reassembler {
    max_message_size: usize,
    max_partial: usize,
    partial: HashMap<Key, Vec<u8>>,
    discarding: HashSet<Key>,
}

impl Reassembler {
    pub fn new(max_message_size: usize, max_partial: usize) -> Self {
        Self {
            max_message_size,
            max_partial,
            partial: HashMap::new(),
            discarding: HashSet::new(),
        }
    }

    /// Number of messages currently being assembled or discarded.
    pub fn pending(&self) -> usize {
        self.partial.len() + self.discarding.len()
    }

    /// Feed one chunk. Errors are fatal for the connection.
    pub fn feed(
        &mut self,
        header: ChunkHeader,
        payload: &[u8],
    ) -> Result<Option<Assembled>, TransportError> {
        if header.kind.is_control() && !header.fin {
            return Err(TransportError::Protocol(format!(
                "control chunk {:?} must be a single chunk",
                header.kind
            )));
        }
        let key = key_of(&header);
        let too_large = Assembled::TooLarge {
            kind: header.kind,
            priority: header.priority,
            id: header.id,
        };

        if self.discarding.contains(&key) {
            if header.fin {
                self.discarding.remove(&key);
            }
            return Ok(None);
        }

        let Some(buffer) = self.partial.get_mut(&key) else {
            // First chunk of a message.
            if payload.len() > self.max_message_size {
                if !header.fin {
                    self.reserve_slot()?;
                    self.discarding.insert(key);
                }
                return Ok(Some(too_large));
            }
            if header.fin {
                return Ok(Some(Assembled::Message {
                    kind: header.kind,
                    priority: header.priority,
                    id: header.id,
                    payload: payload.to_vec(),
                }));
            }
            self.reserve_slot()?;
            self.partial.insert(key, payload.to_vec());
            return Ok(None);
        };

        if buffer.len() + payload.len() > self.max_message_size {
            self.partial.remove(&key);
            if !header.fin {
                self.discarding.insert(key);
            }
            return Ok(Some(too_large));
        }
        buffer.extend_from_slice(payload);
        if !header.fin {
            return Ok(None);
        }
        let payload = self.partial.remove(&key).unwrap_or_default();
        Ok(Some(Assembled::Message {
            kind: header.kind,
            priority: header.priority,
            id: header.id,
            payload,
        }))
    }

    fn reserve_slot(&self) -> Result<(), TransportError> {
        if self.pending() >= self.max_partial {
            return Err(TransportError::Protocol(format!(
                "more than {} partial messages",
                self.max_partial
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::header::split_message;

    fn feed_all(r: &mut Reassembler, chunks: &[Vec<u8>]) -> Result<Vec<Assembled>, TransportError> {
        let mut out = Vec::new();
        for chunk in chunks {
            let (header, payload) = ChunkHeader::parse(chunk)?;
            if let Some(done) = r.feed(header, payload)? {
                out.push(done);
            }
        }
        Ok(out)
    }

    #[test]
    fn single_chunk_message() -> Result<(), TransportError> {
        let mut r = Reassembler::new(1024, 4);
        let chunks = split_message(ChunkKind::Event, Priority::Normal, 0, b"hi", 16);
        let out = feed_all(&mut r, &chunks)?;
        assert_eq!(
            out,
            vec![Assembled::Message {
                kind: ChunkKind::Event,
                priority: Priority::Normal,
                id: 0,
                payload: b"hi".to_vec(),
            }]
        );
        assert_eq!(r.pending(), 0);
        Ok(())
    }

    #[test]
    fn interleaved_messages_reassemble() -> Result<(), TransportError> {
        let mut r = Reassembler::new(1024, 4);
        let a: Vec<u8> = (0..50).collect();
        let b: Vec<u8> = (100..140).collect();
        let ca = split_message(ChunkKind::Response, Priority::Bulk, 1, &a, 8);
        let cb = split_message(ChunkKind::Event, Priority::Normal, 0, &b, 8);
        let mut mixed = Vec::new();
        let mut ia = ca.iter();
        let mut ib = cb.iter();
        loop {
            let x = ia.next();
            let y = ib.next();
            if x.is_none() && y.is_none() {
                break;
            }
            mixed.extend(x.cloned());
            mixed.extend(y.cloned());
        }
        let out = feed_all(&mut r, &mixed)?;
        assert_eq!(out.len(), 2);
        assert!(out.contains(&Assembled::Message {
            kind: ChunkKind::Response,
            priority: Priority::Bulk,
            id: 1,
            payload: a,
        }));
        assert!(out.contains(&Assembled::Message {
            kind: ChunkKind::Event,
            priority: Priority::Normal,
            id: 0,
            payload: b,
        }));
        Ok(())
    }

    #[test]
    fn events_of_different_priorities_do_not_mix() -> Result<(), TransportError> {
        let mut r = Reassembler::new(1024, 4);
        let low = split_message(ChunkKind::Event, Priority::Bulk, 0, &[1; 20], 8);
        let high = split_message(ChunkKind::Event, Priority::RealTime, 0, &[2; 4], 8);
        let mut chunks = vec![low[0].clone()];
        chunks.extend(high);
        chunks.extend(low[1..].iter().cloned());
        let out = feed_all(&mut r, &chunks)?;
        assert_eq!(out.len(), 2);
        assert!(matches!(&out[0], Assembled::Message { payload, .. } if payload == &vec![2; 4]));
        assert!(matches!(&out[1], Assembled::Message { payload, .. } if payload == &vec![1; 20]));
        Ok(())
    }

    #[test]
    fn too_large_is_reported_once_and_discarded() -> Result<(), TransportError> {
        let mut r = Reassembler::new(16, 4);
        let big = split_message(ChunkKind::Request, Priority::Normal, 3, &[0; 40], 8);
        let ok = split_message(ChunkKind::Request, Priority::Normal, 4, &[1; 4], 8);
        let mut chunks = big.clone();
        chunks.extend(ok);
        let out = feed_all(&mut r, &chunks)?;
        assert_eq!(
            out,
            vec![
                Assembled::TooLarge {
                    kind: ChunkKind::Request,
                    priority: Priority::Normal,
                    id: 3,
                },
                Assembled::Message {
                    kind: ChunkKind::Request,
                    priority: Priority::Normal,
                    id: 4,
                    payload: vec![1; 4],
                },
            ]
        );
        assert_eq!(r.pending(), 0);
        Ok(())
    }

    #[test]
    fn too_many_partial_messages_is_fatal() -> Result<(), TransportError> {
        let mut r = Reassembler::new(1024, 2);
        for id in 1..=2 {
            let chunks = split_message(ChunkKind::Request, Priority::Normal, id, &[0; 16], 8);
            let (h, p) = ChunkHeader::parse(&chunks[0])?;
            assert_eq!(r.feed(h, p)?, None);
        }
        let chunks = split_message(ChunkKind::Request, Priority::Normal, 3, &[0; 16], 8);
        let (h, p) = ChunkHeader::parse(&chunks[0])?;
        assert!(r.feed(h, p).is_err());
        Ok(())
    }

    #[test]
    fn multi_chunk_control_is_rejected() -> Result<(), TransportError> {
        let mut r = Reassembler::new(1024, 2);
        let chunks = split_message(ChunkKind::Auth, Priority::Normal, 0, &[0; 16], 8);
        let (h, p) = ChunkHeader::parse(&chunks[0])?;
        assert!(r.feed(h, p).is_err());
        Ok(())
    }
}
