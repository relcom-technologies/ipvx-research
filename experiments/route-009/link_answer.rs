//! ROUTE-009 v1. Feed trusted exercise records only. Authentication, time,
//! registry, transcript and policy checks belong to the enclosing stack.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Read, Write};

type Id = [u8; 32];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply {
    Challenge(Id), // initiator nonce
    Confirm(Id),   // session ID
    ShortRoute(Id),
}

impl Reply {
    fn encode(self, kind: &mut u8, binding: &mut [u8]) {
        let (code, id) = match self {
            Self::Challenge(id) => (2, id),
            Self::Confirm(id) => (3, id),
            Self::ShortRoute(id) => (4, id),
        };
        *kind = code;
        binding.copy_from_slice(&id);
    }
}

#[derive(PartialEq, Eq)]
enum Traffic {
    Short,
    Route,
    Forwarded, // DATA and RECEIPT have identical link behavior
}

enum Frame {
    Hello(Id),
    Challenge { nonce: Id, session: Id },
    Confirm { nonce: Id, session: Id },
    Packet(Traffic, Id, u64),
}

impl Frame {
    fn required_for_send(&self) -> Option<Reply> {
        match self {
            Self::Challenge { nonce, .. } => Some(Reply::Challenge(*nonce)),
            Self::Confirm { session, .. } => Some(Reply::Confirm(*session)),
            Self::Packet(Traffic::Short, session, _) => Some(Reply::ShortRoute(*session)),
            _ => None,
        }
    }
}

fn distinct(path: &[u8], stride: usize) -> bool {
    path.chunks_exact(stride).enumerate().all(|(i, node)| {
        path[..i * stride]
            .chunks_exact(stride)
            .all(|other| other[..32] != node[..32])
    })
}

fn decode(ethernet: &[u8], profile: &Id) -> Option<Frame> {
    let bcp = ethernet.get(14..)?;
    let b = bcp.get(44..)?;
    if ethernet[12..14] != [0x88, 0xb5]
        || bcp.len() > 1500
        || &bcp[..6] != b"BCP0\x00\x02"
        || bcp[7] != 0
        || u16::from_be_bytes([bcp[8], bcp[9]]) as usize != bcp.len()
        || bcp[10..12] != [0; 2]
        || &bcp[12..44] != profile
    {
        return None;
    }

    let kind = bcp[6];
    let (traffic, link) = match kind {
        1 if b.len() == 224 && b[153] == 0 && b[154..160] == ethernet[6..12] => {
            return Some(Frame::Hello(b[40..72].try_into().ok()?));
        }
        2 | 3 if b.len() == 344 && b[238..240] == [0; 2] => {
            if b[..32] == b[32..64] || b[144..150] == b[150..156] {
                return None;
            }
            let nonce = b[80..112].try_into().ok()?;
            let session = b[248..280].try_into().ok()?;
            return Some(if kind == 2 {
                Frame::Challenge { nonce, session }
            } else {
                Frame::Confirm { nonce, session }
            });
        }
        4 => {
            let p = *b.get(168)? as usize;
            if !(1..=8).contains(&p)
                || bcp.len() != 240 + 144 * p
                || b[169..172] != [0; 3]
                || !distinct(&b[172..172 + 40 * p], 40)
            {
                return None;
            }
            (
                if p == 1 {
                    Traffic::Short
                } else {
                    Traffic::Route
                },
                b,
            )
        }
        5 | 6 => {
            let core = b.get(..360)?;
            let p = core[354] as usize;
            let size = u16::from_be_bytes([core[356], core[357]]) as usize;
            if !(2..=8).contains(&p)
                || size < 16
                || bcp.len() != 700 + 72 * p + size
                || core[355] != 0
                || core[358..] != [0; 2]
                || !(p - 1..=7).contains(&(core[352] as usize))
                || core[353] != kind - 5
            {
                return None;
            }
            let path = &b[360..360 + 32 * p];
            let hop = &b[b.len() - 208..];
            let i = hop[40] as usize;
            if i >= p - 1
                || hop[41..48] != [0; 7]
                || !distinct(path, 32)
                || core[100..132] != path[..32]
                || core[152..184] != path[path.len() - 32..]
                || hop[80..144] != path[32 * i..32 * (i + 2)]
            {
                return None;
            }
            (Traffic::Forwarded, hop)
        }
        _ => return None,
    };
    Some(Frame::Packet(
        traffic,
        link[..32].try_into().ok()?,
        u64::from_be_bytes(link[32..40].try_into().ok()?),
    ))
}

#[derive(Default)]
struct Port {
    pending: Option<Reply>,
    session: Option<Id>,
    provisional: bool,
    answered: bool,
    sent: u64,
    received: u64,
}

impl Port {
    fn install(&mut self, session: Id, provisional: bool) {
        *self = Self {
            session: Some(session),
            provisional,
            answered: self.answered,
            ..Self::default()
        };
    }
}

#[derive(Default)]
struct Device {
    recovery: bool,
    preferred: u8,
    owed: Option<(usize, Reply)>,
    ports: [Port; 2],
}

#[repr(u8)]
enum Decision {
    Refuse = 0,
    Accept = 1,
    Superseded = 2,
    WrongSession = 3,
    BadSequence = 4,
    Hold = 5,
    Crossed = 6,
    Consumed = 7,
}

use Decision::*;

impl Device {
    fn ready(&self) -> bool {
        self.ports
            .iter()
            .all(|p| p.session.is_some() && !p.provisional)
    }

    fn probe(&self, index: usize) -> bool {
        let p = &self.ports[index];
        if self.recovery {
            p.provisional || (p.session.is_none() && !p.answered)
        } else {
            p.session.is_none() && self.preferred & (1 << index) != 0
        }
    }

    fn event(&mut self, op: u8, arg: u8, bytes: &[u8], profile: &Id) -> Decision {
        match op {
            0 | 1 if arg < 4 && bytes.is_empty() => {
                *self = Self {
                    recovery: op == 1,
                    preferred: arg,
                    ..Self::default()
                };
                Accept
            }
            2 | 3 if arg < 2 => match decode(bytes, profile) {
                Some(frame) => self.apply(arg as usize, op == 3, frame),
                None => Refuse,
            },
            _ => Refuse,
        }
    }

    fn apply(&mut self, index: usize, send: bool, frame: Frame) -> Decision {
        // This also rejects unsolicited sends, even if their sequence is valid.
        let required = if send {
            frame.required_for_send()
        } else {
            None
        };
        if self.owed != required.map(|reply| (index, reply)) {
            return Refuse;
        }

        let preferred = self.preferred & (1 << index) != 0;
        let probe = self.probe(index);
        let ready = self.ready();
        let p = &mut self.ports[index];
        match frame {
            Frame::Hello(nonce) if send => {
                if !probe {
                    return Refuse;
                }
                p.pending = Some(Reply::Challenge(nonce));
            }
            Frame::Hello(nonce) => {
                if self.recovery && preferred && p.session.is_none() {
                    return Crossed;
                }
                self.owed = Some((index, Reply::Challenge(nonce)));
            }
            Frame::Challenge { session, .. } if send => {
                self.owed = None;
                p.pending = Some(Reply::Confirm(session));
                p.answered |= self.recovery && !preferred;
            }
            Frame::Challenge { nonce, session } => {
                if p.pending != Some(Reply::Challenge(nonce)) {
                    return Superseded;
                }
                self.owed = Some((index, Reply::Confirm(session)));
            }
            Frame::Confirm { nonce, session } if send => {
                if p.pending != Some(Reply::Challenge(nonce)) {
                    return Refuse;
                }
                self.owed = None;
                p.install(session, self.recovery);
            }
            Frame::Confirm { session, .. } => {
                if p.pending != Some(Reply::Confirm(session)) {
                    return Superseded;
                }
                if self.recovery || p.session.is_some() {
                    self.owed = Some((index, Reply::ShortRoute(session)));
                }
                p.install(session, false);
            }
            Frame::Packet(traffic, session, seq) => {
                if p.session != Some(session) {
                    return WrongSession;
                }
                if send {
                    if p.sent.checked_add(1) != Some(seq) {
                        return BadSequence;
                    }
                    if traffic == Traffic::Short {
                        if seq != 1 {
                            return Refuse;
                        }
                        self.owed = None;
                    } else if !ready {
                        return Refuse;
                    }
                    p.sent = seq;
                } else {
                    if seq <= p.received {
                        return BadSequence;
                    }
                    match traffic {
                        Traffic::Short if !p.provisional || seq != 1 => return Refuse,
                        Traffic::Forwarded if !ready => return Refuse,
                        _ => {}
                    }
                    p.received = seq;
                    if traffic != Traffic::Forwarded {
                        p.provisional = false;
                        if traffic == Traffic::Short {
                            return Consumed;
                        }
                        if !self.ready() {
                            return Hold;
                        }
                    }
                }
            }
        }
        Accept
    }

    fn snapshot(&self, decision: Decision) -> [u8; 201] {
        let mut row = [0; 201];
        row[0] = decision as u8;
        row[1] = self.ready() as u8;
        let (header, ports) = row.split_at_mut(37);
        if let Some((index, reply)) = self.owed {
            header[4] = index as u8;
            let (fields, binding) = header.split_at_mut(5);
            reply.encode(&mut fields[3], binding);
        }
        for (i, out) in ports.chunks_exact_mut(82).enumerate() {
            header[2] |= (self.probe(i) as u8) << i;
            let p = &self.ports[i];
            if let Some(reply) = p.pending {
                let (kind, binding) = out[..33].split_at_mut(1);
                reply.encode(&mut kind[0], binding);
            }
            if let Some(id) = p.session {
                out[33..65].copy_from_slice(&id);
                out[65] = 1;
            }
            out[65] |= (p.provisional as u8) << 1 | (p.answered as u8) << 2;
            out[66..74].copy_from_slice(&p.sent.to_be_bytes());
            out[74..82].copy_from_slice(&p.received.to_be_bytes());
        }
        row
    }
}

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::BufWriter::new(io::stdout().lock());
    let mut task_id = [0; 32];
    let mut profile = [0; 32];
    input.read_exact(&mut task_id)?;
    input.read_exact(&mut profile)?;
    let mut first = true;

    let mut device = Device::default();
    let mut buffer = [0; 1514];
    while !input.fill_buf()?.is_empty() {
        let mut header = [0; 4];
        input.read_exact(&mut header)?;
        let [op, arg, high, low] = header;
        let size = u16::from_be_bytes([high, low]) as usize;
        if size > buffer.len() || (first && (op > 1 || arg > 3 || size != 0)) {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let frame = &mut buffer[..size];
        input.read_exact(frame)?;
        if first {
            output.write_all(&task_id)?;
            first = false;
        }
        let decision = device.event(op, arg, frame, &profile);
        output.write_all(&device.snapshot(decision))?;
    }
    if first {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    output.flush()
}
