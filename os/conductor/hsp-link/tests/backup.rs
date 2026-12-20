// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A phone backs a file up on a bad link, the way a shell would drive it: `Device` for the sessions,
//! `hsp-client` for the transfer, and the one rule the client guide gives for a command that times out
//! (send the same message again). On the way: one datagram in eight is lost in each direction, the node is
//! out of reach for 25 seconds in the middle (a tunnel), and the session comes due for renewal.
use ed25519_compact::{KeyPair, Seed};
use hpsf::BLOCK;
use hsp_client::{Client, Download, Got, Sent, Source, Upload};
use hsp_link::device::{Device, Error};
use hsp_link::remote;

mod common;
use common::{node, pass, Counter, Lossy, Node, BULK, MSG_MAX, WINDOW};

struct Chunks(Vec<Vec<u8>>);
impl Source for Chunks {
    fn blocks(&self, index: u16) -> u32 {
        (self.0[index as usize].len() / BLOCK) as u32
    }
    fn read(&mut self, index: u16, at: u32, out: &mut [u8]) {
        let from = at as usize * BLOCK;
        out.copy_from_slice(&self.0[index as usize][from..from + out.len()]);
    }
}

/// What the shell keeps beside the device.
struct Shell {
    now: i64,
    rng: Counter,
    link: Lossy,
    /// The node hears nothing until then.
    tunnel_until: i64,
    /// Commands that timed out and were sent again.
    again: usize,
    silent: usize,
}

impl Shell {
    /// Let the device do what is due now, and move the clock to what is due next.
    fn turn(&mut self, node: &mut Node, device: &mut Device, request: &[u8], answer: &mut [u8]) -> Result<Option<(usize, usize)>, Error> {
        node.deaf = self.now < self.tunnel_until;
        let r = pass(node, device, self.now, &mut self.rng, &mut self.link, request, answer);
        if !matches!(r, Ok(Some(_))) {
            self.now = device.deadline(self.now).min(node.deadline().unwrap_or(i64::MAX)).max(self.now + 1);
        }
        r
    }

    /// One command to its answer. A command that times out is sent again, the same bytes: the node answers a
    /// request it has seen, it does not run it twice.
    fn command(&mut self, node: &mut Node, device: &mut Device, msg: &[u8], bulk: &[u8]) -> (Vec<u8>, Vec<u8>) {
        self.now += 100;
        let (request, mut answer, began) = ([msg, bulk].concat(), vec![0u8; MSG_MAX + BULK], self.now);
        loop {
            assert!(self.now - began < 600_000, "ten minutes on one command");
            if !device.connected(self.now) || device.busy() {
                match self.turn(node, device, &[], &mut answer) {
                    Ok(_) => {}
                    Err(Error::NodeSilent) => self.silent += 1,
                    Err(e) => panic!("{e:?}"),
                }
                continue;
            }
            device.begin(msg.len(), request.len()).unwrap();
            loop {
                match self.turn(node, device, &request, &mut answer) {
                    Ok(Some((message, total))) => return (answer[..message].to_vec(), answer[message..total].to_vec()),
                    Ok(None) => {}
                    Err(Error::NodeSilent) => self.silent += 1,
                    Err(Error::Session(remote::Error::Link(hsp_link::Error::Timeout))) => {
                        self.again += 1;
                        break;
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
        }
    }
}

#[test]
fn a_file_goes_up_and_comes_back_on_a_bad_link_through_a_tunnel_and_a_renewal() {
    let id = KeyPair::from_seed(Seed::new([1; 32]));
    let mut node = node();
    node.enrolled = Some(*id.pk);
    let keys = node.keys.public();
    let mut device = Device::new(&id, &keys);
    let mut shell = Shell { now: 0, rng: Counter(3), link: Lossy::new(11, 2), tunnel_until: 0, again: 0, silent: 0 };
    let (mut msg, mut bulk, mut scratch) = (vec![0u8; 4096], vec![0u8; BULK], vec![0u8; MSG_MAX + BULK]);

    // Connected and idle until a second before the next session is due.
    while !device.connected(shell.now) {
        shell.turn(&mut node, &mut device, &[], &mut scratch).unwrap();
    }
    let renew_at = device.session().unwrap().session().renew_at();
    while shell.now < renew_at - 1_000 {
        shell.turn(&mut node, &mut device, &[], &mut scratch).unwrap();
        shell.now = shell.now.min(renew_at - 1_000);
    }

    // The file: 6 chunks of 40 blocks (about 1 MB), 16 blocks a command.
    let src = Chunks((0..6).map(|c| (0..40 * BLOCK).map(|i| (i as u8).wrapping_mul(29).wrapping_add(c).wrapping_add((i >> 11) as u8)).collect()).collect());
    let mut source = Chunks(src.0.clone());
    let mut hashes = vec![[0u8; 32]; 6];
    let mut upload = Upload::new(Client::new(1), 7, 0, WINDOW, b"manifest", &mut hashes);
    let (began, mut commands) = (shell.now, 0);
    let generation = loop {
        let s = upload.next(&mut source, &mut msg, &mut bulk).unwrap();
        commands += 1;
        if commands == 8 {
            // The phone enters a tunnel with a command on the way.
            shell.tunnel_until = shell.now + 25_000;
        }
        let (answer, _) = shell.command(&mut node, &mut device, &msg[..s.msg], &bulk[..s.bulk]);
        if let Sent::Done { generation } = upload.answer(&answer).unwrap() {
            break generation;
        }
    };
    let took = shell.now - began;
    // One object, committed once: the commands sent again were answered, not run a second time.
    assert_eq!(generation, 1);
    assert!(shell.again >= 1, "the tunnel is longer than a command waits");

    // Read back, still on the bad link: the same bytes.
    let mut download = Download::new(upload.client(), 7, WINDOW);
    let mut chunks: Vec<Vec<u8>> = vec![];
    while let Some(s) = download.next(&mut msg).unwrap() {
        let (answer, data) = shell.command(&mut node, &mut device, &msg[..s.msg], &[]);
        if let Got::Part { at, .. } = download.answer(&answer, &data).unwrap() {
            if at == 0 {
                chunks.push(vec![]);
            }
            chunks.last_mut().unwrap().extend(&data);
        }
    }
    assert!(chunks == src.0);

    // The renewal came due a second into the upload. It was made beside it, and no command was cut by it.
    while device.sessions() < 2 {
        match shell.turn(&mut node, &mut device, &[], &mut scratch) {
            Ok(_) | Err(Error::NodeSilent) => {}
            Err(e) => panic!("{e:?}"),
        }
        assert!(shell.now < renew_at + 600_000);
    }
    println!(
        "{commands} upload commands in {took} ms (25,000 of them in the tunnel); {} sent again after a timeout; node silent reported {} times; {} of {} datagrams lost; node ran {} requests",
        shell.again,
        shell.silent,
        shell.link.dropped,
        shell.link.dropped + shell.link.carried,
        node.sessions.iter().map(|s| s.commands).sum::<usize>()
    );
}
