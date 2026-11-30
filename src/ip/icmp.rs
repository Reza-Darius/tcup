//Internet Control Message Protocol (ICMP)

use std::net::Ipv4Addr;

use num_enum::TryFromPrimitive;
use tracing::debug;
use zerocopy::{BE, FromBytes, Immutable, IntoBytes, KnownLayout, U16};

use crate::eth::ETH_HDR_SIZE;
use crate::ip::IpErr::ICMPError;
use crate::ip::{IP_HDR_MINSIZE, IpErr};
use crate::utils::calc_checksum_be;
use crate::utils::packet::{ICMP, IP, Packet, PacketBuf};

const TYPE_ECHO_REPLY: u8 = 0;
const TYPE_ECHO_REQ: u8 = 8;
const TYPE_ECHO_UNREACHABLE: u8 = 3;

const CODE_NET_UNREACHABLE: u8 = 0;
const ICMP_HDR_SIZE: usize = std::mem::size_of::<ICMPHdr>();
// const ICMP_MAX_SIZE: usize = ETH_PAY_MAX_SIZE - IP_HDR_MINSIZE as usize;
const ICMP_PACKET_OFFSET: usize = ETH_HDR_SIZE + IP_HDR_MINSIZE as usize;

#[derive(TryFromPrimitive, PartialEq, Clone, Copy, Debug)]
#[repr(u8)]
pub enum ICMPProt {
    EchoReply = TYPE_ECHO_REPLY,
    EchoRequest = TYPE_ECHO_REQ,
    EchoUnreachable = TYPE_ECHO_UNREACHABLE,
}

impl Packet<ICMP> {
    pub fn parse(data: Packet<IP>) -> Result<Self, IpErr> {
        let packet = data.payload();

        if packet.len() < ICMP_HDR_SIZE {
            return Err(ICMPError(format!(
                "payload size smaller than ICMP hdr size, payload len {}",
                packet.len()
            )));
        }

        let check = calc_checksum_be(packet);
        if check != 0 {
            return Err(ICMPError(format!("invalid ICMP checksum: {check}")));
        }

        Ok(Packet::<ICMP>::from_vec_unchecked(data.into_buf()))
    }

    /// service the incoming ICMP packet
    pub fn service(self, sip: Ipv4Addr, dip: Ipv4Addr) -> Option<Packet<IP>> {
        let icmp_slice = &self.as_buf()[IP_HDR_MINSIZE as usize + ETH_HDR_SIZE..];

        match ICMPProt::try_from(icmp_slice[0]).ok()? {
            ICMPProt::EchoRequest => {
                let reply = handle_echo_req(self);
                Packet::<IP>::new(dip, sip, reply.into()).ok()
            }
            ICMPProt::EchoReply => {
                debug!("got an echo reply!");
                None
            }
            _ => {
                debug!("unsupported ICMP package received");
                None
            }
        }
    }
}

#[derive(Default, Debug, Clone, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C, packed)]
struct ICMPHdr {
    msg_type: u8,
    code: u8,
    checksum: U16<BE>, // includes the payload!
}

const ECHO_HDR_SIZE: usize = size_of::<Echo>();
const UNREACHABLE_HDR_SIZE: usize = size_of::<Unreachable>();

#[derive(Default, Debug, Clone, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C, packed)]
struct Echo {
    id: U16<BE>,
    seq: U16<BE>,
}

impl std::fmt::Display for Echo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let id = self.id.get();
        let seq = self.seq.get();
        writeln!(f, "Echo id: {}, seq: {}", id, seq)
    }
}

#[derive(Default, Debug, Clone, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C, packed)]
struct Unreachable {
    unused: u8,
    len: u8,
    var: U16<BE>,
}

fn handle_echo_req(mut req: Packet<ICMP>) -> Packet<ICMP> {
    // ICMP portion of the packet
    let icmp_slice = &mut req.as_buf_mut()[ICMP_PACKET_OFFSET..];

    let echo_payload = Echo::ref_from_prefix(&icmp_slice[ICMP_HDR_SIZE..])
        .expect("the packet is parsed")
        .0;

    debug!(%echo_payload, "handling echo request");

    let rep_icmp_hdr = ICMPHdr {
        msg_type: TYPE_ECHO_REPLY,
        code: 0,
        checksum: 0.into(),
    };

    // copy empty hdr
    icmp_slice[..ICMP_HDR_SIZE].copy_from_slice(rep_icmp_hdr.as_bytes());

    // calculate checksum and write it back
    let checksum = calc_checksum_be(icmp_slice);
    icmp_slice[2..4].copy_from_slice(&checksum.to_be_bytes());

    debug_assert_eq!(0, calc_checksum_be(icmp_slice));

    req
}
