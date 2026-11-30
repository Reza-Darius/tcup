use std::fmt::Display;
use std::net::Ipv4Addr;

use super::mac::*;
use crate::eth::error::EthErr;
use crate::ip::IP_ADDR_LEN;
use crate::utils::packet::*;
use bytes::BufMut;
use tracing::{Level, span, trace};
use zerocopy::{BE, FromBytes, Immutable, IntoBytes, KnownLayout, U16, Unaligned};

use crate::eth::{ETH_HDR_SIZE, ETH_PAY_MIN_SIZE};

const ARP_PACKET_SIZE: usize = std::mem::size_of::<ArpMsg>();

/// enum to track ARP changes in case we need to deal with waiting IP packets
#[derive(Debug)]
pub enum ARPServiceResult {
    Reply(Packet<ETH>),
    Updated(Ipv4Addr),
}

impl Packet<ARP> {
    pub(super) fn parse(eth: Packet<ETH>) -> Result<Self, EthErr> {
        let data = eth.into_buf();
        let _arp = ArpMsg::ref_from_prefix(&data[ETH_HDR_SIZE..])
            .map_err(|_| EthErr::ParseError("arp parse error"))?
            .0;

        // we validate fields during arp

        Ok(data.into())
    }

    pub fn hdr(&self) -> ArpMsg {
        ArpMsg::read_from_prefix(&self.as_buf()[ETH_HDR_SIZE..])
            .expect("the packet is validated already")
            .0
    }

    pub(super) fn set_hdr(&mut self, hdr: ArpMsg) {
        hdr.write_to_prefix(&mut self.as_buf_mut()[ETH_HDR_SIZE..])
            .expect("the packet is validated already")
    }

    /// allocates a new arp message
    pub(super) fn new(packet: ArpMsg) -> Self {
        const PADDING: usize = ETH_PAY_MIN_SIZE - ARP_PACKET_SIZE;
        // we include padding to get to the required minimum ethernet size
        const SIZE: usize = ETH_HDR_SIZE + ARP_PACKET_SIZE + PADDING;

        let mut v = Vec::with_capacity(SIZE);

        v.put_slice(&[0; ETH_HDR_SIZE]);
        v.put_slice(packet.as_bytes());
        v.resize(SIZE, 0);

        v.into()
    }

    pub fn new_request(smac: Mac, sip: Ipv4Addr, target_ip: Ipv4Addr) -> Packet<ETH> {
        let arp = ArpMsg {
            hwtype: libc::ARPHRD_ETHER.into(),
            prot_type: (libc::ETH_P_IP as u16).into(),
            hwsize: MAC_ADDR_LEN as u8,
            prosize: IP_ADDR_LEN,
            opcode: libc::ARPOP_REQUEST.into(),
            smac: smac.octets(),
            sip: sip.octets(),
            dmac: [0; _],
            dip: target_ip.octets(),
        };

        Packet::<ETH>::new(Mac::BROADCAST, smac, Packet::<ARP>::new(arp).into())
    }

    /// runs the incoming ARP packet reception algorithm according to RFC 826, returning a packet in case we
    /// should send a reply
    pub fn service(mut self, host: &mut impl ARPTable) -> Option<ARPServiceResult> {
        let mut arp_packet = self.hdr();

        let sender_mac = Mac::from_octets(arp_packet.smac);
        let sender_ip = Ipv4Addr::from_octets(arp_packet.sip);
        let target_ip = Ipv4Addr::from_octets(arp_packet.dip);
        let mut merge_flag = false;
        let (host_mac, host_ip) = host.addr();
        let mut updated = false;

        let _span = span!(Level::TRACE, "ARP", smac = %sender_mac, sip = %sender_ip, target_ip = %target_ip).entered();

        // NOTE: zerocopy's big endian types are overloaded to convert to native endian before
        // comparing

        if arp_packet.hwtype != libc::ARPHRD_ETHER {
            trace!("unsupported hw protocol, done");
            return None;
        }

        if arp_packet.prot_type != libc::ETH_P_IP as u16 {
            trace!("unsupported network protocol, done");
            return None;
        }

        // do we have an entry for the sender ip address?
        //      if yes, update ip address with sender mac
        //          set merge_flag = true
        if host.update_if_present(sender_mac, sender_ip) {
            merge_flag = true;
            updated = true;
            trace!("updated store entry entry");
        }

        // am i the target of the ip address?
        if target_ip != host_ip {
            trace!("we are not targeted, done");
            return if updated {
                Some(ARPServiceResult::Updated(sender_ip))
            } else {
                None
            };
        }

        // if merge_flag = false add sender ip address with sender mac to table
        if !merge_flag {
            host.insert(sender_mac, sender_ip);
            updated = true;
            trace!("inserted entry");
        }

        if arp_packet.opcode == libc::ARPOP_REPLY {
            trace!("ARP packet is a reply, done");
            return if updated {
                Some(ARPServiceResult::Updated(sender_ip))
            } else {
                None
            };
        }

        // if opcode == request
        //     put my prot address and hw addres in the sender fields
        //     set opcode to reply
        //             send the packet away
        if arp_packet.opcode == libc::ARPOP_REQUEST {
            arp_packet.smac = host_mac.octets();
            arp_packet.sip = host_ip.octets();

            arp_packet.dmac = sender_mac.octets();
            arp_packet.dip = sender_ip.octets();

            arp_packet.opcode = libc::ARPOP_REPLY.into();

            self.set_hdr(arp_packet);

            trace!("generated ARP reply");
            return Some(ARPServiceResult::Reply(Packet::<ETH>::new(
                sender_mac,
                host_mac,
                self.into(),
            )));
        }
        None
    }
}

#[derive(Default, Debug, Clone, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
pub struct ArpMsg {
    // Header
    pub hwtype: U16<BE>,    // (ar$hrd) Hardware address space
    pub prot_type: U16<BE>, // (ar$pro) Protocol address space (EtherType field)
    pub hwsize: u8,         // (ar$hln) byte length of each hardware address
    pub prosize: u8,        // (ar$pln) byte length of each protocol address
    pub opcode: U16<BE>,    // (ar$op)  opcode (ares_op$REQUEST | ares_op$REPLY)

    // Payload
    pub smac: [u8; MAC_ADDR_LEN], // (ar$sha) Hardware address of sender
    pub sip: [u8; IP_ADDR_LEN as usize], // (ar$spa) Protocol address of sender
    pub dmac: [u8; MAC_ADDR_LEN], // (ar$tha) Hardware address of target (if known)
    pub dip: [u8; IP_ADDR_LEN as usize], // (ar$tpa) Protocol address of target
}

/// interface for an ARP store keyed by ip address
pub trait ARPTable {
    /// if and only if smac and sip are in the store, update it the entry and return true
    fn update_if_present(&mut self, smac: Mac, sip: Ipv4Addr) -> bool;

    /// insert smac and sip as a new entry
    fn insert(&mut self, smac: Mac, sip: Ipv4Addr);

    /// fetch the interface's link and network address
    fn addr(&self) -> (Mac, Ipv4Addr);
}

impl Display for ArpMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hw_type = match self.hwtype.get() {
            libc::ARPHRD_ETHER => "ethernet",
            _ => return Err(std::fmt::Error),
        };

        let protocol = match self.prot_type.get() as i32 {
            libc::ETH_P_IP => "IPV4",
            libc::ETH_P_IPV6 => "IPV6",
            _ => return Err(std::fmt::Error),
        };

        let op = match self.opcode.get() {
            libc::ARPOP_REPLY => "Reply",
            libc::ARPOP_REQUEST => "Request",
            _ => unreachable!(),
        };

        let src_mac = Mac::from_octets(self.smac);
        let dst_mac = Mac::from_octets(self.dmac);
        let src_ip = Ipv4Addr::from_octets(self.sip);
        let dst_ip = Ipv4Addr::from_octets(self.dip);

        writeln!(
            f,
            "hw type: {hw_type}, prot: {protocol}, opcode: {op}, src_mac: {src_mac}, src_ip: {src_ip}, dst_mac {dst_mac}, dst_ip {dst_ip}"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const HOST_MAC: Mac = Mac::new(0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA);
    const HOST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    const SENDER_MAC: Mac = Mac::new(0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB);
    const SENDER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    const OTHER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 99);

    fn base_request(target_ip: Ipv4Addr) -> ArpMsg {
        ArpMsg {
            hwtype: libc::ARPHRD_ETHER.into(),
            prot_type: (libc::ETH_P_IP as u16).into(),
            hwsize: MAC_ADDR_LEN as u8,
            prosize: IP_ADDR_LEN,
            opcode: libc::ARPOP_REQUEST.into(),
            smac: SENDER_MAC.octets(),
            sip: SENDER_IP.octets(),
            dmac: [0; MAC_ADDR_LEN],
            dip: target_ip.octets(),
        }
    }

    fn base_reply(target_ip: Ipv4Addr) -> ArpMsg {
        let mut msg = base_request(target_ip);
        msg.opcode = libc::ARPOP_REPLY.into();
        msg.dmac = HOST_MAC.octets();
        msg
    }

    // UNREAL SLOP INCOMING IM SO SORRY TO ANYONE READING THIS

    /// Records calls so tests can assert on merge vs. insert behavior,
    /// independent of what's actually stored.
    #[derive(Default)]
    struct MockStore {
        known: Vec<(Mac, Ipv4Addr)>,
        update_calls: RefCell<Vec<(Mac, Ipv4Addr)>>,
        insert_calls: RefCell<Vec<(Mac, Ipv4Addr)>>,
    }

    impl MockStore {
        fn with_known(mac: Mac, ip: Ipv4Addr) -> Self {
            Self {
                known: vec![(mac, ip)],
                ..Default::default()
            }
        }
    }

    impl ARPTable for MockStore {
        fn update_if_present(&mut self, smac: Mac, sip: Ipv4Addr) -> bool {
            self.update_calls.borrow_mut().push((smac, sip));
            self.known.iter().any(|(_, ip)| *ip == sip)
        }

        fn insert(&mut self, smac: Mac, sip: Ipv4Addr) {
            self.insert_calls.borrow_mut().push((smac, sip));
        }

        fn addr(&self) -> (Mac, Ipv4Addr) {
            (HOST_MAC, HOST_IP)
        }
    }

    #[test]
    fn request_directed_at_host_generates_reply() {
        let packet = Packet::<ARP>::new(base_request(HOST_IP));
        let mut store = MockStore::default();

        let reply_eth = match packet.service(&mut store).expect("expected a reply packet") {
            ARPServiceResult::Updated(_) => panic!(),
            ARPServiceResult::Reply(frame) => frame,
        };

        let reply_arp =
            Packet::<ARP>::parse(reply_eth).expect("reply should be a valid parseable ARP packet");
        let hdr = reply_arp.hdr();

        assert_eq!(hdr.opcode.get(), libc::ARPOP_REPLY);
        assert_eq!(Mac::from_octets(hdr.smac).octets(), HOST_MAC.octets());
        assert_eq!(Ipv4Addr::from_octets(hdr.sip), HOST_IP);
        assert_eq!(Mac::from_octets(hdr.dmac).octets(), SENDER_MAC.octets());
        assert_eq!(Ipv4Addr::from_octets(hdr.dip), SENDER_IP);
    }

    #[test]
    fn request_not_directed_at_host_returns_none() {
        let packet = Packet::<ARP>::new(base_request(OTHER_IP));
        let mut store = MockStore::default();

        let result = packet.service(&mut store);
        assert!(result.is_none());
    }

    #[test]
    fn reply_directed_at_host_updates_table_and_sends_nothing() {
        let packet = Packet::<ARP>::new(base_reply(HOST_IP));
        let mut store = MockStore::default();

        let result = packet.service(&mut store);
        assert!(!matches!(result, Some(ARPServiceResult::Reply(_))));
        assert_eq!(store.insert_calls.borrow().len(), 1);
    }

    #[test]
    fn unsupported_hwtype_is_ignored() {
        let mut msg = base_request(HOST_IP);
        msg.hwtype = 0xFFFF.into();
        let packet = Packet::<ARP>::new(msg);
        let mut store = MockStore::default();

        assert!(packet.service(&mut store).is_none());
        assert!(store.update_calls.borrow().is_empty());
        assert!(store.insert_calls.borrow().is_empty());
    }

    #[test]
    fn unsupported_protocol_type_is_ignored() {
        let mut msg = base_request(HOST_IP);
        msg.prot_type = (libc::ETH_P_IPV6 as u16).into();
        let packet = Packet::<ARP>::new(msg);
        let mut store = MockStore::default();

        assert!(packet.service(&mut store).is_none());
        assert!(store.update_calls.borrow().is_empty());
        assert!(store.insert_calls.borrow().is_empty());
    }

    #[test_log::test]
    fn existing_sender_is_updated_not_inserted() {
        let packet = Packet::<ARP>::new(base_request(HOST_IP));
        let mut store = MockStore::with_known(SENDER_MAC, SENDER_IP);

        let _ = packet.service(&mut store);

        assert_eq!(store.update_calls.borrow().len(), 1);
        assert!(store.insert_calls.borrow().is_empty());
    }

    #[test]
    fn new_sender_is_inserted_after_failed_update() {
        let packet = Packet::<ARP>::new(base_request(HOST_IP));
        let mut store = MockStore::default();

        let _ = packet.service(&mut store);

        assert_eq!(store.update_calls.borrow().len(), 1);
        assert_eq!(store.insert_calls.borrow().len(), 1);
        assert_eq!(store.insert_calls.borrow()[0], (SENDER_MAC, SENDER_IP));
    }

    #[test]
    fn new_arp_message_round_trips_through_parse() {
        let original = base_request(HOST_IP);
        let packet = Packet::<ARP>::new(original.clone());

        // Wrap the raw ARP packet bytes in a minimal Eth frame's worth of
        // padding so Packet::<Arp>::parse can strip ETH_HDR_SIZE back off.
        // Packet::<Arp>::new already prepends ETH_HDR_SIZE zero bytes and
        // pads to ETH_PAY_MIN_SIZE, so `hdr()` should recover the same
        // fields we put in.
        let hdr = packet.hdr();

        assert_eq!(hdr.opcode.get(), original.opcode.get());
        assert_eq!(hdr.smac, original.smac);
        assert_eq!(hdr.sip, original.sip);
        assert_eq!(hdr.dmac, original.dmac);
        assert_eq!(hdr.dip, original.dip);
    }

    #[test]
    fn new_request_builds_broadcast_ethernet_request() {
        let smac = SENDER_MAC;
        let sip = SENDER_IP;
        let target = HOST_IP;

        let eth = Packet::<ARP>::new_request(smac, sip, target);
        let arp = Packet::<ARP>::parse(eth).expect("should parse back out");
        let hdr = arp.hdr();

        assert_eq!(hdr.opcode.get(), libc::ARPOP_REQUEST);
        assert_eq!(Mac::from_octets(hdr.smac).octets(), smac.octets());
        assert_eq!(Ipv4Addr::from_octets(hdr.sip), sip);
        assert_eq!(Ipv4Addr::from_octets(hdr.dip), target);
    }

    #[test]
    fn display_formats_known_fields() {
        let hdr = base_request(HOST_IP);
        let s = format!("{hdr}");
        assert!(s.contains("Request"));
        assert!(s.contains("IPV4"));
        assert!(s.contains("ethernet"));
    }
}
