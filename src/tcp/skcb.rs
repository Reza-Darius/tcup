use std::debug_assert_matches;
use std::net::SocketAddrV4;
use std::ops::{Deref, DerefMut};
use std::time::Instant;

use tokio::sync::mpsc::Receiver;
use tokio::sync::oneshot;
use tracing::{debug, error, instrument, trace, warn};

use crate::server::services::arp_svc::ARPServiceHandle;
use crate::tcp::TCPError::{ChannelError, SKCBError};
use crate::tcp::TCPState::{Closing, LastAck};
use crate::tcp::buffer::{RecvBuf, SendBuf};
use crate::tcp::error::TCPError::{self};
use crate::tcp::handler::handle_seg;
use crate::tcp::tcp_packet::{TCP_HDR_MINSIZE, TCP_HDR_OFFSET, TCP_SEG_MAX_SIZE, TCPPayload};
use crate::tcp::timer::{CONNECTION_LIFETIME_LIMIT, MSL, TCPTimerCBHandle, TimerKind};
use crate::tcp::{
    opts::TCPOpts,
    rto::RTO,
    seq::*,
    socket::*,
    tcp_packet::{TCPFlags, TCPHdr},
};
use crate::utils::packet::{Packet, TCP};

pub const SND_RCV_BUF_SIZE: u16 = 10000;
const DEFAULT_MSS: u16 = 536;
const SYN_RETRY_LIMIT: u8 = 6;
const MSS_SND_MIN: u16 = 48;

/// the initial multiplier for the slow-start congestion control algorithm
pub const INITIAL_CWND_FACTOR: u8 = 10;

type Result<T> = std::result::Result<T, TCPError>;

// this is just a wrapper, see below for the real meat and potatoes
pub struct SKCB {
    inner: Box<SKCBInner>,
}

impl Deref for SKCB {
    type Target = SKCBInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for SKCB {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

pub struct SKCBInner {
    /// local address
    pub l_addr: SocketAddrV4,
    /// remote address for a connection, which is absent in the LISTEN state
    pub r_addr: Option<SocketAddrV4>,

    pub status: TCPState,
    pub tcb: TCB,
    pub open: Open,

    /// communication channel for receiving TCP data and user calls
    pub in_chan: Receiver<SKCBMessage>,
    /// sender for giving out IP packets to be handled by lower layer
    pub out_chan: ARPServiceHandle,

    /// buffer for outgoing data
    pub snd_buf: SendBuf,
    /// buffer for incoming data
    pub rcv_buf: RecvBuf,

    /// pending RECEIVE user request
    pub pending_rcv: Option<oneshot::Sender<Result<Vec<u8>>>>,
    /// pending connect user request
    pub pending_connect: Option<(oneshot::Sender<Result<SocketUserHandle>>, SocketUserHandle)>,

    pub timer_chan: TCPTimerCBHandle,
}

#[derive(Debug)]
pub enum Open {
    Passive,
    Active,
}

/// transmission control block
#[derive(Debug)]
pub struct TCB {
    /// unacknowledged data in flight
    pub snd_una: u32,
    /// data that could be sent, usually the seq in the reply
    pub snd_nxt: u32,
    /// sender advertised window size, usable bytes are calculated by: UNA + window size
    pub snd_wnd: u16,
    /// segment sequence number used for last window update
    pub snd_wl1: u32,
    /// segment acknowledgment number used for last window update
    pub snd_wl2: u32,
    /// sender maximum segment size
    pub snd_mss: u16,

    /// congestion window
    pub cwnd: u32,
    /// slow start threshhold
    pub ssthresh: u32,
    /// the SEQ of the last retransmission
    pub last_rt_seq: u32,
    /// counts duplicate acks through dup_ack(), when the counter reaches 3 we execute the fast_recovery() routine
    pub dup_ack_cnt: u8,

    /// next byte to receive, incrementing this is equivalent to ACKing data in the response
    pub rcv_nxt: u32,
    /// receiver advertised window size
    pub rcv_wnd: u16,

    /// initial send sequence number
    pub iss: u32,
    /// initial receive sequence number
    pub irs: u32,

    /// sequence number of the current segment
    pub seg_seq: u32,
    /// acknowledgment number of the current segment
    pub seg_ack: u32,
    /// len of the payload of the current segment
    pub seg_len: u32,
    /// advertised window of the current segment
    pub seg_wnd: u16,
    pub seg_hdr: TCPHdr,

    pub rcv_opts: TCPOpts,

    /// remembers the last segment to take measurements against
    pub rtt_probe: Option<LastSentSegment>,
    pub rto: RTO,
    pub rto_set: bool,

    pub syn_retries: u8,
    /// this timestamp is recorded whenever SND_UNA is advanced to see whether the connection timed
    /// out
    pub last_received_ack: Option<Instant>,

    pub shutdown_init: bool,
}

impl Default for TCB {
    fn default() -> Self {
        Self {
            snd_una: Default::default(),
            snd_nxt: Default::default(),
            snd_wnd: Default::default(),
            snd_wl1: Default::default(),
            snd_wl2: Default::default(),
            snd_mss: DEFAULT_MSS,
            cwnd: DEFAULT_MSS as u32 * INITIAL_CWND_FACTOR as u32,
            ssthresh: u16::MAX as u32,
            last_rt_seq: Default::default(),
            dup_ack_cnt: Default::default(),
            rcv_nxt: Default::default(),
            rcv_wnd: SND_RCV_BUF_SIZE,
            iss: Default::default(),
            irs: Default::default(),
            seg_seq: Default::default(),
            seg_ack: Default::default(),
            seg_len: Default::default(),
            seg_wnd: Default::default(),
            seg_hdr: TCPHdr::default(),
            rcv_opts: Default::default(),
            rtt_probe: Default::default(),
            rto: Default::default(),
            rto_set: Default::default(),
            syn_retries: Default::default(),
            last_received_ack: Default::default(),
            shutdown_init: Default::default(),
        }
    }
}

/// an RTT probe, which according to Karn's algorithm needs to distinguish between retransmissions
/// such that a measurement isnt ambiguous
#[derive(Debug, Clone, Copy)]
pub enum LastSentSegment {
    Segment { seq_start: u32, sent: Instant },
    Retransmission,
}

// https://datatracker.ietf.org/doc/html/rfc9293#name-state-machine-overview
#[derive(Debug, Clone, Copy, Default)]
pub enum TCPState {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    Listen,
    TimeWait,

    #[default]
    Closed,
}

impl SKCB {
    pub(super) fn new(
        rx: Receiver<SKCBMessage>,
        tx: ARPServiceHandle,
        local_addr: SocketAddrV4,
        timer_tx: TCPTimerCBHandle,
    ) -> Self {
        SKCB {
            inner: Box::new(SKCBInner {
                tcb: TCB::default(),
                open: Open::Passive,

                in_chan: rx,
                out_chan: tx,

                snd_buf: SendBuf::new(SND_RCV_BUF_SIZE as usize),
                rcv_buf: RecvBuf::new(SND_RCV_BUF_SIZE as usize),
                status: TCPState::Closed,

                l_addr: local_addr,
                r_addr: None,

                pending_rcv: None,
                pending_connect: None,
                timer_chan: timer_tx,
            }),
        }
    }

    /// event loop listening for user calls, data segments and timers
    pub async fn run(mut self) -> Result<()> {
        loop {
            self.check_connection_request();

            if matches!(self.status, TCPState::Closed) {
                break;
            }
            trace!("waiting for event...");

            // this select is biased as to not cause a race between an incoming packet
            // changing a packet then reacting to a fired timer
            tokio::select! {biased;
                timer = self.inner.timer_chan.recv() => {
                    trace!("timer fired");

                    if let Err(e) = self.handle_timer(timer).await {
                        error!(%e);
                    };
                }
                res = self.inner.in_chan.recv() => {
                    let Some(msg) = res else {
                        self.init_close().await?;
                        break;
                    };
                    if let Err(e) = self.handle_user_call(msg).await {
                        error!(%e);
                    };
                }
            }
        }

        self.service_rcv_request();
        self.timer_chan.remove_socket().await;
        debug!("closing socket");
        Ok(())
    }

    #[instrument(name = "TCP", skip_all, fields(state = ?self.status, timer))]
    async fn handle_timer(&mut self, timer: TimerKind) -> Result<()> {
        match timer {
            TimerKind::RTO => {
                trace!("RTO fired");

                // TODO: this is probably no ideal
                if matches!(self.status, TCPState::SynSent | TCPState::SynReceived)
                    && self.tcb.syn_retries > SYN_RETRY_LIMIT
                {
                    warn!("SYN retry limit reached");
                    self.change_state(TCPState::Closed);
                }

                if let Some(last) = self.tcb.last_received_ack
                    && last.elapsed() >= CONNECTION_LIFETIME_LIMIT
                {
                    warn!("connection timed out");
                    self.change_state(TCPState::Closed);
                    return Ok(());
                }

                // TODO: make sure this works with pipelining:
                // we have to remember the first seq of a series of retransmissted packets

                // enter slow start congestion window
                // if we retransmit a segment for the first time we update ssthresh
                if self.tcb.last_rt_seq != self.tcb.snd_una {
                    let flight_size = self.tcb.snd_nxt.wrapping_sub(self.tcb.snd_una);
                    self.tcb.ssthresh = u32::max(flight_size / 2, self.tcb.snd_mss as u32 * 2);
                }
                self.tcb.cwnd = self.tcb.snd_mss as u32;
                self.tcb.last_rt_seq = self.tcb.snd_una;
                self.tcb.dup_ack_cnt = 0;

                self.retransmit().await?;
                self.tcb.rto.backoff();
                self.start_rto().await;
            }
            TimerKind::TimeWait | TimerKind::FinWait => {
                self.change_state(TCPState::Closed);
            }
        }
        Ok(())
    }

    #[instrument(name = "TCP", skip_all, fields(state = ?self.status, call = %message))]
    async fn handle_user_call(&mut self, message: SKCBMessage) -> Result<()> {
        trace!("message recieved");

        match message {
            SKCBMessage::Close => {
                self.init_close().await?;
            }
            SKCBMessage::Segment(packet) => {
                if let Some(remote_addr) = self.r_addr
                    && remote_addr != packet.s_addr()
                // is this segment for us?
                {
                    trace!(packet_addr = %packet.s_addr(), ?self.r_addr, "addr mismatch, dropping segment");
                    return Ok(());
                }

                self.update_tcb(&packet);
                handle_seg(self, packet).await?;
            }
            SKCBMessage::Receive { resp } => {
                if self.tcb.shutdown_init {
                    resp.send(Err(TCPError::SocketError("connection closing".to_string())))
                        .map_err(|_| ChannelError)?;
                    return Ok(());
                };

                if !self.is_synchronized() {
                    self.pending_rcv = Some(resp);
                    return Ok(());
                }

                if let Some(data) = self.rcv_buf.pop_first() {
                    resp.send(Ok(data)).map_err(|_| ChannelError)?;
                    self.tcb.rcv_wnd = self.rcv_buf.available_cap();
                } else {
                    self.pending_rcv = Some(resp);
                    trace!("cant service receive request, queueing it")
                }
            }
            SKCBMessage::Send { data, resp } => {
                if self.tcb.shutdown_init {
                    resp.send(Err(TCPError::SocketError("connection closing".to_string())))
                        .map_err(|_| ChannelError)?;
                    return Ok(());
                };

                if data.is_empty() {
                    resp.send(Err(TCPError::SocketError(
                        "send call error: empty data buffer".to_string(),
                    )))
                    .map_err(|_| ChannelError)?;
                    return Ok(());
                };

                let result = match self.status {
                    // queue up data to be sent later
                    TCPState::SynSent | TCPState::SynReceived => {
                        trace!("queueing send request for later");
                        self.snd_buf.insert(data)
                    }

                    // send some data if we can
                    TCPState::Established | TCPState::CloseWait => {
                        self.snd_buf.insert(data)?;
                        self.try_send_data().await.map(|_| {})
                    }

                    _ => Err(TCPError::SocketError(
                        "cant send data: connection closing".into(),
                    )),
                };

                resp.send(result).map_err(|_| ChannelError)?;
            }
            SKCBMessage::Status(sender) => {
                sender.send(self.status).map_err(|_| ChannelError)?;
            }
        };

        Ok(())
    }

    // respond to outstanding connect request
    fn check_connection_request(&mut self) {
        if matches!(self.open, Open::Active)
            && matches!(self.status, TCPState::Established)
            && let Some((req, handle)) = self.pending_connect.take()
        {
            match req.send(Ok(handle)) {
                Ok(_) => trace!("answered outstanding connection request"),
                Err(_) => {
                    error!("couldnt deliver handle to connection request");
                    self.change_state(TCPState::Closed);
                }
            }
        }
    }
    /// get a header based on current TCB values
    #[inline(always)]
    fn hdr_template(&self) -> TCPHdr {
        TCPHdr {
            sport: self.l_addr.port().into(),
            dport: self.r_addr.unwrap().port().into(),
            seq: self.tcb.snd_nxt.into(),
            ack: self.tcb.rcv_nxt.into(),
            flags: TCPFlags::default(),
            win_size: self.rcv_buf.available_cap().into(),
            ..Default::default()
        }
    }

    pub fn con(&self) -> TCPCon {
        TCPCon {
            local_ip: *self.l_addr.ip(),
            local_port: self.l_addr.port(),
            remote_ip: *self.r_addr.unwrap().ip(),
            remote_port: self.r_addr.unwrap().port(),
        }
    }

    pub(super) fn is_synchronized(&self) -> bool {
        !matches!(
            self.status,
            TCPState::Listen | TCPState::SynSent | TCPState::Closed
        )
    }

    /// calculates the effective MSS for sending data
    ///
    /// https://www.rfc-editor.org/rfc/rfc9293.html#name-maximum-segment-size-option
    fn eff_mss(&self, opt_len: u16) -> u16 {
        // this cant underflow because we impose a minimum MSS of 48 bytes (from linux kernel)

        u16::min(self.tcb.snd_mss, TCP_SEG_MAX_SIZE as u16) - opt_len
    }

    /// retrieves new data from the send buffer
    ///
    /// returns None if the send buffer is empty or the maximum possible data is in flight
    fn new_seg(&mut self, opt_len: u16) -> Option<TCPPayload> {
        if !matches!(self.status, TCPState::Established | TCPState::CloseWait) {
            return None;
        }

        // -- calculate the usable window

        let mss = self.eff_mss(opt_len);

        // SND_NXT - SND_UNA
        let in_flight = self.tcb.snd_nxt.wrapping_sub(self.tcb.snd_una);

        // MIN(CWND, SND_WND) - in_flight
        let mut usable_wnd = self
            .tcb
            .cwnd
            .min(self.tcb.snd_wnd as u32)
            .saturating_sub(in_flight);

        usable_wnd = usable_wnd.min(mss as u32); // floor to MSS

        if usable_wnd == 0 {
            return None;
        }

        let data = self.snd_buf.get(in_flight, usable_wnd)?;
        let packet_offset = TCP_HDR_OFFSET + TCP_HDR_MINSIZE + opt_len as usize;

        Some(TCPPayload::from_slice(data, packet_offset))
    }

    /// retrieves an at most MSS sized payload of the oldest unacknowledged data from the send buffer
    fn old_seg(&mut self, opt_len: u16, req_len: u32) -> Option<TCPPayload> {
        let mss = self.eff_mss(opt_len);
        let data = self.snd_buf.get(0, req_len.min(mss as u32))?;
        let packet_offset = TCP_HDR_OFFSET + TCP_HDR_MINSIZE + opt_len as usize;

        Some(TCPPayload::from_slice(data, packet_offset))
    }

    /// updates the control block with a new segment
    fn update_tcb(&mut self, seg: &Packet<TCP>) {
        let ip_hdr = seg.ip_hdr();
        let tcp_hdr = *seg.hdr();

        let tcb = &mut self.inner.tcb;
        tcb.seg_seq = tcp_hdr.seq.get();
        tcb.seg_ack = tcp_hdr.ack.get();
        tcb.seg_wnd = tcp_hdr.win_size.get();
        tcb.seg_len = ip_hdr.tot_len() as u32 - ip_hdr.len() as u32 - tcp_hdr.len() as u32;
        tcb.seg_hdr = tcp_hdr;

        if tcp_hdr.is_syn() || tcp_hdr.is_fin() {
            tcb.seg_len += 1;
        }
    }

    /// checks for duplicate ACK and increments the counter, returns true if it is a duplicate
    pub fn dup_ack(&mut self) -> bool {
        //     DUPLICATE ACKNOWLEDGMENT: An acknowledgment is considered a
        // "duplicate" in the following algorithms when (a) the receiver of
        // the ACK has outstanding data, (b) the incoming acknowledgment
        // carries no data, (c) the SYN and FIN bits are both off, (d) the
        // acknowledgment number is equal to the greatest acknowledgment
        // received on the given connection (TCP.UNA from [RFC793]) and (e)
        // the advertised window in the incoming acknowledgment equals the
        // advertised window in the last incoming acknowledgment.

        let hdr = self.tcb.seg_hdr;
        let tcb = &mut self.inner.tcb;
        let outstanding_data = seq_gt(tcb.snd_nxt, tcb.snd_una);

        if tcb.snd_una == tcb.seg_ack // R.I.P. branch predictor
            && outstanding_data
            && !hdr.is_syn()
            && !hdr.is_fin()
            && tcb.seg_len == 0
            && tcb.seg_wnd == tcb.snd_wnd
        {
            trace!("dup ACK detected");
            tcb.dup_ack_cnt = tcb.dup_ack_cnt.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// starts the RTO timer
    pub(super) async fn start_rto(&mut self) {
        self.tcb.rto_set = true;
        let deadline = self.tcb.rto.deadline();

        trace!(rto = ?self.tcb.rto.rto(), "setting RTO");
        self.timer_chan.set_timer(TimerKind::RTO, deadline).await;
    }

    /// updates the RTO with a RTT measruement, must only be called for a non retransmission
    pub(super) fn update_rto(&mut self, sent: Instant) {
        self.tcb.rto.update(sent, Instant::now());
        trace!(rto = ?self.tcb.rto.rto(), "updated RTO");
    }

    /// disables the RTO timer
    pub(super) async fn stop_rto(&mut self) {
        trace!(rto = ?self.tcb.rto.rto(), "stopping RTO");
        self.tcb.rto_set = false;
        self.timer_chan.remove_timer(TimerKind::RTO).await;
    }

    pub(super) async fn start_time_wait(&mut self) {
        let deadline = Instant::now() + MSL;
        self.timer_chan
            .set_timer(TimerKind::TimeWait, deadline)
            .await;
    }

    pub(super) fn try_take_rtt_sample(&mut self) {
        // if we got an ack for outgoing data that wasnt a retransmission we can take a RTT
        // measurment
        if let Some(LastSentSegment::Segment { seq_start, sent }) = self.tcb.rtt_probe
            && seq_gt(self.tcb.seg_ack, seq_start)
        {
            self.update_rto(sent);

            // don't sample this transmission again.
            self.tcb.rtt_probe = None;
        }
    }

    /// checks to see if we need to do a fast retransmit, if so returns the amount of bytes sent
    ///
    /// call this routine only if we dont advance the window
    pub async fn fast_recovery(&mut self) -> Option<u32> {
        if !self.dup_ack() {
            return None;
        }

        if self.tcb.dup_ack_cnt > 3 {
            // inflate window when in fast recovery
            self.tcb.cwnd += self.tcb.snd_mss as u32;
            return None;
        }

        if self.tcb.dup_ack_cnt < 3 {
            return None;
        }

        // --- retransmit missing segment

        let bytes_to_send = self.tcb.snd_nxt.wrapping_sub(self.tcb.snd_una);
        let pay = self.old_seg(0, bytes_to_send)?;
        let pay_len = pay.len() as u32;

        let con = self.con();

        let mut hdr = self.hdr_template();
        hdr.seq = self.tcb.seg_ack.into();
        hdr.set_ack();

        let packet = Packet::<TCP>::new(
            con.local_ip,
            con.remote_ip,
            hdr,
            TCPOpts::default(),
            Some(pay),
        );
        self.out_chan.send(packet.into()).await;

        // --- adjust congestion paramter

        // set sstresh = MIN(CWND / 2, MSS * 2)
        let flight_size = self.tcb.snd_nxt.wrapping_sub(self.tcb.snd_una);
        self.tcb.ssthresh = u32::max(flight_size / 2, self.tcb.snd_mss as u32 * 2);
        // fast recovery: cwnd = ssthresh + MSS * 3
        self.tcb.cwnd = self.tcb.ssthresh + self.tcb.snd_mss as u32 * 3;

        // set the RTT probe to retransmission
        self.inner.tcb.rtt_probe = Some(LastSentSegment::Retransmission);

        Some(pay_len)
    }

    pub fn set_mss(&mut self, seg: &Packet<TCP>) {
        // If an MSS Option is not received at connection setup, TCP implementations MUST assume a default send MSS of 536 (576 - 40) for IPv4 or 1220 (1280 - 60) for IPv6 (MUST-15).
        if let Some(mss) = seg.options().and_then(|opts| opts.mss) {
            self.tcb.snd_mss = mss.max(MSS_SND_MIN);
        }
        self.tcb.cwnd = ((INITIAL_CWND_FACTOR as u16).saturating_mul(self.tcb.snd_mss)) as u32;
    }

    /// only call this routine when new data gets ACKd
    #[inline(always)]
    pub fn adjust_cwnd(&mut self, acked: u32) {
        if self.tcb.dup_ack_cnt >= 3 {
            trace!("deflating CWND");

            self.tcb.cwnd = self.tcb.ssthresh;
            self.tcb.dup_ack_cnt = 0;
            return;
        }

        self.tcb.dup_ack_cnt = 0; // since we advanced the window, we reset the dup ack counter

        if self.tcb.cwnd <= self.tcb.ssthresh {
            self.tcb.cwnd += u32::min(acked, self.tcb.snd_mss as u32); // slow start
        } else {
            let mss = self.tcb.snd_mss as u32;
            self.tcb.cwnd += (mss * mss) / self.tcb.cwnd; // congestion avoidance
        }
    }

    pub(super) async fn retransmit(&mut self) -> Result<()> {
        let con = self.con();
        let mut hdr = self.hdr_template();
        let mut bytes_to_send = self.tcb.snd_nxt.wrapping_sub(self.tcb.snd_una);

        let seq_start = self.tcb.snd_una;

        match self.status {
            TCPState::SynSent => {
                hdr.set_syn();
                bytes_to_send -= 1;
                self.tcb.syn_retries += 1;
            }
            TCPState::SynReceived => {
                bytes_to_send -= 1;
                hdr.set_syn();
                hdr.set_ack();
            }
            TCPState::FinWait1 | Closing | LastAck => {
                bytes_to_send -= 1;
                hdr.set_fin();
                hdr.set_ack();
            }
            TCPState::Listen | TCPState::Closed => {
                return Err(SKCBError(
                    "retransmit called in LISTEN or CLOSED state".into(),
                ));
            }
            _ => {
                // in synchronized states we always set ACK
                hdr.set_ack();
            }
        }

        let payload = self.old_seg(0, bytes_to_send);
        hdr.seq = seq_start.into();

        debug_assert!({
            if matches!(self.status, TCPState::Established) {
                payload.is_some()
            } else {
                true
            }
        });

        self.inner.tcb.rtt_probe = Some(LastSentSegment::Retransmission);

        let packet = Packet::<TCP>::new(
            con.local_ip,
            con.remote_ip,
            hdr,
            TCPOpts::default(),
            payload,
        );

        debug!(%hdr, "retransmitting packet"); // this prints incomplete information about the header but thats fine
        self.out_chan.send(packet.into()).await;
        Ok(())
    }

    /// sends new data out to the connection
    pub(super) async fn output(
        &mut self,
        hdr: TCPHdr,
        opts: TCPOpts,
        payload: Option<TCPPayload>,
    ) -> Result<()> {
        let con = self.con();

        // prepare a new RTT probe for RTO
        let seq_start = hdr.seq.get();
        let seg_len = payload.as_ref().map(|payload| payload.len()).unwrap_or(0) as u32;
        let seq_end = seq_start.wrapping_add(
            seg_len
                .wrapping_add(hdr.is_syn() as u32)
                .wrapping_add(hdr.is_fin() as u32),
        );

        // we only probe when we advance the sequence number
        if seq_gt(seq_end, seq_start) {
            trace!("new RTT probe");

            // we only set a new probe when we dont have a non-retransmission probe going
            match self.inner.tcb.rtt_probe {
                Some(LastSentSegment::Segment { .. }) => {}
                _ => {
                    self.inner.tcb.rtt_probe = Some(LastSentSegment::Segment {
                        seq_start,
                        sent: Instant::now(),
                    });
                }
            }

            // make sure we dont overrwite an running rto
            if !self.tcb.rto_set {
                self.start_rto().await;
            }
        }

        if hdr.is_syn() {
            self.tcb.syn_retries += 1;
        }

        // advance send window
        self.tcb.snd_nxt = seq_end;

        let packet = Packet::<TCP>::new(con.local_ip, con.remote_ip, hdr, opts, payload);

        debug!(%hdr, seg_len, "sending packet out"); // this prints incomplete information about the header but thats fine
        self.out_chan.send(packet.into()).await;
        Ok(())
    }

    /// sends an ack based on current control block values, possibly with data from the send buffer
    ///
    /// can also serve as challenge ack
    pub(super) async fn send_ack(&mut self) -> Result<()> {
        let mut tcp_hdr = self.hdr_template();
        let payload = self.new_seg(0);

        tcp_hdr.set_ack();
        self.output(tcp_hdr, TCPOpts::default(), payload).await
    }

    /// tries to send an ACK with data from the send buffer, if no data can be send, nothing goes out
    ///
    /// returns 0 if no packet was sent, otherwise the amount of bytes in the payload
    pub(super) async fn try_send_data(&mut self) -> Result<usize> {
        debug_assert_matches!(self.status, TCPState::Established | TCPState::CloseWait);

        let Some(payload) = self.new_seg(0) else {
            return Ok(0);
        };

        let mut tcp_hdr = self.hdr_template();
        tcp_hdr.set_ack();
        let payload_len = payload.len();

        self.output(tcp_hdr, TCPOpts::default(), Some(payload))
            .await?;
        Ok(payload_len)
    }

    pub(super) async fn send_fin(&mut self) -> Result<()> {
        let mut tcp_hdr = self.hdr_template();
        let payload = self.new_seg(0);

        // FIN takes one seq number
        self.tcb.snd_nxt = self.tcb.snd_nxt.wrapping_add(1);

        tcp_hdr.set_fin();
        self.output(tcp_hdr, TCPOpts::default(), payload).await
    }

    pub(super) async fn send_fin_ack(&mut self) -> Result<()> {
        let mut tcp_hdr = self.hdr_template();
        let payload = self.new_seg(0);

        // FIN takes one seq number
        self.tcb.snd_nxt = self.tcb.snd_nxt.wrapping_add(1);

        tcp_hdr.set_fin();
        tcp_hdr.set_ack();

        self.output(tcp_hdr, TCPOpts::default(), payload).await
    }

    pub(super) async fn send_rst(&mut self) -> Result<()> {
        let inner = &self.inner;
        let mut tcp_hdr = self.hdr_template();

        tcp_hdr.set_rst();

        match self.status {
            TCPState::Listen => {
                tcp_hdr.seq = self.tcb.seg_ack.into();
            }
            _ => {
                if self.ack_acceptable() {
                    tcp_hdr.seq = tcp_hdr.ack;
                } else {
                    tcp_hdr.seq = 0.into();
                    tcp_hdr.ack = tcp_hdr.seq.get().wrapping_add(inner.tcb.seg_len).into();
                    tcp_hdr.set_ack();
                }
            }
        }

        self.output(tcp_hdr, TCPOpts::default(), None).await
    }

    /// checks for acceptable ACK
    ///
    /// SND_UNA < SEG_ACK <= SND_NXT
    pub(super) fn ack_acceptable(&self) -> bool {
        let inner = &self.inner;

        seq_lt(inner.tcb.snd_una, inner.tcb.seg_ack)
            && seq_lte(inner.tcb.seg_ack, inner.tcb.snd_nxt)
    }

    /// checks for acceptable segment, i.e a segment that respects our receive window
    pub(super) fn seq_acceptable(&self) -> bool {
        match self.status {
            TCPState::Listen | TCPState::SynSent => {
                panic!("seg check triggered in unacceptable state")
            }
            _ => {}
        };

        // TODO:
        // If the RCV.WND is zero, no segments will be acceptable, but special allowance should be made to accept valid ACKs, URGs, and RSTs.

        let tcb = &self.inner.tcb;

        let seg_seq = tcb.seg_seq;
        let seg_len = tcb.seg_len;
        let rcv_nxt = tcb.rcv_nxt;
        let rcv_wnd = tcb.rcv_wnd as u32;

        // Segment Receive  Test
        // Length  Window
        // ------- -------  -------------------------------------------
        //
        //    0       0     SEG.SEQ = RCV.NXT
        //
        //    0      >0     RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND
        //
        //   >0       0     not acceptable
        //
        //   >0      >0     RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND
        //               or RCV.NXT =< SEG.SEQ+SEG.LEN-1 < RCV.NXT+RCV.WND

        if rcv_wnd == 0 {
            if seg_len > 0 {
                false
            } else {
                seg_seq == rcv_nxt
            }
        } else if seg_len == 0 {
            seq_lte(rcv_nxt, seg_seq) && seq_lt(seg_seq, rcv_nxt + rcv_wnd)
        } else {
            seq_lte(rcv_nxt, seg_seq) && seq_lt(seg_seq, rcv_nxt + rcv_wnd)
                || seq_lte(rcv_nxt, seg_seq + seg_len - 1)
                    && seq_lt(seg_seq + seg_len - 1, rcv_nxt + rcv_wnd)
        }
    }

    #[inline(always)]
    pub(super) fn change_state(&mut self, to: TCPState) {
        #[cfg(debug_assertions)]
        {
            // TODO: check illegal state transitions?
        }

        trace!(from = ?self.status, to = ?to, "changing state");
        self.status = to;
    }

    /// tries to pull bytes out of the rcv buffer if we have a pending request
    pub(super) fn service_rcv_request(&mut self) {
        if self.pending_rcv.is_some() // we dont pop front to not lose the sender
            && let Some(data) = self.rcv_buf.pop_first()
        {
            trace!("servicing queued receive request");

            self.pending_rcv
                .take()
                .expect("we just checked")
                .send(Ok(data))
                .expect("the receiver should block on this call");
            self.tcb.rcv_wnd = self.rcv_buf.available_cap();
        }
    }

    /// initiates the closing routine
    pub(super) async fn init_close(&mut self) -> Result<()> {
        if self.tcb.shutdown_init {
            return Ok(());
        }

        trace!("closing initiated");
        match self.status {
            TCPState::Established => {
                if self.snd_buf.is_empty() {
                    self.send_fin_ack().await?;
                    self.change_state(TCPState::FinWait1);
                } else {
                    self.tcb.shutdown_init = true;
                }
            }
            TCPState::Listen => {
                self.change_state(TCPState::Closed);
            }
            TCPState::SynReceived => {
                if self.snd_buf.is_empty() {
                    self.send_fin().await?;
                    self.change_state(TCPState::FinWait1);
                } else {
                    self.tcb.shutdown_init = true;
                }
            }

            TCPState::FinWait1 | TCPState::FinWait2 => {}
            _ => {}
        }
        Ok(())
    }
}

impl std::fmt::Display for TCB {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "snd_una: {}, snd_nxt: {}, snd_wnd: {}, rcv_nxt: {}, rcv_wnd: {}, iss: {}, irs: {}, seg_seq: {}, seg_ack: {}, seg_len: {}",
            self.snd_una,
            self.snd_nxt,
            self.snd_wnd,
            self.rcv_nxt,
            self.rcv_wnd,
            self.iss,
            self.irs,
            self.seg_seq,
            self.seg_ack,
            self.seg_len,
        )
    }
}
