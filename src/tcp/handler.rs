use std::assert_matches;
use std::net::SocketAddrV4;
use std::time::Instant;

use tracing::trace;

use super::error::TCPError;
use crate::tcp::error::TCPError::HandlerError;
use crate::tcp::seq::*;
use crate::tcp::skcb::{INITIAL_CWND_FACTOR, SND_RCV_BUF_SIZE};
use crate::tcp::tcp_packet::{TCP_HDR_MINSIZE, TCP_SEG_MAX_SIZE, TCPPayload};
use crate::tcp::timer::{FIN_TIMEOUT, TimerKind};
use crate::tcp::{
    opts::TCPOpts,
    skcb::{Open, SKCB, TCPState},
    tcp_packet::{TCPFlags, TCPHdr},
};
use crate::utils::packet::{Packet, TCP};

pub const WND_SIZE: u16 = SND_RCV_BUF_SIZE;
const MSS_SND_MIN: u16 = 48;

type Result<T> = std::result::Result<T, TCPError>;

/// dispatch the correct handler for a segment event
pub async fn seg_handler(skcb: &mut SKCB, seg: Packet<TCP>) -> Result<()> {
    let hdr = seg.hdr();

    // in synchronized states we can handle step 1 (seq check), step 2 (rst check) and step 3 (ack check)
    // right here
    if skcb.is_synchronized() {
        if !skcb.seq_acceptable() {
            if !hdr.is_rst() {
                skcb.send_ack().await?;
            }
            return Ok(());
        }

        if handle_sync_rst(skcb, hdr).await || handle_sync_syn(skcb, hdr).await || !hdr.is_ack() {
            return Ok(());
        };
    }

    match skcb.status {
        TCPState::Listen => listen(skcb, seg).await?,
        TCPState::SynSent => syn_sent(skcb, seg).await?,
        TCPState::SynReceived => syn_received(skcb, seg).await?,
        TCPState::Established => established(skcb, seg).await?,
        TCPState::FinWait1 => finwait1(skcb, seg).await?,
        TCPState::FinWait2 => finwait2(skcb, seg).await?,
        TCPState::CloseWait => close_wait(skcb, seg).await?,
        TCPState::Closing => closing(skcb, seg).await?,
        TCPState::LastAck => last_ack(skcb, seg).await?,
        TCPState::TimeWait => timewait(skcb, seg).await?,
        TCPState::Closed => {}
    };
    Ok(())
}

/// determines whether the segment should be dropped and possible state change
async fn handle_sync_rst(skcb: &mut SKCB, hdr: &TCPHdr) -> bool {
    if !hdr.is_rst() {
        return false;
    }

    if matches!(skcb.status, TCPState::SynReceived) {
        match skcb.open {
            Open::Passive => {
                skcb.change_state(TCPState::Listen);
            }
            Open::Active => {
                skcb.change_state(TCPState::Closed);
            }
        };
    } else {
        skcb.change_state(TCPState::Closed);
    }
    trace!("dropping packet: rst");
    true
}

/// returns true if the segment should be dropped
async fn handle_sync_syn(skcb: &mut SKCB, hdr: &TCPHdr) -> bool {
    if !hdr.is_syn() {
        return false;
    }

    if matches!(skcb.status, TCPState::SynReceived) {
        match skcb.open {
            Open::Passive => {
                skcb.change_state(TCPState::Listen);
                true
            }
            Open::Active => false,
        }
    } else {
        // challenge ACK
        trace!("dropping packet with chall acck: syn");
        skcb.send_ack().await.unwrap();
        true
    }
}

/// response to connect call, actively opening a connection
pub async fn active_open(skcb: &mut SKCB, remote_addr: SocketAddrV4) -> Result<()> {
    assert_matches!(
        skcb.status,
        TCPState::Closed,
        "active open can only be called from closed state"
    );

    skcb.open = Open::Active;
    skcb.r_addr = Some(remote_addr);

    // configure initial sequence numbers
    skcb.tcb.iss = new_isn(&skcb.con());
    skcb.tcb.irs = 0;

    // building SYN packet
    // SYN consumes 1 seq number!
    skcb.tcb.rcv_nxt = 0;
    skcb.tcb.rcv_wnd = SND_RCV_BUF_SIZE;

    skcb.tcb.snd_una = skcb.tcb.iss;
    skcb.tcb.snd_nxt = skcb.tcb.iss + 1;

    let mut tcp_hdr = TCPHdr {
        sport: skcb.l_addr.port().into(),
        dport: skcb.r_addr.unwrap().port().into(),
        seq: skcb.tcb.iss.into(),
        ack: 0.into(),
        flags: TCPFlags::default(),
        win_size: skcb.rcv_buf.available_cap().into(),
        ..Default::default()
    };

    let opts = TCPOpts {
        mss: Some(TCP_SEG_MAX_SIZE as u16),
        ..Default::default()
    };

    skcb.tcb.rcv_opts = opts;

    tcp_hdr.set_syn();
    skcb.output(tcp_hdr, opts, None).await?;

    skcb.change_state(TCPState::SynSent);
    skcb.open = Open::Active;

    Ok(())
}

/// event handler for LISTEN state
async fn listen(skcb: &mut SKCB, seg: Packet<TCP>) -> Result<()> {
    let seg_hdr = seg.hdr();
    let con = seg.con();
    skcb.r_addr = Some(SocketAddrV4::new(con.remote_ip, con.remote_port));

    if seg_hdr.is_rst() {
        trace!("dropping segment: rst check failed");

        skcb.r_addr = None;
        return Err(HandlerError("got rst in listen".to_string()));
    }

    if seg_hdr.is_ack() {
        trace!("dropping segment: ack check failed");

        skcb.send_rst().await?;
        skcb.r_addr = None;
        return Ok(());
    }

    if !seg_hdr.is_syn() {
        trace!("dropping segment: syn check failed");

        skcb.r_addr = None;
        return Err(HandlerError("didnt get syn in listen".to_string()));
    }

    // passive open:

    // configure initial sequence numbers
    skcb.tcb.iss = new_isn(&skcb.con());
    skcb.tcb.irs = skcb.tcb.seg_seq;

    // building SYN ACK response
    // SYN consumes 1 seq number! seg_len = 1
    skcb.tcb.rcv_nxt = skcb.tcb.seg_seq.wrapping_add(1);
    skcb.tcb.rcv_wnd = skcb.rcv_buf.available_cap();

    skcb.tcb.snd_una = skcb.tcb.iss;
    skcb.tcb.snd_nxt = skcb.tcb.iss.wrapping_add(1);

    let mut tcp_hdr = TCPHdr {
        sport: skcb.l_addr.port().into(),
        dport: skcb.r_addr.unwrap().port().into(),
        seq: skcb.tcb.iss.into(),
        ack: skcb.tcb.rcv_nxt.into(), // ACKing the irs
        flags: TCPFlags::default(),
        win_size: WND_SIZE.into(),
        ..Default::default()
    };

    let opts = TCPOpts {
        mss: Some(TCP_SEG_MAX_SIZE as u16),
        ..Default::default()
    };

    skcb.tcb.rcv_opts = opts;

    tcp_hdr.set_syn();
    tcp_hdr.set_ack();
    tcp_hdr.set_len(TCP_HDR_MINSIZE + opts.len());
    skcb.tcb.syn_retries = 1;

    skcb.output(tcp_hdr, opts, None).await?;
    skcb.change_state(TCPState::SynReceived);

    Ok(())
}

//    TCP A                                                TCP B
//
//1.  CLOSED                                               LISTEN
//
//2.  SYN-SENT    --> <SEQ=100><CTL=SYN>               --> SYN-RECEIVED
//
//3.  ESTABLISHED <-- <SEQ=300><ACK=101><CTL=SYN,ACK>  <-- SYN-RECEIVED
//
//4.  ESTABLISHED --> <SEQ=101><ACK=301><CTL=ACK>       --> ESTABLISHED
//
//5.  ESTABLISHED --> <SEQ=101><ACK=301><CTL=ACK><DATA> --> ESTABLISHED
//
//        Basic 3-Way Handshake for Connection Synchronization
//
//                              Figure 7.

/// event handler for SYN RECEIVED state
async fn syn_received(skcb: &mut SKCB, seg: Packet<TCP>) -> Result<()> {
    let hdr = seg.hdr();

    // SND.UNA < SEG.ACK <= SND.NXT
    if seq_lt(skcb.tcb.snd_una, skcb.tcb.seg_ack) && seq_lte(skcb.tcb.seg_ack, skcb.tcb.snd_nxt) {
        skcb.tcb.snd_wnd = skcb.tcb.seg_wnd;
        skcb.tcb.snd_wl1 = skcb.tcb.seg_seq;
        skcb.tcb.snd_wl2 = skcb.tcb.seg_ack;

        // If an MSS Option is not received at connection setup, TCP implementations MUST assume a default send MSS of 536 (576 - 40) for IPv4 or 1220 (1280 - 60) for IPv6 (MUST-15).
        if let Some(mss) = seg.options().and_then(|opts| opts.mss) {
            skcb.tcb.snd_mss = mss.max(MSS_SND_MIN);
        }
        skcb.tcb.cwnd = (INITIAL_CWND_FACTOR as u16 * skcb.tcb.snd_mss) as u32;

        skcb.change_state(TCPState::Established);

        // our syn got acked, we move the window
        skcb.try_take_rtt_sample();
        skcb.tcb.snd_una = skcb.tcb.seg_ack;
        skcb.tcb.last_received_ack = Some(Instant::now());
        return established(skcb, seg).await;
    } else {
        let mut tcp_hdr = TCPHdr {
            sport: skcb.l_addr.port().into(),
            dport: skcb.r_addr.unwrap().port().into(),
            seq: skcb.tcb.seg_ack.into(),
            ack: skcb.tcb.rcv_nxt.into(),
            flags: TCPFlags::default(),
            win_size: WND_SIZE.into(),
            ..Default::default()
        };

        tcp_hdr.set_rst();
        skcb.output(tcp_hdr, TCPOpts::default(), None).await?;
    }

    if hdr.is_fin() {
        skcb.tcb.rcv_nxt = skcb.tcb.rcv_nxt.wrapping_add(1);

        skcb.change_state(TCPState::CloseWait);
        skcb.send_ack().await?;
    }
    Ok(())
}

/// event handler for SYN SENT state
async fn syn_sent(skcb: &mut SKCB, seg: Packet<TCP>) -> Result<()> {
    let seg_hdr = seg.hdr();
    let mut ack_ok = false;

    if seg_hdr.is_ack() {
        if seq_lte(skcb.tcb.seg_ack, skcb.tcb.iss) || seq_gt(skcb.tcb.seg_ack, skcb.tcb.snd_nxt) {
            if !seg_hdr.is_rst() {
                skcb.send_rst().await?;
            }
            return Ok(());
        }

        // SND_UNA =< SEG_ACK =< SND_NXT
        if seq_lte(skcb.tcb.snd_una, skcb.tcb.seg_ack)
            && seq_lte(skcb.tcb.seg_ack, skcb.tcb.snd_nxt)
        {
            ack_ok = true
        }
    }

    if seg_hdr.is_rst() {
        if ack_ok {
            skcb.change_state(TCPState::Closed); // connection refused
        }
        return Ok(());
    }

    if seg_hdr.is_fin() {
        return Err(HandlerError("cant process fin segment".to_string()));
    }

    if !seg_hdr.is_syn() {
        return Ok(());
    }

    skcb.tcb.rcv_nxt = skcb.tcb.seg_seq.wrapping_add(1);
    skcb.tcb.irs = skcb.tcb.seg_seq;

    // If an MSS Option is not received at connection setup, TCP implementations MUST assume a default send MSS of 536 (576 - 40) for IPv4 or 1220 (1280 - 60) for IPv6 (MUST-15).
    if let Some(mss) = seg.options().and_then(|opts| opts.mss) {
        skcb.tcb.snd_mss = mss.max(MSS_SND_MIN);
    }
    skcb.tcb.cwnd = (INITIAL_CWND_FACTOR as u16 * skcb.tcb.snd_mss) as u32;

    if ack_ok {
        skcb.tcb.snd_una = skcb.tcb.seg_ack;
        skcb.tcb.last_received_ack = Some(Instant::now());
        skcb.stop_rto().await;
        debug_assert_eq!(skcb.tcb.snd_una, skcb.tcb.snd_nxt);
    }

    skcb.tcb.snd_wnd = skcb.tcb.seg_wnd;
    skcb.tcb.snd_wl1 = skcb.tcb.seg_seq;
    skcb.tcb.snd_wl2 = skcb.tcb.seg_ack;

    // did your ISS get acked?
    if seq_gt(skcb.tcb.snd_una, skcb.tcb.iss) {
        skcb.change_state(TCPState::Established);
        skcb.try_take_rtt_sample();
        skcb.send_ack().await?;
    } else {
        // simultaneous open path: we got a syn but no ack
        let mut tcp_hdr = TCPHdr {
            sport: skcb.l_addr.port().into(),
            dport: skcb.r_addr.unwrap().port().into(),
            seq: skcb.tcb.iss.into(),
            ack: skcb.tcb.rcv_nxt.into(), // ACKing the irs
            flags: TCPFlags::default(),
            win_size: WND_SIZE.into(),
            ..Default::default()
        };
        let opts = TCPOpts {
            mss: Some(TCP_SEG_MAX_SIZE as u16),
            ..Default::default()
        };

        tcp_hdr.set_syn();
        tcp_hdr.set_ack();
        skcb.tcb.syn_retries = 1;

        skcb.output(tcp_hdr, opts, None).await?;
        skcb.change_state(TCPState::SynReceived);

        // TODO:
        // If there are other controls or text in the segment, queue them for processing after the ESTABLISHED state has been reached, return.
    }

    Ok(())
}

/// event handler for FIN WAIT1 state
async fn finwait1(skcb: &mut SKCB, seg: Packet<TCP>) -> Result<()> {
    // we sent a FIN so we only have to take in data
    // TODO: we need a timer here in case the other side doesnt respond
    let (seg_hdr, seg_payload) = seg.into_parts();

    check_ack(skcb).await?;

    let data_accepted = accept_data(skcb, &seg_hdr, seg_payload);
    let sent_fin_accepted = skcb.tcb.snd_una == skcb.tcb.snd_nxt;

    match data_accepted {
        AcceptResult::Fin => {
            if sent_fin_accepted {
                // we accepted a fin, and our fin was accepted
                skcb.change_state(TCPState::TimeWait);
                skcb.start_time_wait().await;
            } else {
                // we accepted a fin, but our fin wasnt acked
                skcb.change_state(TCPState::Closing)
            }
        }
        // we didnt get a fin, but our fin was accepted
        _ if sent_fin_accepted => {
            skcb.change_state(TCPState::FinWait2);
            skcb.timer_chan
                .set_timer(TimerKind::FinWait, Instant::now() + FIN_TIMEOUT)
                .await;
        }
        _ => {}
    };

    skcb.send_ack().await
}

/// event handler for FIN WAIT2 state
async fn finwait2(skcb: &mut SKCB, seg: Packet<TCP>) -> Result<()> {
    let (seg_hdr, seg_payload) = seg.into_parts();

    // In addition to the processing for the ESTABLISHED state,
    // if the retransmission queue is empty, the user's CLOSE can be acknowledged ("ok") but do not delete the TCB.

    check_ack(skcb).await?;
    let accepted = accept_data(skcb, &seg_hdr, seg_payload);

    if matches!(accepted, AcceptResult::Fin) {
        skcb.change_state(TCPState::TimeWait);
        skcb.start_time_wait().await;
    }
    skcb.send_ack().await
}

/// event handler for CLOSING state
///
/// here we sent a fin and received a fin, but didnt have our fin acked yet
async fn closing(skcb: &mut SKCB, _: Packet<TCP>) -> Result<()> {
    check_ack(skcb).await?;
    let sent_fin_accepted = skcb.tcb.snd_una == skcb.tcb.snd_nxt;

    if sent_fin_accepted {
        skcb.change_state(TCPState::TimeWait);
        skcb.start_time_wait().await;
    }
    Ok(())
}

/// event handler for CLOSE WAIT state
///
/// this is the state for the other side sent a FIN which we ackd
/// so we can still send data, and want to empty our snd buffer
async fn close_wait(skcb: &mut SKCB, _: Packet<TCP>) -> Result<()> {
    // TODO: empty send buffer and send FIN packet

    check_ack(skcb).await?;

    // OPTIMIZE: some way to attach the fin to the last segment instead of a standalone segment
    // would be better
    if skcb.snd_buf.is_empty() && skcb.tcb.snd_una == skcb.tcb.snd_nxt {
        skcb.send_fin_ack().await?;
        skcb.change_state(TCPState::LastAck);
    } else {
        // try to empty send buffer
        skcb.try_send_data().await?;
    }
    Ok(())
}

/// event handler for LAST ACK state
///
/// we are watiting for an ack for our fin
async fn last_ack(skcb: &mut SKCB, _: Packet<TCP>) -> Result<()> {
    // TODO: handle inc ACKs, sender is done sending
    // TODO: account for sent FIN flag
    // waiting for our FIN to be ACKed before closing
    if skcb.ack_acceptable() {
        skcb.change_state(TCPState::Closed);
        Ok(())
    } else {
        Err(HandlerError("invalid ACK".to_string()))
    }
}

/// event handler for TIME WAIT state
///
/// this is the lingering stage after the connection terminated
async fn timewait(_skcb: &mut SKCB, _seg: Packet<TCP>) -> Result<()> {
    // TODO: deal with retrasnmitted FIN
    Ok(())
}

/// handler for segment event in ESTABLISHED state
async fn established(skcb: &mut SKCB, seg: Packet<TCP>) -> Result<()> {
    let (seg_hdr, seg_payload) = seg.into_parts();

    if !seg_hdr.is_ack() {
        return Err(HandlerError("ACK not set".to_string()));
    }

    check_ack(skcb).await?;

    let accepted = accept_data(skcb, &seg_hdr, seg_payload);

    match accepted {
        AcceptResult::NotExpected | AcceptResult::Data => {
            if skcb.snd_buf.is_empty() && skcb.tcb.shutdown_init {
                skcb.send_fin_ack().await?;
                skcb.change_state(TCPState::FinWait1);
                return Ok(());
            }
            skcb.send_ack().await?
        }
        AcceptResult::PureAck => {
            if skcb.snd_buf.is_empty() && skcb.tcb.shutdown_init {
                skcb.send_fin_ack().await?;
                skcb.change_state(TCPState::FinWait1);
                return Ok(());
            }
            // we only send out data if we got something to send
            trace!("got pure ack, trying to send data...");
            skcb.try_send_data().await?;
            return Ok(());
        }
        AcceptResult::Fin => {
            if skcb.snd_buf.is_empty() {
                skcb.send_fin_ack().await?;
                skcb.change_state(TCPState::LastAck);
                return Ok(());
            } else {
                skcb.send_ack().await?;
                skcb.change_state(TCPState::CloseWait);
            }
        }
    }
    Ok(())
}

/// helper function to check if the segment ACKd outstanding data. True indicates new data was ACKd
async fn check_ack(skcb: &mut SKCB) -> Result<bool> {
    // shorthand variables
    let snd_una = skcb.tcb.snd_una;
    let seg_ack = skcb.tcb.seg_ack;
    let seg_seq = skcb.tcb.seg_seq;
    let snd_nxt = skcb.tcb.snd_nxt;

    let mut ackd = false;

    // the ack lies beyond what we sent
    if seq_gt(seg_ack, snd_nxt) {
        skcb.send_ack().await?;
        return Err(HandlerError("ACK lies beyond snd next".into()));
    }

    // does the segment ACK in flight data (snd_una)?
    // SND_UNA < SEG_ACK <= SND_NXT
    if seq_gt(seg_ack, snd_una) {
        // we got an ACK within our send window, we can move it forward
        let mut acked = seg_ack.wrapping_sub(snd_una) as usize;

        // we have to handle the case where a FIN takes up a sequence number but doesnt mess
        // with our send buffer
        if matches!(skcb.status, TCPState::FinWait1 | TCPState::LastAck) {
            acked -= 1;
        }

        // pop data from sendbuffer/retransmission queue
        skcb.snd_buf.free(acked);
        skcb.tcb.snd_una = seg_ack;
        skcb.tcb.last_received_ack = Some(Instant::now());

        skcb.adjust_cwnd(acked as u32);

        skcb.try_take_rtt_sample();

        // If the received segment acknowledges all outstanding data (snd_una equals snd_max), the
        // retransmission timer is turned off. Otherwise, if the persist timer is off, the retransmit timer is restarted
        if skcb.tcb.snd_una == skcb.tcb.snd_nxt {
            trace!("all outstanding data ACKd, stopping RTO");
            skcb.stop_rto().await;
        } else {
            // section 5.3, restart RTO for an ACK that acknowledges new data
            skcb.start_rto().await;
        }

        // TODO::
        // - if the buffer has been fully acknowledged, return OK response to user
        ackd = true;
    };

    // if we dont ACK new data we have to deal with duplicate ACKs
    if !ackd {
        skcb.fast_recovery().await;
    }

    // update send window
    if seq_lt(skcb.tcb.snd_wl1, seg_seq)
        || (skcb.tcb.snd_wl1 == seg_seq && seq_lte(skcb.tcb.snd_wl2, seg_ack))
    {
        skcb.tcb.snd_wnd = skcb.tcb.seg_wnd;
        skcb.tcb.snd_wl1 = seg_seq;
        skcb.tcb.snd_wl2 = seg_ack;

        trace!(
            skcb.tcb.snd_wnd,
            skcb.tcb.snd_wl1, skcb.tcb.snd_wl2, "updating send window"
        );
    }

    Ok(ackd)
}

enum AcceptResult {
    // segment seq is not rcv_next
    NotExpected,

    // segment is acceptable ack with no data
    PureAck,

    // segment is acceptable ack with data
    Data,

    // segment is acceptable ack with fin and possibly data
    Fin,
}

/// helper functon for handling receiving data, returns true if the data was accepted
fn accept_data(skcb: &mut SKCB, seg_hdr: &TCPHdr, seg_payload: Option<TCPPayload>) -> AcceptResult {
    if skcb.tcb.seg_seq != skcb.tcb.rcv_nxt {
        return AcceptResult::NotExpected;
    } else {
        // TODO:
        // If this check returns false, then the received segment is
        // either a retransmission (RCV_NXT > SEG_SEQ) or a segment beyond the one expected
        // (RCV_NXT < SEG_SEQ), right now we just drop the packet
    }

    // since this routine runs after seq_acceptable() the only possible case left is seg_seq == rcv_next

    let fin_ackd;
    let rcv_nxt = skcb.tcb.rcv_nxt;

    // the segment might carry data exceeding out window, in which case we trim it
    let ackd_seq_len = skcb.tcb.seg_len.min(skcb.tcb.rcv_wnd as u32);

    let received_data = if skcb.tcb.seg_len <= skcb.tcb.rcv_wnd as u32 && seg_hdr.is_fin() {
        fin_ackd = true;
        ackd_seq_len - 1
    } else {
        fin_ackd = false;
        ackd_seq_len
    };

    skcb.tcb.rcv_nxt = rcv_nxt.wrapping_add(ackd_seq_len);

    if let Some(ref seg_data) = seg_payload {
        skcb.rcv_buf
            .insert(&seg_data.as_bytes()[..received_data as usize], rcv_nxt);
        skcb.tcb.rcv_wnd = skcb.rcv_buf.available_cap();

        skcb.service_rcv_request();
    };

    if fin_ackd {
        AcceptResult::Fin
    } else if seg_payload.is_none() {
        AcceptResult::PureAck
    } else {
        AcceptResult::Data
    }
}
