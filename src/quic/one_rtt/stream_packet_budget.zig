//! Automatic STREAM packets retain space for later packet-number growth.
const maximum_packet_number_growth = 3;

pub fn fits(packet_len: usize, datagram_size: usize) bool {
    // An adaptive one-byte number can require four bytes on retransmission.
    // Recovery retains the original reliable payload, so that payload must
    // also fit with the largest number encoding after ACK gaps grow.
    return packet_len <= datagram_size -| maximum_packet_number_growth;
}
