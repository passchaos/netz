//! QUIC 1-RTT connection state, packet processing, and stream lifecycle.

const std = @import("std");
const secure_random = @import("../../internal/secure_random.zig");
const send_deadline = @import("send_deadline.zig");
const stream_packet_budget = @import("stream_packet_budget.zig");
const bounded_send = @import("../../internal/progress_deadline.zig");
const quic = @import("../mod.zig");
const net = std.Io.net;
const runtime = @import("../one_rtt.zig");

const AbandonedReceiveResult = runtime.AbandonedReceiveResult;
const BatchAckObservation = runtime.BatchAckObservation;
const CandidatePathBudget = runtime.CandidatePathBudget;
const CloseInfo = runtime.CloseInfo;
const CloseState = runtime.CloseState;
const ConnectionBatchSendResult = runtime.ConnectionBatchSendResult;
const ConnectionConfig = runtime.ConnectionConfig;
const ConnectionStats = runtime.ConnectionStats;
const DatagramRecvQueue = runtime.DatagramRecvQueue;
const Error = runtime.Error;
const InFlightAckFrequencyRequest = runtime.InFlightAckFrequencyRequest;
const LossDetectionTimerDeadline = runtime.LossDetectionTimerDeadline;
const OutboundFrameTraits = runtime.OutboundFrameTraits;
const PathResponseTarget = runtime.PathResponseTarget;
const PeerAddressUpdate = runtime.PeerAddressUpdate;
const PeerCloseInfo = runtime.PeerCloseInfo;
const PeerStreamLifecycle = runtime.PeerStreamLifecycle;
const PeerStreamReleaseResult = runtime.PeerStreamReleaseResult;
const PendingDatagramObserver = runtime.PendingDatagramObserver;
const PendingDatagramObserverError = runtime.PendingDatagramObserverError;
const PreferredAddressFamily = runtime.PreferredAddressFamily;
const ReceivedDatagramBatch = runtime.ReceivedDatagramBatch;
const ReceivedPacket = runtime.ReceivedPacket;
const ReceivedPacketBatch = runtime.ReceivedPacketBatch;
const ReceivedPacketView = runtime.ReceivedPacketView;
const RecvStreamPreflightEntry = runtime.RecvStreamPreflightEntry;
const RecvStreamStats = runtime.RecvStreamStats;
const ReservedStreamCredit = runtime.ReservedStreamCredit;
const RetransmitMode = runtime.RetransmitMode;
const SendCredit = runtime.SendCredit;
const SendStreamPreflightEntry = runtime.SendStreamPreflightEntry;
const SendStreamStats = runtime.SendStreamStats;
const StableConnectionId = runtime.StableConnectionId;
const StopSendingInfo = runtime.StopSendingInfo;
const StreamDirection = runtime.StreamDirection;
const StreamFlowEntry = runtime.StreamFlowEntry;
const StreamLifecycle = runtime.StreamLifecycle;
const StreamRead = runtime.StreamRead;
const StreamRecvFlowEntry = runtime.StreamRecvFlowEntry;
const StreamResetInfo = runtime.StreamResetInfo;
const StreamSliceCursor = runtime.StreamSliceCursor;
const TimerDeadline = runtime.TimerDeadline;
const ValidatedPeerPath = runtime.ValidatedPeerPath;
const ValidatedStreamSendRange = runtime.ValidatedStreamSendRange;
const ackFrameContainsPacketNumber = runtime.ackFrameContainsPacketNumber;
const acknowledgePacketView = runtime.acknowledgePacketView;
const addReservedStreamCredit = runtime.addReservedStreamCredit;
const advanceStreamLimit = runtime.advanceStreamLimit;
const allZero = runtime.allZero;
const anti_amplification_multiplier = runtime.anti_amplification_multiplier;
const appendPendingAck = runtime.appendPendingAck;
const appendPendingControlFrames = runtime.appendPendingControlFrames;
const appendReservedStreamCredit = runtime.appendReservedStreamCredit;
const appendSendStreamPreflightEntry = runtime.appendSendStreamPreflightEntry;
const applicationAvailableStreamBytes = runtime.applicationAvailableStreamBytes;
const callbackErrorSet = runtime.callbackErrorSet;
const callerDeadlineExpired = runtime.callerDeadlineExpired;
const callerDeadlineFromTimeout = runtime.callerDeadlineFromTimeout;
const cancellation = runtime.cancellation;
const closeExpiryMillis = runtime.closeExpiryMillis;
const closeQlogTrigger = runtime.closeQlogTrigger;
const close_packet = runtime.close_packet;
const closed_streams = runtime.closed_streams;
const connection_scratch = runtime.connection_scratch;
const considerTimerDeadline = runtime.considerTimerDeadline;
const containsAckFrequency = runtime.containsAckFrequency;
const containsStreamId = runtime.containsStreamId;
const countPathChallenges = runtime.countPathChallenges;
const countPathResponses = runtime.countPathResponses;
const datagramFrameWireSize = runtime.datagramFrameWireSize;
const datagramFrameWireSizeForLength = runtime.datagramFrameWireSizeForLength;
const datagram_receive = runtime.datagram_receive;
const datagram_send = runtime.datagram_send;
const deadline_policy = runtime.deadline_policy;
const discardPacketView = runtime.discardPacketView;
const earliestConnectionReceiveTimeout = runtime.earliestConnectionReceiveTimeout;
const fixed_bit = runtime.fixed_bit;
const frame_traits = runtime.frame_traits;
const framesWireLen = runtime.framesWireLen;
const handshake_status = runtime.handshake_status;
const hasNonProbingFrame = runtime.hasNonProbingFrame;
const isDiscardedLongHeaderPacket = runtime.isDiscardedLongHeaderPacket;
const key_phase_order = runtime.key_phase_order;
const maxBufferedForLimit = runtime.maxBufferedForLimit;
const maxDatagramPayloadForFrameSize = runtime.maxDatagramPayloadForFrameSize;
const max_batch_packets = runtime.max_batch_packets;
const max_candidate_path_budgets = runtime.max_candidate_path_budgets;
const max_requested_ack_delay_us = runtime.max_requested_ack_delay_us;
const max_short_packet_overhead = runtime.max_short_packet_overhead;
const max_stream_slice_frames_per_packet = runtime.max_stream_slice_frames_per_packet;
const millisToNanos = runtime.millisToNanos;
const nanosToMillisCeil = runtime.nanosToMillisCeil;
const nanosToMillisFloor = runtime.nanosToMillisFloor;
const newestAckFrequencyFrame = runtime.newestAckFrequencyFrame;
const nextPathEpoch = runtime.nextPathEpoch;
const nsToMs = runtime.nsToMs;
const oneRttKeyType = runtime.oneRttKeyType;
const owned_receive_race = runtime.owned_receive_race;
const parsePacketFramesForType = runtime.parsePacketFramesForType;
const peerAddressCrossesSystemPortScope = runtime.peerAddressCrossesSystemPortScope;
const peerAddressSameIp = runtime.peerAddressSameIp;
const peerOneRttKeyType = runtime.peerOneRttKeyType;
const pending_ack_frame_stack_capacity = runtime.pending_ack_frame_stack_capacity;
const pending_control_frame_stack_capacity = runtime.pending_control_frame_stack_capacity;
const prepared_keys = runtime.prepared_keys;
const pto_jitter = runtime.pto_jitter;
const qlogAckDelayExponent = runtime.qlogAckDelayExponent;
const rawFrameTypeAtIndex = runtime.rawFrameTypeAtIndex;
const receive = runtime.receive;
const receive_credit_frame_stack_capacity = runtime.receive_credit_frame_stack_capacity;
const recvStreamStatsFromEntry = runtime.recvStreamStatsFromEntry;
const reserveStableConnectionId = runtime.reserveStableConnectionId;
const reservedStreamBytes = runtime.reservedStreamBytes;
const resetReliablePrefixReceived = runtime.resetReliablePrefixReceived;
const reset_prefix = runtime.reset_prefix;
const sendStreamStatsFromEntry = runtime.sendStreamStatsFromEntry;
const streamCountForId = runtime.streamCountForId;
const streamDirection = runtime.streamDirection;
const streamFrameEnd = runtime.streamFrameEnd;
const streamHasReceiveSide = runtime.streamHasReceiveSide;
const streamHasSendSide = runtime.streamHasSendSide;
const streamInitiatedByLocal = runtime.streamInitiatedByLocal;
const streamSlicesLength = runtime.streamSlicesLength;
const stream_cancel = runtime.stream_cancel;
const stream_lookup_cache_entries = runtime.stream_lookup_cache_entries;
const stream_release_retry_backoff_ns = runtime.stream_release_retry_backoff_ns;
const timer_blocked_receive_backoff_ns = runtime.timer_blocked_receive_backoff_ns;
const updateSpinState = runtime.updateSpinState;
const validateRequestedMaxAckDelay = runtime.validateRequestedMaxAckDelay;
const writeRetransmittableFramesAssumeCapacity = runtime.writeRetransmittableFramesAssumeCapacity;
const zero_rtt = runtime.zero_rtt;

/// RFC 10069 §4.2.1 PATH_ABANDON error code used when an extra path fails
/// address validation after all retransmissions.
const path_unstable_or_poor_error_code: u64 = 0x3e76;

/// Maximum STREAM packets staged per `sendStream` call. Submitting them as
/// one batch amortizes timer/ACK servicing and socket submissions for bulk
/// writes; single-packet writes keep the previous one-packet batch.
const stream_send_batch_packets: usize = 16;

pub const Connection = struct {
    stable_id: StableConnectionId,
    endpoint: *quic.runtime.Endpoint,
    /// Socket used for the currently selected local path. Ownership and all
    /// allocations remain with `endpoint`; a multi-endpoint owner may switch
    /// only this send path after authenticating a packet received elsewhere.
    send_endpoint: *quic.runtime.Endpoint,
    preferred_endpoint: ?*quic.runtime.Endpoint = null,
    config: ConnectionConfig,
    /// Stable backing for the currently selected peer CID. Peer-pool entries
    /// live inline in `Connection`, so storing a slice into one of them would
    /// become dangling whenever a connection/session is moved by value.
    peer_connection_id_storage: []u8,
    /// One 1-RTT packet may share the UDP datagram that completes the TLS
    /// Handshake packet-number space. The blocking handshake must retain that
    /// suffix until the application runtime is installed; otherwise HTTP/3 can
    /// lose the peer's control stream and first request permanently.
    pending_received_datagram: ?quic.runtime.OwnedBytes = null,
    pending_datagram_observer: ?PendingDatagramObserver = null,
    /// RFC 10069 initial path (path ID 0). The default single-path connection
    /// keeps its packet numbers, ACK history, recovery tracker, congestion
    /// controller, pacer and RTT state here; additional paths live in
    /// `extra_paths` with the same shape.
    path0: quic.path.State,
    /// RFC 10069 paths above the initial path. Each entry owns independent
    /// packet numbers, ACK history, sent-packet recovery and transport state.
    extra_paths: std.ArrayList(quic.path.State) = .empty,
    /// RFC 10069 runtime path-ID ceilings. The transport parameters seed
    /// these and MAX_PATH_ID may only raise them (RFC 10069 §4.6).
    local_max_path_id: ?u64 = null,
    peer_max_path_id: ?u64 = null,
    /// Newest PATHS_BLOCKED maximum reported by the peer (informational).
    peer_paths_blocked: ?u64 = null,
    /// Newest PATH_CIDS_BLOCKED report from the peer (informational).
    peer_path_cids_blocked: ?quic.PathCidsBlockedFrame = null,
    /// Round-robin helper for applications that do not own scheduling.
    path_scheduler: quic.path.Scheduler = .{},
    path_validation: quic.path_validation.State,
    peer_connection_ids: quic.connection_id.PeerPool = .{},
    local_connection_ids: quic.connection_id.LocalPool = .{},
    send_flow: quic.flow_control.SendFlow,
    recv_flow: quic.flow_control.RecvFlow,
    recv_data_total: u64 = 0,
    stream_send_flows: std.ArrayList(StreamFlowEntry) = .empty,
    stream_send_index: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    /// Direct-mapped cache over `stream_send_index`. Callers cycle through
    /// several streams (request, control, credit updates), so a single last
    /// entry misses almost every time; indexed slots keep the hash lookup off
    /// the hot path.
    send_stream_cache: [stream_lookup_cache_entries]?usize =
        @splat(null),
    stream_recv_flows: std.ArrayList(StreamRecvFlowEntry) = .empty,
    stream_recv_index: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    closed_peer_bidi_streams: closed_streams.Set = .{},
    closed_peer_uni_streams: closed_streams.Set = .{},
    closed_local_bidi_streams: closed_streams.Set = .{},
    closed_local_uni_streams: closed_streams.Set = .{},
    /// Streams whose received STOP_SENDING still require the mandated
    /// RESET_STREAM response. The stream table is the queue; this count and
    /// deadline only make that work visible to endpoint schedulers.
    pending_stop_sending_resets: usize = 0,
    stop_sending_reset_retry_deadline_ns: ?u64 = null,
    stop_sending_reset_retry_attempts: u8 = 0,
    pending_streams_blocked_bidi_response: bool = false,
    pending_streams_blocked_uni_response: bool = false,
    streams_blocked_response_retry_deadline_ns: ?u64 = null,
    streams_blocked_response_retry_attempts: u8 = 0,
    pending_peer_stream_credit_releases: usize = 0,
    pending_local_stream_releases: usize = 0,
    stream_release_retry_deadline_ns: ?u64 = null,
    stream_release_retry_attempts: u8 = 0,
    pending_max_data: bool = false,
    pending_receive_stream_credits: usize = 0,
    last_receive_credit_stream_id: ?u64 = null,
    receive_credit_retry_deadline_ns: ?u64 = null,
    receive_credit_retry_attempts: u8 = 0,
    recv_stream_cache: [stream_lookup_cache_entries]?usize =
        @splat(null),
    stream_poll_cursor: usize = 0,
    close_info: ?CloseInfo = null,
    peer_close_frame_received: bool = false,
    send_key_phase: quic.protection.Aes128KeyPhaseState,
    receive_key_phase: quic.protection.Aes128KeyPhaseState,
    /// Current-generation packet keys with optional backend AEAD setup kept
    /// alive across packets. The movable key-phase state remains plain data;
    /// these connection-owned contexts are refreshed only on phase changes.
    prepared_keys: prepared_keys.Set,
    pending_key_update_ack_threshold: ?u64 = null,
    /// Packet-number ordering and the first not-yet-acknowledged packet in the
    /// current peer key phase. Two sentinel u64s replace the former 16-byte
    /// optional ACK gate without growing Connection.
    peer_key_phase_order: key_phase_order.State = .{},
    send_key_generation_encrypted_packets: u64 = 0,
    receive_authentication_failures: u64 = 0,
    stored_new_tokens: std.ArrayList([]u8) = .empty,
    handshake_status: handshake_status.Status = .in_progress,
    lowest_one_rtt_packet_number: ?u64 = null,
    peer_max_streams_bidi: u64,
    peer_max_streams_uni: u64,
    streams_blocked_bidi_at: ?u64 = null,
    streams_blocked_uni_at: ?u64 = null,
    recv_max_streams_bidi: u64,
    recv_max_streams_uni: u64,
    next_local_bidi_stream_id: u64,
    next_local_uni_stream_id: u64,
    spin_bit_value: bool = false,
    spin_largest_received_packet_number: ?u64 = null,
    fixed_bit_generator: fixed_bit.Generator = .{},
    last_activity_ms: ?u64 = null,
    last_peer_activity_ms: ?u64 = null,
    sent_ack_eliciting_since_peer_activity: bool = false,
    idle_timed_out: bool = false,
    keep_alive_ping_sent: bool = false,
    last_persistent_congestion_packet_number: ?u64 = null,
    /// Earliest current-path packet eligible for RFC 9002 time-threshold loss.
    /// ACK/loss and PMTU transitions refresh this once when recovery state
    /// changes; read-only endpoint timer synchronization must not rescan the
    /// complete retained sent-packet history after every application send.
    loss_time_deadline_ns: ?u64 = null,
    pto_jitter_state: pto_jitter.State = .{},
    peer_address_validated: bool = true,
    peer_address_bytes_received: usize = 0,
    peer_address_bytes_sent: usize = 0,
    path_validation_retry_deadline_ns: ?u64 = null,
    path_response_retry_deadline_ns: ?u64 = null,
    path_response_retry_attempts: u8 = 0,
    /// Last path that completed validation. RFC 9000 section 9.3.2 requires
    /// reverting an apparent migration when validation of its address fails.
    last_validated_peer_path: ValidatedPeerPath = undefined,
    /// Peer address used during the handshake. RFC 10069 §2.2 forbids opening
    /// new multipath paths to this address when the peer advertised
    /// disable_active_migration; later validated migrations do not change it.
    handshake_peer: net.IpAddress,
    /// A client validating the server's preferred_address can still receive
    /// from the original validated tuple until the new path succeeds or fails.
    peer_preferred_address_migration_active: bool = false,
    /// A cumulative ACK_ECN counter update can include packets from the old
    /// path. Consume one advancing counter report as a fresh baseline before
    /// allowing it to validate the replacement path. This prevents a delayed
    /// old-path mark from masking bleaching on the new path.
    ecn_path_baseline_pending: bool = false,
    /// A ready DPLPMTUD probe is transport-owned transmission work. Temporary
    /// congestion, pacing, or anti-amplification limits defer it without
    /// dropping the readiness signal or keeping the endpoint in a zero-time
    /// timer loop.
    pmtu_probe_retry_deadline_ns: ?u64 = null,
    pmtu_probe_retry_attempts: u8 = 0,
    pmtu_probe_epoch: u32 = 1,
    pmtu_path_epoch: u32 = 1,
    packets_sent_count: u64 = 0,
    packets_received_count: u64 = 0,
    packets_lost_count: u64 = 0,
    bytes_sent_count: u64 = 0,
    bytes_received_count: u64 = 0,
    outgoing_streams_created_count: u64 = 0,
    incoming_streams_created_count: u64 = 0,
    datagram_recv_queue: DatagramRecvQueue = .{},
    datagram_receive_target: ?*datagram_receive.Target = null,
    datagrams_sent_count: u64 = 0,
    datagrams_received_count: u64 = 0,
    datagrams_dropped_incoming_count: u64 = 0,
    /// Authenticated probing-only paths need independent amplification credit
    /// before they become the selected path. Fixed storage prevents an
    /// address-spraying peer from turning path validation into heap growth.
    candidate_path_budgets: [max_candidate_path_budgets]?CandidatePathBudget =
        .{null} ** max_candidate_path_budgets,
    candidate_path_eviction_cursor: usize = 0,
    path_response_targets: std.ArrayList(PathResponseTarget) = .empty,
    path_response_target_head: usize = 0,
    ack_frequency_send_next_sequence: u64 = 0,
    ack_frequency_recv_next_sequence: u64 = 0,
    pending_ack_frequency_request: ?quic.AckFrequencyFrame = null,
    latest_in_flight_ack_frequency: ?InFlightAckFrequencyRequest = null,
    unconfirmed_max_ack_delay_us: ?u64 = null,
    ack_eliciting_threshold: u64 = 1,
    ack_decimation_after: u64 = 0,
    ack_decimation_threshold: u64 = 0,
    ack_eliciting_received_total: u64 = 0,
    /// A received ACK_FREQUENCY request owns the cadence; bulk decimation
    /// must not override the peer's negotiated threshold.
    ack_frequency_received: bool = false,
    ack_eliciting_since_last_ack: u64 = 0,
    ack_delay_start_ns: ?u64 = null,
    ack_delay_deadline_ns: ?u64 = null,
    requested_max_ack_delay: u64 = 0,
    ack_reordering_threshold: u64 = quic.packet_space.default_packet_threshold,
    immediate_ack_requested: bool = false,
    pacing_blocked_until_ns: ?u64 = null,
    /// Packet codec scratch shares lifecycle and cleanup. Plaintext is encoded
    /// directly into recovery ownership or the final packet payload region.
    scratch: connection_scratch.Buffers,
    /// Reused flow-credit aggregation for stateful packet sends and batches.
    ///
    /// A packet may carry multiple STREAM frames for one stream and later
    /// packets may continue any of them. Keeping both aggregate levels on the
    /// connection makes steady-state HTTP/3 sends allocation-free outside
    /// recovery's required stable payload ownership.
    send_batch_stream_scratch: std.ArrayList(ReservedStreamCredit) = .empty,
    send_batch_packet_stream_scratch: std.ArrayList(ReservedStreamCredit) = .empty,

    /// Per-path transport state options derived from the connection config.
    /// Path 0 and every RFC 10069 extra path share these defaults.
    fn pathStateOptions(
        config: ConnectionConfig,
        send_buffer_capacity: usize,
    ) quic.path.Options {
        return .{
            .max_ack_ranges = config.max_ack_ranges,
            .initial_congestion_window = if (config.enable_pmtud)
                quic.pmtu.min_udp_payload_size
            else
                config.max_datagram_size,
            .congestion_algorithm = config.congestion_algorithm,
            .enable_hystart = config.enable_hystart,
            .enable_pacing = config.enable_pacing,
            .pacing_burst_bytes = if (config.enable_pmtud)
                quic.pmtu.min_udp_payload_size
            else
                send_buffer_capacity,
            .pacing_max_burst_packets = config.pacing_max_burst_packets,
            .pacing_max_rate_bytes_per_second = config.max_pacing_rate_bytes_per_second,
            .max_ack_delay_ns = std.math.mul(
                u64,
                config.peer_max_ack_delay_ms,
                1_000_000,
            ) catch quic.rtt.default_max_ack_delay_ns,
            .ecn_policy = config.automatic_ecn_policy,
            .enable_pmtud = config.enable_pmtud,
            .initial_pmtu_size = if (config.enable_pmtud)
                quic.pmtu.min_udp_payload_size
            else
                config.max_datagram_size,
            .max_pmtu_probe_size = config.pmtud_max_probe_size,
        };
    }

    pub fn init(endpoint: *quic.runtime.Endpoint, config: ConnectionConfig) Error!Connection {
        return initWithReceivePacketStorage(endpoint, config, null);
    }

    /// Initialize established state while consuming an optional receive
    /// allocation on every return path. Integrated handshakes transfer their
    /// datagram reader here so connection setup does not overlap duplicate
    /// path-sized buffers.
    pub fn initWithReceivePacketStorage(
        endpoint: *quic.runtime.Endpoint,
        config: ConnectionConfig,
        owned_receive_packet: ?[]u8,
    ) Error!Connection {
        var connection: Connection = undefined;
        try initWithReceivePacketStorageInto(
            &connection,
            endpoint,
            config,
            owned_receive_packet,
        );
        return connection;
    }

    /// Initialize established state directly in uninitialized caller storage.
    /// On error every acquired resource is released and `out` remains invalid.
    /// This form avoids moving the large connection value through intermediate
    /// return slots during an integrated handshake.
    pub fn initWithReceivePacketStorageInto(
        out: *Connection,
        endpoint: *quic.runtime.Endpoint,
        config: ConnectionConfig,
        owned_receive_packet: ?[]u8,
    ) Error!void {
        var receive_packet_storage = owned_receive_packet;
        errdefer if (receive_packet_storage) |storage| {
            endpoint.allocator.free(storage);
        };
        if (config.local_endpoint == .server and
            config.peer_stateless_reset_token != null)
        {
            return error.InvalidTransportParameter;
        }
        if (config.peer_connection_id.len >
            quic.connection_id.max_connection_id_len)
        {
            return error.InvalidConnectionId;
        }
        if (config.initial_send_max_streams_bidi > quic.max_stream_count or
            config.initial_send_max_streams_uni > quic.max_stream_count or
            config.initial_receive_max_streams_bidi > quic.max_stream_count or
            config.initial_receive_max_streams_uni > quic.max_stream_count)
        {
            return error.InvalidTransportParameter;
        }
        if (config.local_max_ack_delay_us >= max_requested_ack_delay_us) {
            return error.InvalidTransportParameter;
        }
        const pending_ack_frequency_request = if (config.automatic_ack_frequency_request) |request| request: {
            if (!config.enable_ack_frequency or
                config.peer_min_ack_delay == null)
            {
                return error.InvalidTransportParameter;
            }
            const requested_delay = request.request_max_ack_delay_us orelse
                (std.math.mul(
                    u64,
                    config.peer_max_ack_delay_ms,
                    1_000,
                ) catch return error.InvalidTransportParameter);
            validateRequestedMaxAckDelay(
                requested_delay,
                config.peer_min_ack_delay,
            ) catch return error.InvalidTransportParameter;
            const frame = quic.AckFrequencyFrame{
                .sequence_number = 0,
                .ack_eliciting_threshold = request.ack_eliciting_threshold,
                .request_max_ack_delay = requested_delay,
                .reordering_threshold = request.reordering_threshold,
            };
            _ = try (quic.Frame{ .ack_frequency = frame }).wireLen();
            break :request frame;
        } else null;
        const send_buffer_capacity = std.math.add(usize, config.max_datagram_size, max_short_packet_overhead) catch return error.OutOfMemory;
        const preferred_connection_id_len = if (config.peer_preferred_address) |preferred|
            preferred.connection_id.len
        else
            0;
        if (preferred_connection_id_len >
            quic.connection_id.max_connection_id_len)
        {
            return error.InvalidTransportParameter;
        }
        const peer_connection_id_storage = try endpoint.allocator.alloc(
            u8,
            quic.connection_id.max_connection_id_len +
                preferred_connection_id_len,
        );
        var peer_connection_id_storage_owned = true;
        errdefer if (peer_connection_id_storage_owned) {
            endpoint.allocator.free(peer_connection_id_storage);
        };
        @memcpy(
            peer_connection_id_storage[0..config.peer_connection_id.len],
            config.peer_connection_id,
        );
        var stable_config = config;
        stable_config.peer_connection_id =
            peer_connection_id_storage[0..config.peer_connection_id.len];
        if (config.peer_preferred_address) |preferred| {
            const preferred_storage = peer_connection_id_storage[quic.connection_id.max_connection_id_len..][0..preferred.connection_id.len];
            @memcpy(preferred_storage, preferred.connection_id);
            stable_config.peer_preferred_address.?
                .connection_id = preferred_storage;
        }
        var prepared_key_set = try prepared_keys.Set.init(
            endpoint.allocator,
            config.send_keys,
            config.receive_keys,
        );
        errdefer prepared_key_set.deinit(endpoint.allocator);
        const transferred_receive_packet = receive_packet_storage;
        receive_packet_storage = null;
        var scratch = try connection_scratch.Buffers
            .initWithReceivePacketStorage(
            endpoint.allocator,
            send_buffer_capacity,
            endpoint.limits.max_datagram_size,
            config.max_ack_ranges,
            transferred_receive_packet,
        );
        var scratch_owned = true;
        errdefer if (scratch_owned) scratch.deinit(endpoint.allocator);
        out.* = Connection{
            .stable_id = reserveStableConnectionId(),
            .endpoint = endpoint,
            .send_endpoint = endpoint,
            .config = stable_config,
            .handshake_peer = stable_config.peer,
            .peer_connection_id_storage = peer_connection_id_storage,
            .local_max_path_id = config.local_initial_max_path_id,
            .peer_max_path_id = config.peer_initial_max_path_id,
            .path0 = quic.path.State.init(
                endpoint.allocator,
                0,
                pathStateOptions(config, send_buffer_capacity),
                null,
            ),
            .path_validation = .initWithMaxPendingResponses(
                endpoint.allocator,
                config.max_pending_path_responses,
            ),
            .send_flow = .init(config.initial_send_max_data),
            .recv_flow = try .initWithMaxWindow(
                config.initial_receive_max_data,
                config.receive_window,
                config.max_receive_window orelse config.receive_window,
            ),
            .send_key_phase = try .initForVersionAndProfile(
                config.version.wireValue(),
                config.send_keys,
                false,
                config.key_update_profile,
            ),
            .receive_key_phase = try .initForVersionAndProfile(
                config.version.wireValue(),
                config.receive_keys,
                false,
                config.key_update_profile,
            ),
            .prepared_keys = prepared_key_set,
            .peer_max_streams_bidi = config.initial_send_max_streams_bidi,
            .peer_max_streams_uni = config.initial_send_max_streams_uni,
            .recv_max_streams_bidi = config.initial_receive_max_streams_bidi,
            .recv_max_streams_uni = config.initial_receive_max_streams_uni,
            .next_local_bidi_stream_id = switch (config.local_endpoint) {
                .client => 0,
                .server => 1,
            },
            .next_local_uni_stream_id = switch (config.local_endpoint) {
                .client => 2,
                .server => 3,
            },
            .ack_eliciting_threshold = config.local_ack_eliciting_threshold,
            .ack_decimation_after = config.local_ack_decimation_after,
            .ack_decimation_threshold = config.local_ack_decimation_threshold,
            .requested_max_ack_delay = config.local_max_ack_delay_us,
            .ack_reordering_threshold = config.local_ack_reordering_threshold,
            .pending_ack_frequency_request = pending_ack_frequency_request,
            .scratch = scratch,
        };
        scratch_owned = false;
        prepared_key_set = .{};
        peer_connection_id_storage_owned = false;
        errdefer out.deinit();
        out.fixed_bit_generator = try .init(
            endpoint.io,
            config.grease_fixed_bit,
        );
        out.pto_jitter_state = try .init(
            endpoint.io,
            config.pto_jitter_percentage,
        );
        if (config.local_stateless_reset_key) |key| {
            try out.local_connection_ids.registerInitialWithStaticKey(config.local_connection_id, key);
        } else {
            try out.local_connection_ids.registerInitial(config.local_connection_id, [_]u8{0} ** 16);
        }
        try out.peer_connection_ids.addInitial(
            config.peer_connection_id,
        );
        out.last_validated_peer_path = .init(
            config.peer,
            endpoint,
            config.peer_connection_id,
            false,
            null,
        );
        if (config.peer_stateless_reset_token) |token| {
            try out.peer_connection_ids.setInitialStatelessResetToken(
                token,
            );
        }
        if (config.local_endpoint == .client) {
            if (stable_config.peer_preferred_address) |preferred| {
                try out.peer_connection_ids.addWithLimit(
                    1,
                    preferred.connection_id,
                    preferred.stateless_reset_token,
                    stable_config.active_connection_id_limit,
                );
            }
        }
        if (config.tls_handshake_complete) {
            out.handshake_status.onTlsComplete(switch (config.local_endpoint) {
                .client => .client,
                .server => .server,
            });
        }
        out.applyCurrentPmtuToPath();
        out.observeConnectionStarted(null);
        out.observeParametersSet(null);
    }

    pub fn deinit(self: *Connection) void {
        if (self.pending_received_datagram) |*datagram| {
            datagram.deinit(
                (datagram.received_on orelse self.endpoint).allocator,
            );
        }
        self.path0.deinit();
        for (self.extra_paths.items) |*space| space.deinit();
        self.extra_paths.deinit(self.endpoint.allocator);
        self.path_validation.deinit();
        if (self.close_info) |*close_info| close_info.deinit(self.endpoint.allocator);
        for (self.stored_new_tokens.items) |token| self.endpoint.allocator.free(token);
        self.stored_new_tokens.deinit(self.endpoint.allocator);
        self.stream_send_flows.deinit(self.endpoint.allocator);
        self.stream_send_index.deinit(self.endpoint.allocator);
        for (self.stream_recv_flows.items) |*entry| entry.deinit();
        self.stream_recv_flows.deinit(self.endpoint.allocator);
        self.stream_recv_index.deinit(self.endpoint.allocator);
        self.closed_peer_bidi_streams.deinit(self.endpoint.allocator);
        self.closed_peer_uni_streams.deinit(self.endpoint.allocator);
        self.closed_local_bidi_streams.deinit(self.endpoint.allocator);
        self.closed_local_uni_streams.deinit(self.endpoint.allocator);
        self.path_response_targets.deinit(self.endpoint.allocator);
        self.datagram_recv_queue.deinit(self.endpoint.allocator);
        self.scratch.deinit(self.endpoint.allocator);
        self.send_batch_stream_scratch.deinit(self.endpoint.allocator);
        self.send_batch_packet_stream_scratch.deinit(
            self.endpoint.allocator,
        );
        self.prepared_keys.deinit(self.endpoint.allocator);
        self.fixed_bit_generator.deinit();
        self.endpoint.allocator.free(self.peer_connection_id_storage);
        self.* = undefined;
    }

    pub const PathRegistryError = error{
        InvalidPathId,
        MultipathNotNegotiated,
        PathLimitExceeded,
        PathAlreadyExists,
        TooManyPaths,
        ActiveMigrationDisabled,
        OutOfMemory,
    };

    /// Register an RFC 10069 path above the initial path.
    ///
    /// `maximum_path_id` is the applicable negotiated limit: the peer's
    /// initial_max_path_id (or the latest MAX_PATH_ID) for paths this endpoint
    /// initiates, or the locally advertised initial_max_path_id for paths the
    /// peer opens. `peer` is the remote address this path sends to; null
    /// reuses the connection's primary peer address. Path 0 is the initial
    /// path and always lives in the connection's single-space fields.
    pub fn addPath(
        self: *Connection,
        path_id: u32,
        maximum_path_id: u64,
        peer: ?net.IpAddress,
    ) PathRegistryError!*quic.path.State {
        if (path_id == 0) return error.InvalidPathId;
        if (self.config.local_initial_max_path_id == null and
            self.config.peer_initial_max_path_id == null)
        {
            return error.MultipathNotNegotiated;
        }
        if (path_id > maximum_path_id) return error.PathLimitExceeded;
        // RFC 10069 §2.2: a peer that advertised disable_active_migration
        // still accepts paths to other addresses (for example its
        // preferred_address), but new paths to its handshake address are
        // forbidden. A null peer reuses the connection's primary address.
        if (self.config.peer_disable_active_migration) {
            const target = peer orelse self.config.peer;
            if (target.eql(&self.handshake_peer)) {
                return error.ActiveMigrationDisabled;
            }
        }
        if (self.findPath(path_id) != null) return error.PathAlreadyExists;
        if (self.extra_paths.items.len >= self.config.max_extra_paths) {
            return error.TooManyPaths;
        }
        const send_buffer_capacity = std.math.add(
            usize,
            self.config.max_datagram_size,
            max_short_packet_overhead,
        ) catch return error.OutOfMemory;
        try self.extra_paths.ensureUnusedCapacity(self.endpoint.allocator, 1);
        self.extra_paths.appendAssumeCapacity(quic.path.State.init(
            self.endpoint.allocator,
            path_id,
            pathStateOptions(self.config, send_buffer_capacity),
            peer,
        ));
        return &self.extra_paths.items[self.extra_paths.items.len - 1];
    }

    pub fn findPath(
        self: *Connection,
        path_id: u32,
    ) ?*quic.path.State {
        for (self.extra_paths.items) |*state| {
            if (state.space.path_id == path_id) return state;
        }
        return null;
    }

    /// Resolve a path ID to its state. Path 0 is the initial path and always
    /// exists; extra paths are registered through `addPath`.
    pub fn pathState(
        self: *Connection,
        path_id: u32,
    ) ?*quic.path.State {
        if (path_id == 0) return &self.path0;
        return self.findPath(path_id);
    }

    /// RFC 10069 §2: multipath frames are usable only after both endpoints
    /// advertised initial_max_path_id. Returns the local receive ceiling.
    fn receiveMultipathLimit(self: *const Connection) ?u64 {
        if (self.config.peer_initial_max_path_id == null) return null;
        return self.local_max_path_id;
    }

    /// First validated, non-abandoned extra path, if any.
    fn firstUsablePathId(self: *const Connection) ?u32 {
        for (self.extra_paths.items) |*path| {
            if (path.abandoned or !path.validated) continue;
            return path.space.path_id;
        }
        return null;
    }

    /// First path that can still carry frames: path 0 unless abandoned, then
    /// the first validated extra path. Control frames for an abandoned path
    /// (PATH_ABANDON, PATH_ACK) travel on this path (RFC 10069 §3.4).
    fn firstOpenPathId(self: *const Connection) ?u32 {
        if (!self.path0.abandoned) return 0;
        return self.firstUsablePathId();
    }

    /// Whether any extra path is still open (abandoned paths are closed).
    fn hasOpenExtraPath(self: *const Connection) bool {
        for (self.extra_paths.items) |*path| {
            if (!path.abandoned) return true;
        }
        return false;
    }

    /// Bind one of this endpoint's local connection IDs to an RFC 10069 path.
    /// Incoming 1-RTT packets addressed to that CID are processed in the
    /// bound path's packet number space without an explicit receive API call.
    pub fn bindLocalConnectionIdToPath(
        self: *Connection,
        sequence_number: u64,
        path_id: u32,
    ) (Error || error{InvalidPathId})!void {
        if (self.pathState(path_id) == null) return error.InvalidPathId;
        try self.local_connection_ids.bindPath(sequence_number, path_id);
    }

    /// Local UDP endpoint that carries a path's sends. Path 0 follows the
    /// connection's migration-selected endpoint; an extra path may own its own
    /// socket for a distinct 4-tuple.
    fn pathSendEndpoint(
        self: *Connection,
        path: *const quic.path.State,
    ) *quic.runtime.Endpoint {
        return path.local_endpoint orelse self.send_endpoint;
    }

    /// Bind an RFC 10069 path to a local UDP endpoint. Sends on the path use
    /// this socket and the peer must address that socket's local address.
    /// Path 0 keeps the connection-level migration endpoint.
    pub fn setPathLocalEndpoint(
        self: *Connection,
        path_id: u32,
        endpoint: *quic.runtime.Endpoint,
    ) (Error || error{InvalidPathId})!void {
        if (path_id == 0) return error.InvalidPathId;
        const path = self.pathState(path_id) orelse
            return error.InvalidPathId;
        if (endpoint.io.userdata != self.endpoint.io.userdata or
            endpoint.io.vtable != self.endpoint.io.vtable)
        {
            return error.InvalidReceiveEndpoint;
        }
        path.local_endpoint = endpoint;
    }

    /// Destination CID to address on a path: the peer's path-bound CID from
    /// PATH_NEW_CONNECTION_ID when known, otherwise the primary peer CID.
    fn pathDestinationCid(
        self: *const Connection,
        path: *const quic.path.State,
    ) []const u8 {
        const cid = path.peerConnectionId();
        if (cid.len != 0) return cid;
        return self.config.peer_connection_id;
    }

    /// Select the receive path from the packet's destination CID. Only short
    /// headers carry a bound path today; long headers stay on the initial
    /// path.
    fn receivePathForPacket(
        self: *Connection,
        bytes: []const u8,
        destination_connection_id_len: usize,
    ) *quic.path.State {
        if (bytes.len < 1 + destination_connection_id_len) return &self.path0;
        if ((bytes[0] & 0x80) != 0) return &self.path0;
        const destination_connection_id =
            bytes[1..][0..destination_connection_id_len];
        const path_id = self.local_connection_ids.findPathId(
            destination_connection_id,
        ) orelse return &self.path0;
        if (path_id == 0) return &self.path0;
        return self.pathState(path_id) orelse &self.path0;
    }

    /// Length of a short-header destination connection ID.
    ///
    /// Short headers do not encode the CID length, and RFC 10069 path CIDs
    /// may differ in length from the initial CID. Match the packet against
    /// the lengths of locally issued CIDs; unknown destinations fall back to
    /// the initial CID length so stateless handling is unchanged.
    fn localDestinationConnectionIdLength(
        self: *const Connection,
        bytes: []const u8,
    ) usize {
        const initial_len = self.config.local_connection_id.len;
        if (bytes.len <= 1 or (bytes[0] & 0x80) != 0) return initial_len;
        if (bytes.len > initial_len and
            self.local_connection_ids.findPathId(
                bytes[1..][0..initial_len],
            ) != null)
        {
            return initial_len;
        }
        var checked = [_]bool{false} ** (quic.connection_id.max_connection_id_len + 1);
        for (&self.local_connection_ids.entries) |*entry| {
            if (!entry.occupied) continue;
            const len: usize = entry.connection_id_len;
            if (len == 0 or len == initial_len or checked[len]) continue;
            checked[len] = true;
            if (bytes.len <= len) continue;
            if (self.local_connection_ids.findPathId(
                bytes[1..][0..len],
            ) != null) {
                return len;
            }
        }
        return initial_len;
    }

    /// Number of paths currently registered, including the initial path.
    pub fn pathCount(self: *const Connection) usize {
        return 1 + self.extra_paths.items.len;
    }

    fn setPeerConnectionId(
        self: *Connection,
        connection_id: []const u8,
    ) void {
        std.debug.assert(connection_id.len <= self.peer_connection_id_storage.len);
        @memmove(
            self.peer_connection_id_storage[0..connection_id.len],
            connection_id,
        );
        self.config.peer_connection_id =
            self.peer_connection_id_storage[0..connection_id.len];
    }

    pub fn takeQlogError(self: *Connection) ?anyerror {
        const observer = self.config.qlog_observer orelse return null;
        return observer.takeError();
    }

    pub fn qlogFailed(self: *const Connection) bool {
        const observer = self.config.qlog_observer orelse return false;
        return observer.failure != null;
    }

    /// Route metadata for endpoint-level CID dispatch.
    ///
    /// Shared UDP endpoints inspect the QUIC Bit before packet decryption, so
    /// the negotiated RFC 9287 receive policy has to accompany each registered
    /// connection ID.
    pub fn route(
        self: Connection,
        connection_index: usize,
        sequence_number: u64,
    ) quic.connection_router.Route {
        return .{
            .connection_index = connection_index,
            .sequence_number = sequence_number,
            .peer_address = self.config.peer,
            // Retain path metadata for observers and compatibility. The CID
            // router never enforces it before packet authentication.
            .active_migration_disabled = self.config.local_endpoint == .server and
                self.config.local_disable_active_migration,
            .accept_zero_fixed_bit = self.config.accept_zero_fixed_bit,
        };
    }

    /// Snapshot borrowed views of every local CID that currently routes to
    /// this connection. The endpoint owner calls this after CID issuance or a
    /// received RETIRE_CONNECTION_ID to keep its socket-level router exact.
    pub fn localConnectionIdsInto(
        self: *const Connection,
        out: []quic.connection_id.LocalPool.ActiveId,
    ) Error![]quic.connection_id.LocalPool.ActiveId {
        return try self.local_connection_ids.activeIdsInto(out);
    }

    pub fn localConnectionIdRevision(self: *const Connection) u64 {
        return self.local_connection_ids.activeRevision();
    }

    pub fn localConnectionIdCount(self: *const Connection) usize {
        return self.local_connection_ids.count();
    }

    pub fn localConnectionIdTarget(self: *const Connection) usize {
        return @min(
            self.config.peer_active_connection_id_limit,
            quic.connection_id.max_pool_size,
        );
    }

    /// Register the server CID already advertised in preferred_address. RFC
    /// 9000 assigns this identifier sequence number 1, but it is not sent in a
    /// NEW_CONNECTION_ID frame. Endpoint routers must synchronize afterward.
    pub fn registerLocalPreferredAddress(
        self: *Connection,
        preferred: quic.PreferredAddress,
    ) Error!void {
        if (self.config.local_endpoint != .server or
            self.config.peer_active_connection_id_limit < 2)
        {
            return error.InvalidTransportParameter;
        }
        var local_connection_ids = self.local_connection_ids;
        try local_connection_ids.registerPreferredAddress(
            preferred.connection_id,
            preferred.stateless_reset_token,
        );
        self.local_connection_ids = local_connection_ids;
    }

    /// Attach the caller-owned socket that serves the server's advertised
    /// preferred address. Both endpoints must share the connection's I/O and
    /// allocator because timers and packet buffers remain connection-owned.
    pub fn registerLocalPreferredEndpoint(
        self: *Connection,
        endpoint: *quic.runtime.Endpoint,
    ) Error!void {
        if (self.config.local_endpoint != .server or
            endpoint == self.endpoint or
            endpoint.io.userdata != self.endpoint.io.userdata or
            endpoint.io.vtable != self.endpoint.io.vtable or
            endpoint.limits.max_datagram_size !=
                self.endpoint.limits.max_datagram_size)
        {
            return error.InvalidTransportParameter;
        }
        self.preferred_endpoint = endpoint;
    }

    pub fn send(self: *Connection, frames: []const quic.Frame) Error!void {
        try self.sendAutomaticallyWithLoop(frames);
    }

    /// Send one application packet under a caller-owned relative timeout.
    ///
    /// Congestion and flow-control stalls keep processing peer packets and all
    /// transport timers. Received application data remains queued in connection
    /// state, while ACK policy is applied before the send is retried.
    pub fn sendWithTimeout(
        self: *Connection,
        frames: []const quic.Frame,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendWithDeadline(frames, .fromNow(
            self.endpoint.io,
            .{ .raw = timeout, .clock = .awake },
        ));
    }

    /// Send one application packet under an absolute awake-clock deadline.
    ///
    /// Unlike `send`, this also waits for congestion and flow-control progress.
    /// It uses the state-only receive path so packets consumed solely to unblock
    /// the write are still acknowledged and their application state is retained.
    pub fn sendWithDeadline(
        self: *Connection,
        frames: []const quic.Frame,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        _ = try deadline_policy.usableAwake(self.endpoint.io, deadline);
        while (true) {
            const now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(deadline, now_ns)) return error.Timeout;
            self.trySendWithDeadline(frames, deadline) catch |err| switch (err) {
                error.FlowControlBlocked, error.CongestionLimited => {
                    self.servicePacketServicingTimersDeadline(deadline) catch |progress_err|
                        switch (progress_err) {
                            error.CongestionLimited => continue,
                            error.PacingLimited => {
                                try self.waitForPacingAvailabilityWithDeadline(
                                    deadline,
                                );
                                continue;
                            },
                            else => |other| return other,
                        };
                    continue;
                },
                error.PacingLimited => {
                    try self.waitForPacingAvailabilityWithDeadline(deadline);
                    continue;
                },
                else => |other| return other,
            };
            return;
        }
    }

    /// Send one complete contiguous STREAM payload, splitting it across QUIC
    /// packets and waiting for transport progress as necessary.
    ///
    /// `committed_out` is the exact data prefix accepted by the socket on
    /// every return path. A caller can therefore retry `data[committed..]` at
    /// `offset + committed` after a network error without duplicating bytes.
    /// FIN is emitted only with the final payload prefix.
    pub fn sendStream(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        data: []const u8,
        fin: bool,
        committed_out: *usize,
    ) Error!void {
        return self.sendStreamUntil(
            stream_id,
            offset,
            data,
            fin,
            committed_out,
            null,
        ) catch |err| switch (err) {
            error.Timeout, error.ConcurrencyUnavailable => unreachable,
            else => |other| return @errorCast(other),
        };
    }

    pub fn sendStreamWithTimeout(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        data: []const u8,
        fin: bool,
        committed_out: *usize,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_out.* = 0;
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendStreamWithDeadline(
            stream_id,
            offset,
            data,
            fin,
            committed_out,
            .fromNow(self.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    /// Deadline-bounded form of `sendStream`. The deadline covers every
    /// packet, pacing wait, and peer packet consumed for flow-control or
    /// congestion progress.
    pub fn sendStreamWithDeadline(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        data: []const u8,
        fin: bool,
        committed_out: *usize,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_out.* = 0;
        _ = try deadline_policy.usableAwake(self.endpoint.io, deadline);
        return self.sendStreamUntil(
            stream_id,
            offset,
            data,
            fin,
            committed_out,
            deadline,
        );
    }

    /// Send one logical STREAM payload from borrowed slices without joining
    /// them. Empty slices are ignored, and FIN accompanies only the final
    /// byte. `committed_out` counts bytes in the logical concatenation.
    pub fn sendStreamSlices(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        parts: []const []const u8,
        fin: bool,
        committed_out: *usize,
    ) Error!void {
        return self.sendStreamSlicesUntil(
            stream_id,
            offset,
            parts,
            fin,
            committed_out,
            null,
        ) catch |err| switch (err) {
            error.Timeout, error.ConcurrencyUnavailable => unreachable,
            else => |other| return @errorCast(other),
        };
    }

    pub fn sendStreamSlicesWithTimeout(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        parts: []const []const u8,
        fin: bool,
        committed_out: *usize,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_out.* = 0;
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendStreamSlicesWithDeadline(
            stream_id,
            offset,
            parts,
            fin,
            committed_out,
            .fromNow(self.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    /// Deadline-bounded scatter/gather counterpart to `sendStream`. Packet
    /// construction can cross slice boundaries, while errors report the exact
    /// socket-visible prefix of the logical concatenation.
    pub fn sendStreamSlicesWithDeadline(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        parts: []const []const u8,
        fin: bool,
        committed_out: *usize,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_out.* = 0;
        _ = try deadline_policy.usableAwake(self.endpoint.io, deadline);
        return self.sendStreamSlicesUntil(
            stream_id,
            offset,
            parts,
            fin,
            committed_out,
            deadline,
        );
    }

    fn sendStreamSlicesUntil(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        parts: []const []const u8,
        fin: bool,
        committed_out: *usize,
        deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_out.* = 0;
        const total_len = try streamSlicesLength(parts);
        if (total_len == 0) {
            return self.sendStreamUntil(
                stream_id,
                offset,
                &.{},
                fin,
                committed_out,
                deadline,
            );
        }
        _ = try self.validateStreamRangeForSendAt(
            stream_id,
            offset,
            total_len,
            fin,
            self.monotonicNowNs(),
        );

        var cursor = StreamSliceCursor{ .parts = parts };
        while (!cursor.done()) {
            const now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(deadline, now_ns)) return error.Timeout;
            const current_offset = std.math.add(
                u64,
                offset,
                cursor.committed,
            ) catch unreachable;
            const flow_available = self.streamPayloadSendAvailable(
                stream_id,
                current_offset,
                total_len - cursor.committed,
            );
            const congestion_available = self.congestionAvailable();
            if (flow_available != 0 and congestion_available == 0) {
                try self.receiveStreamSendProgressUntil(deadline, now_ns);
                continue;
            }
            const target_bytes = if (flow_available == 0)
                @as(usize, 1)
            else
                flow_available;
            const flow_probe = flow_available == 0;

            var frame_storage: [max_stream_slice_frames_per_packet]quic.Frame =
                undefined;
            var staged = cursor;
            var staged_bytes: usize = 0;
            var frame_count: usize = 0;
            const frame_limit = @max(
                @as(usize, 1),
                @min(
                    max_stream_slice_frames_per_packet,
                    self.config.max_frames_per_packet,
                ),
            );
            while (frame_count < frame_limit and
                staged_bytes < target_bytes and !staged.done())
            {
                const part = staged.remaining();
                const limit = @min(
                    part.len,
                    target_bytes - staged_bytes,
                );
                const frame_offset = std.math.add(
                    u64,
                    offset,
                    staged.committed,
                ) catch unreachable;
                frame_storage[frame_count] = .{ .stream = .{
                    .stream_id = stream_id,
                    .offset = frame_offset,
                    .data = part[0..limit],
                } };
                const candidate_frames = frame_storage[0 .. frame_count + 1];
                const candidate_wire_len = try framesWireLen(
                    candidate_frames,
                );
                var count = limit;
                if (!((flow_probe or
                    candidate_wire_len <= congestion_available) and
                    try self.streamFramesFitDatagram(
                        0,
                        candidate_frames,
                    )))
                {
                    var lower: usize = 0;
                    var upper = limit - 1;
                    while (lower < upper) {
                        const middle = lower + (upper - lower + 1) / 2;
                        frame_storage[frame_count] = .{ .stream = .{
                            .stream_id = stream_id,
                            .offset = frame_offset,
                            .data = part[0..middle],
                        } };
                        const smaller_frames =
                            frame_storage[0 .. frame_count + 1];
                        const smaller_wire_len = try framesWireLen(
                            smaller_frames,
                        );
                        const fits_congestion = flow_probe or
                            smaller_wire_len <= congestion_available;
                        if (fits_congestion and
                            try self.streamFramesFitDatagram(
                                0,
                                smaller_frames,
                            ))
                        {
                            lower = middle;
                        } else {
                            upper = middle - 1;
                        }
                    }
                    count = lower;
                }
                if (count == 0) {
                    if (frame_count == 0) {
                        frame_storage[0] = .{ .stream = .{
                            .stream_id = stream_id,
                            .offset = frame_offset,
                            .data = part[0..1],
                        } };
                        if (!(try self.streamFramesFitDatagram(
                            0,
                            frame_storage[0..1],
                        ))) return error.DatagramTooLarge;
                        if (!flow_probe) {
                            try self.receiveStreamSendProgressUntil(
                                deadline,
                                now_ns,
                            );
                        }
                    }
                    break;
                }
                frame_storage[frame_count] = .{ .stream = .{
                    .stream_id = stream_id,
                    .offset = frame_offset,
                    .data = part[0..count],
                } };
                staged_bytes += count;
                staged.advance(count);
                frame_count += 1;
            }
            if (frame_count == 0) continue;
            if (fin and staged.done()) {
                frame_storage[frame_count - 1].stream.fin = true;
            }

            const frames = frame_storage[0..frame_count];
            const packets = [_][]const quic.Frame{frames};
            var result: ConnectionBatchSendResult = .{ .sent_count = 0, .protected_count = 0 };
            var send_failure: ?send_deadline.Error = null;
            send_deadline.manyOptional(self, &packets, &result, now_ns, deadline) catch |err| switch (err) {
                error.FlowControlBlocked, error.CongestionLimited => {
                    try self.receiveStreamSendProgressUntil(deadline, now_ns);
                    continue;
                },
                error.PacingLimited => {
                    if (deadline) |value| {
                        try self.waitForPacingAvailabilityWithDeadline(value);
                    } else {
                        try self.waitForPacing(now_ns);
                    }
                    continue;
                },
                else => |other| send_failure = other,
            };
            if (result.sent_count > 1 or
                result.sent_count > result.protected_count)
            {
                return error.Unexpected;
            }
            if (result.sent_count == 0) {
                if (send_failure) |err| return err;
                if (result.send_error) |err| return err;
                return error.Unexpected;
            }
            cursor = staged;
            committed_out.* = cursor.committed;
            if (send_failure) |err| return err;
            if (result.send_error) |err| return err;
        }
    }

    fn receiveStreamSendProgressUntil(
        self: *Connection,
        deadline: ?std.Io.Clock.Timestamp,
        now_ns: u64,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (deadline) |value| {
            self.servicePacketServicingTimersDeadline(value) catch |err|
                switch (err) {
                    error.CongestionLimited => return,
                    error.PacingLimited => return self
                        .waitForPacingAvailabilityWithDeadline(value),
                    else => |other| return other,
                };
        } else {
            self.servicePacketServicingTimers() catch |err| switch (err) {
                error.CongestionLimited => return,
                error.PacingLimited => return self.waitForPacing(now_ns),
                else => |other| return other,
            };
        }
    }

    fn sendStreamUntil(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        data: []const u8,
        fin: bool,
        committed_out: *usize,
        deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_out.* = 0;
        if (data.len == 0 and !fin) return;
        const complete = quic.Frame{ .stream = .{
            .stream_id = stream_id,
            .offset = offset,
            .data = data,
            .fin = fin,
        } };
        _ = try complete.wireLen();
        _ = try self.validateStreamFrameForSendAt(
            complete.stream,
            self.monotonicNowNs(),
        );

        while (committed_out.* < data.len or
            (data.len == 0 and fin))
        {
            const now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(deadline, now_ns)) return error.Timeout;
            const remaining = data[committed_out.*..];
            const current_offset = std.math.add(
                u64,
                offset,
                committed_out.*,
            ) catch return error.InvalidFrameLength;

            var frames_storage: [stream_send_batch_packets][1]quic.Frame = undefined;
            var packets: [stream_send_batch_packets][]const quic.Frame = undefined;
            var packet_bytes: [stream_send_batch_packets]usize = undefined;
            var staged_packets: usize = 0;
            var staged_bytes: usize = 0;
            if (remaining.len == 0) {
                // FIN-only packet: an empty STREAM frame carries the FIN.
                frames_storage[0][0] = .{ .stream = .{
                    .stream_id = stream_id,
                    .offset = current_offset,
                    .data = &.{},
                    .fin = true,
                } };
                packets[0] = &frames_storage[0];
                packet_bytes[0] = 0;
                staged_packets = 1;
            } else {
                const available = self.streamPayloadSendAvailable(
                    stream_id,
                    current_offset,
                    remaining.len,
                );
                const congestion_available = self.congestionAvailable();
                while (staged_packets < stream_send_batch_packets) {
                    var count = if (available > staged_bytes)
                        @min(
                            remaining.len - staged_bytes,
                            available - staged_bytes,
                        )
                    else
                        0;
                    if (count == 0) {
                        // Emit a one-byte probe so flow-control or congestion
                        // progress can be signalled, matching the single-packet
                        // path. Only probe when nothing is staged; otherwise
                        // send the staged prefix first.
                        if (staged_packets != 0) break;
                        count = 1;
                    }
                    const frame_offset = std.math.add(
                        u64,
                        current_offset,
                        staged_bytes,
                    ) catch return error.InvalidFrameLength;
                    const frame_data = remaining[staged_bytes..][0..count];
                    const frame_fin = fin and
                        staged_bytes + count == remaining.len;
                    count = try self.streamFrameBudgetCount(
                        stream_id,
                        frame_offset,
                        frame_data,
                        frame_fin,
                        congestion_available,
                        staged_packets,
                    );
                    frames_storage[staged_packets][0] = .{ .stream = .{
                        .stream_id = stream_id,
                        .offset = frame_offset,
                        .data = frame_data[0..count],
                        .fin = frame_fin and count == frame_data.len,
                    } };
                    packets[staged_packets] = &frames_storage[staged_packets];
                    packet_bytes[staged_packets] = count;
                    staged_packets += 1;
                    staged_bytes += count;
                    if (staged_bytes == remaining.len) break;
                }
            }

            var result: ConnectionBatchSendResult = .{ .sent_count = 0, .protected_count = 0 };
            var send_failure: ?send_deadline.Error = null;
            send_deadline.manyOptional(self, packets[0..staged_packets], &result, now_ns, deadline) catch |err| switch (err) {
                error.FlowControlBlocked, error.CongestionLimited => {
                    if (deadline) |value| {
                        self.servicePacketServicingTimersDeadline(value) catch |progress_err|
                            switch (progress_err) {
                                error.CongestionLimited => continue,
                                error.PacingLimited => {
                                    try self.waitForPacingAvailabilityWithDeadline(
                                        value,
                                    );
                                    continue;
                                },
                                else => |other| return other,
                            };
                    } else {
                        self.servicePacketServicingTimers() catch |progress_err|
                            switch (progress_err) {
                                error.CongestionLimited => continue,
                                error.PacingLimited => {
                                    try self.waitForPacing(now_ns);
                                    continue;
                                },
                                else => |other| return other,
                            };
                    }
                    continue;
                },
                error.PacingLimited => {
                    if (deadline) |value| {
                        try self.waitForPacingAvailabilityWithDeadline(value);
                    } else {
                        try self.waitForPacing(now_ns);
                    }
                    continue;
                },
                else => |other| send_failure = other,
            };
            if (result.sent_count > staged_packets or
                result.sent_count > result.protected_count)
            {
                return error.Unexpected;
            }
            if (result.sent_count == 0) {
                if (send_failure) |err| return err;
                if (result.send_error) |err| return err;
                return error.Unexpected;
            }
            var sent_bytes: usize = 0;
            for (packet_bytes[0..result.sent_count]) |bytes| {
                sent_bytes += bytes;
            }
            committed_out.* += sent_bytes;
            if (send_failure) |err| return err;
            if (result.send_error) |err| return err;
            if (data.len == 0) return;
        }
    }

    /// Largest prefix of `data` whose STREAM frame fits the current
    /// congestion budget and the path datagram size. The flow-control count
    /// is already applied by the caller; this only enforces the send budget.
    fn streamFrameBudgetCount(
        self: Connection,
        stream_id: u64,
        offset: u64,
        data: []const u8,
        fin: bool,
        congestion_available: usize,
        packet_offset: usize,
    ) Error!usize {
        const count = data.len;
        if (count == 0) return 0;
        const full = quic.Frame{ .stream = .{
            .stream_id = stream_id,
            .offset = offset,
            .data = data,
            .fin = fin,
        } };
        if (try self.streamFrameFitsSendBudget(
            full,
            congestion_available,
            packet_offset,
        )) {
            return count;
        }
        var lower: usize = 1;
        var upper = count -| 1;
        while (lower < upper) {
            const middle = lower + (upper - lower + 1) / 2;
            const candidate = quic.Frame{ .stream = .{
                .stream_id = stream_id,
                .offset = offset,
                .data = data[0..middle],
                .fin = fin and middle == data.len,
            } };
            if (try self.streamFrameFitsSendBudget(
                candidate,
                congestion_available,
                packet_offset,
            )) {
                lower = middle;
            } else {
                upper = middle - 1;
            }
        }
        return lower;
    }

    fn streamFrameFitsSendBudget(
        self: Connection,
        frame: quic.Frame,
        congestion_available: usize,
        packet_offset: usize,
    ) Error!bool {
        if (try frame.wireLen() > congestion_available) return false;
        const packet_len = self.packetLenForFramesAtOffset(
            packet_offset,
            @as(*const [1]quic.Frame, &frame),
        ) catch |err| switch (err) {
            error.DatagramTooLarge => return false,
            else => |other| return other,
        };
        return stream_packet_budget.fits(packet_len, self.currentSendDatagramSize());
    }

    fn streamPayloadSendAvailable(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        remaining_len: usize,
    ) usize {
        const highest_sent_end = if (self.findSendStreamEntry(
            stream_id,
        )) |entry| entry.highest_sent_end else 0;
        const increment_available = @min(
            self.connectionSendAvailable(),
            self.streamSendAvailable(stream_id),
        );
        const allowed_end = std.math.add(
            u64,
            highest_sent_end,
            increment_available,
        ) catch quic.varint.max_value;
        if (offset >= allowed_end) return 0;
        return @min(
            remaining_len,
            std.math.cast(usize, allowed_end - offset) orelse remaining_len,
        );
    }

    fn streamFramesFitDatagram(
        self: Connection,
        packet_offset: usize,
        frames: []const quic.Frame,
    ) Error!bool {
        const packet_len = self.packetLenForFramesAtOffset(
            packet_offset,
            frames,
        ) catch |err| switch (err) {
            error.DatagramTooLarge => return false,
            else => |other| return other,
        };
        return stream_packet_budget.fits(packet_len, self.currentSendDatagramSize());
    }

    /// Attempt one send using the current awake-clock timestamp without
    /// sleeping or reading the endpoint socket. Event-loop adapters use this
    /// to preserve a single UDP receive owner and retry after their dispatcher
    /// reports transport progress.
    pub fn trySend(self: *Connection, frames: []const quic.Frame) Error!void {
        try self.sendAutomaticallyAt(frames, self.monotonicNowNs());
    }

    fn handleAutomaticEcnUnavailable(
        self: *Connection,
        requested_ecn: quic.packet_space.EcnCodepoint,
    ) bool {
        if (requested_ecn == .not_ect) return false;
        self.path0.ecn_path.onValidationFailure();
        return true;
    }

    fn precheckPlainAckCurrentPathFailure(
        self: Connection,
        ack: quic.AckFrame,
    ) bool {
        if (ack.ecn_counts != null) return false;
        return self.path0.space.sent.plainAckWouldFailForPathEpoch(
            ack,
            self.pmtu_path_epoch,
        );
    }

    fn sendAutomaticallyWithLoop(
        self: *Connection,
        frames: []const quic.Frame,
    ) Error!void {
        while (true) {
            const now_ns = self.monotonicNowNs();
            self.sendAutomaticallyAt(frames, now_ns) catch |err| switch (err) {
                error.PacingLimited => {
                    try self.waitForPacing(now_ns);
                    continue;
                },
                else => return err,
            };
            return;
        }
    }

    fn sendAutomaticallyAt(
        self: *Connection,
        frames: []const quic.Frame,
        sent_time_ns: ?u64,
    ) Error!void {
        try self.sendWithEcnAtImpl(
            frames,
            self.autoEcnForFrames(frames),
            sent_time_ns,
            true,
        );
    }

    /// Send TLS post-handshake CRYPTO bytes in the application packet-number
    /// space. Generic `send` intentionally rejects CRYPTO in 1-RTT packets so
    /// applications cannot bypass the monotonic TLS stream-offset invariant.
    pub fn sendPostHandshakeCrypto(
        self: *Connection,
        crypto_offset: *u64,
        data: []const u8,
    ) Error!void {
        if (data.len == 0) return error.InvalidPostHandshakeCrypto;
        const next_offset = std.math.add(
            u64,
            crypto_offset.*,
            data.len,
        ) catch return error.InvalidPostHandshakeCrypto;
        const crypto = quic.Frame{ .crypto = .{
            .offset = crypto_offset.*,
            .data = data,
        } };
        const frames_with_done = [_]quic.Frame{
            crypto,
            .{ .handshake_done = {} },
        };
        const frames = if (self.handshake_status.needsHandshakeDone())
            frames_with_done[0..]
        else
            @as([]const quic.Frame, @as(*const [1]quic.Frame, &crypto));
        try self.sendTrackedFramesEcnAtUnchecked(
            frames,
            .not_ect,
            self.monotonicNowNs(),
        );
        crypto_offset.* = next_offset;
    }

    /// Send one frame slice per QUIC packet through a stateful socket batch.
    ///
    /// Pacing can split the input into several batches transparently. Flow or
    /// congestion exhaustion remains observable, as with repeated `send`
    /// calls, because this compact connection does not own an application send
    /// queue that could wait for MAX_DATA or ACK processing.
    pub fn sendMany(
        self: *Connection,
        packets: []const []const quic.Frame,
    ) Error!void {
        var offset: usize = 0;
        while (offset < packets.len) {
            const now_ns = self.monotonicNowNs();
            const result = self.sendManyProgressAt(
                packets[offset..],
                now_ns,
            ) catch |err| switch (err) {
                error.PacingLimited => {
                    try self.waitForPacing(now_ns);
                    continue;
                },
                else => return err,
            };
            if (result.protected_count == 0) return error.MissingFrame;
            offset += result.protected_count;
            if (result.send_error) |err| return err;
            if (result.sent_count != result.protected_count) {
                return error.Unexpected;
            }
            if (offset < packets.len and
                self.pacing_blocked_until_ns != null)
            {
                try self.waitForPacing(now_ns);
            }
        }
    }

    /// Submit one stateful batch using the connection's monotonic clock.
    ///
    /// Blocking protocol adapters need explicit prefix progress but should not
    /// pass a null send timestamp: recovery would then have no PTO time base
    /// for the newly sent packets. Deterministic tests can keep using the
    /// timestamped `sendManyProgressAt` variant.
    pub fn sendManyProgress(
        self: *Connection,
        packets: []const []const quic.Frame,
    ) Error!ConnectionBatchSendResult {
        return self.sendManyProgressAt(packets, self.monotonicNowNs());
    }

    /// Bound the actual send task and publish its protected/visible prefix on
    /// every return path. Packet numbers and recovery state are settled before
    /// a timeout/cancellation error is returned to the caller.
    pub fn sendManyProgressWithDeadline(self: *Connection, packets: []const []const quic.Frame, progress: *ConnectionBatchSendResult, deadline: std.Io.Clock.Timestamp) send_deadline.Error!void {
        return send_deadline.many(self, packets, progress, deadline);
    }

    /// Relative-budget counterpart with the same prefix and packet-number
    /// contract. Reject a non-positive timeout before any protection or send.
    pub fn sendManyProgressWithTimeout(self: *Connection, packets: []const []const quic.Frame, progress: *ConnectionBatchSendResult, timeout: std.Io.Duration) send_deadline.Error!void {
        progress.* = .{ .sent_count = 0, .protected_count = 0 };
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendManyProgressWithDeadline(packets, progress, .fromNow(self.endpoint.io, .{ .clock = .awake, .raw = timeout }));
    }

    /// One transactional packet under an absolute awake deadline. A complete
    /// socket commit that races expiry succeeds; canceled unsent work expires.
    pub fn trySendWithDeadline(self: *Connection, frames: []const quic.Frame, deadline: std.Io.Clock.Timestamp) send_deadline.Error!void {
        return send_deadline.one(self, frames, deadline);
    }

    pub fn trySendWithTimeout(self: *Connection, frames: []const quic.Frame, timeout: std.Io.Duration) send_deadline.Error!void {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.trySendWithDeadline(frames, .fromNow(self.endpoint.io, .{ .clock = .awake, .raw = timeout }));
    }

    /// Protect and submit one stateful packet batch with explicit progress.
    ///
    /// All fallible transport bookkeeping is completed before the socket call.
    /// On a partial send, recovery, congestion, flow-control, pacing, and
    /// highest-stream-offset state retain only the socket-visible prefix. AEAD
    /// usage and packet numbers retain the entire protected batch.
    pub fn sendManyProgressAt(
        self: *Connection,
        packets: []const []const quic.Frame,
        sent_time_ns: ?u64,
    ) Error!ConnectionBatchSendResult {
        return self.sendManyProgressAtImpl(
            false,
            packets,
            &.{},
            sent_time_ns,
            &self.path0,
            self.pmtu_path_epoch,
        ) catch |err| switch (err) {
            error.MultipathControlPending => unreachable,
            else => |other| return other,
        };
    }

    /// RFC 9000 §9.1 probing frames may use an unvalidated path; every other
    /// frame must wait until path validation succeeds.
    fn framesArePathProbing(frames: []const quic.Frame) bool {
        for (frames) |frame| switch (frame) {
            .padding, .path_challenge, .path_response => {},
            else => return false,
        };
        return true;
    }

    /// Submit one stateful batch on an RFC 10069 path above the initial path.
    ///
    /// The batch uses the path's packet number space, PPN nonce, congestion,
    /// pacer, RTT, ECN, recovery queue and remote address. Path 0 keeps the
    /// existing `sendMany` behavior. Until the path is validated only probing
    /// frames are accepted.
    pub fn sendManyOnPath(
        self: *Connection,
        path_id: u32,
        packets: []const []const quic.Frame,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        if (path_id == 0) return self.sendMany(packets);
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        if (path.abandoned) return error.PathAbandoned;
        if (!path.validated) {
            for (packets) |frames| {
                if (!framesArePathProbing(frames)) {
                    return error.PathNotValidated;
                }
            }
        }
        var offset: usize = 0;
        while (offset < packets.len) {
            const now_ns = self.monotonicNowNs();
            const result = self.sendManyProgressAtImpl(
                false,
                packets[offset..],
                &.{},
                now_ns,
                path,
                0,
            ) catch |err| switch (err) {
                error.PacingLimited => {
                    try self.waitForPacing(now_ns);
                    continue;
                },
                else => return err,
            };
            if (result.protected_count == 0) return error.MissingFrame;
            offset += result.protected_count;
            if (result.send_error) |err| return err;
            if (result.sent_count != result.protected_count) {
                return error.Unexpected;
            }
            if (offset < packets.len and
                self.pacing_blocked_until_ns != null)
            {
                try self.waitForPacing(now_ns);
            }
        }
    }

    /// Batched per-path send with the same prefix-progress contract as
    /// `sendManyProgressAt`. Path 0 delegates to the existing batch path.
    pub fn sendManyProgressOnPath(
        self: *Connection,
        path_id: u32,
        packets: []const []const quic.Frame,
        sent_time_ns: ?u64,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!ConnectionBatchSendResult {
        if (path_id == 0) return self.sendManyProgressAt(packets, sent_time_ns);
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        if (path.abandoned) return error.PathAbandoned;
        if (!path.validated) {
            for (packets) |frames| {
                if (!framesArePathProbing(frames)) {
                    return error.PathNotValidated;
                }
            }
        }
        return self.sendManyProgressAtImpl(
            false,
            packets,
            &.{},
            sent_time_ns,
            path,
            0,
        );
    }

    fn sendDatagramPacketsProgressAt(
        self: *Connection,
        packets: []const []const quic.Frame,
        payload_lens: []const usize,
        sent_time_ns: ?u64,
    ) Error!ConnectionBatchSendResult {
        std.debug.assert(payload_lens.len == packets.len);
        return self.sendManyProgressAtImpl(
            true,
            packets,
            payload_lens,
            sent_time_ns,
            &self.path0,
            self.pmtu_path_epoch,
        ) catch |err| switch (err) {
            error.MultipathControlPending => unreachable,
            else => |other| return other,
        };
    }

    fn sendManyProgressAtImpl(
        self: *Connection,
        comptime pure_datagrams: bool,
        packets: []const []const quic.Frame,
        payload_lens: []const usize,
        sent_time_ns: ?u64,
        path: *quic.path.State,
        path_epoch: u32,
    ) (Error || error{MultipathControlPending})!ConnectionBatchSendResult {
        if (packets.len == 0) {
            return .{ .sent_count = 0, .protected_count = 0 };
        }
        self.pacing_blocked_until_ns = null;
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        if (path.space.path_id == 0 and self.path0.abandoned) {
            return error.PathAbandoned;
        }
        const now_ns = sent_time_ns orelse self.monotonicNowNs();
        // Route the first application packet through the single-packet path
        // while HANDSHAKE_DONE is unsent. It appends the control frame after
        // the caller's frames, preserving application order, and later calls
        // retain normal GSO/sendmmsg batching. Extra paths defer instead:
        // connection-wide control state stays on the initial path.
        if (self.handshake_status.needsHandshakeDone() or
            self.pending_ack_frequency_request != null)
        {
            if (path.space.path_id != 0) return error.MultipathControlPending;
            try self.sendWithEcnAtImpl(
                packets[0],
                self.autoEcnForFrames(packets[0]),
                now_ns,
                true,
            );
            return .{ .sent_count = 1, .protected_count = 1 };
        }
        try self.validateNextPacketNumberFor(path);

        const batch_limit = @min(packets.len, max_batch_packets);
        const confidentiality_limit = self.aeadConfidentialityLimit();
        const encrypted = self.send_key_generation_encrypted_packets;
        const needs_key_update = encrypted >= confidentiality_limit;
        const encryptable_u64 = if (!needs_key_update)
            confidentiality_limit - encrypted
        else blk: {
            if (confidentiality_limit == 0 or
                self.pending_key_update_ack_threshold != null)
            {
                try self.enterAeadLimitReached(
                    "confidentiality limit",
                    null,
                    false,
                );
                return error.AeadLimitReached;
            }
            break :blk confidentiality_limit;
        };
        const encryptable = @min(
            batch_limit,
            std.math.cast(usize, encryptable_u64) orelse batch_limit,
        );
        if (encryptable == 0) return error.AeadLimitReached;

        const last_packet_number = std.math.add(
            u64,
            path.space.next_packet_number,
            encryptable - 1,
        ) catch return error.InvalidPacketNumber;
        if (last_packet_number > quic.protection.max_packet_number) {
            return error.InvalidPacketNumber;
        }

        const PacketPreflight = struct {
            payload_len: usize,
            recovery_payload_len: usize,
            ack_eliciting: bool,
            in_flight: bool,
            auto_ecn_eligible: bool,
        };
        var preflight: [max_batch_packets]PacketPreflight = undefined;
        var stream_validation_stack: [16]SendStreamPreflightEntry = undefined;
        var stream_validation: std.ArrayList(SendStreamPreflightEntry) =
            .initBuffer(&stream_validation_stack);
        var stream_validation_allocated = false;
        defer if (stream_validation_allocated) {
            stream_validation.deinit(self.endpoint.allocator);
        };
        // Stream-limit checks can emit STREAMS_BLOCKED through the ordinary
        // one-packet path, so perform all of them while batch scratch is empty.
        // While walking those frames, cache the packet traits and payload size
        // needed later by pacing, recovery, and packet-number sizing. Stateful
        // batch sends are dominated by many small STREAM packets, so avoiding
        // separate ack-eliciting/in-flight/wire-length passes saves CPU without
        // changing any transport decisions.
        for (packets[0..encryptable], 0..) |frames, i| {
            if (frames.len == 0) return error.MissingFrame;
            if (comptime pure_datagrams) {
                preflight[i] = .{
                    .payload_len = payload_lens[i],
                    .recovery_payload_len = 0,
                    .ack_eliciting = true,
                    .in_flight = true,
                    .auto_ecn_eligible = true,
                };
                continue;
            }
            var traits: OutboundFrameTraits = .{};
            var payload_len: usize = 0;
            var recovery_payload_len: usize = 0;
            for (frames) |frame| {
                const current_retransmittable =
                    try self.validateOutboundFrameAndTraits(
                        frame,
                        &traits,
                    );
                if (frame == .reset_stream_at) try self.validateResetPrefixQueued(frame.reset_stream_at, packets[0 .. i + 1]);
                const frame_len = if (frame == .stream)
                    try (try self.validateStreamFrameForBatchSendAt(
                        frame.stream,
                        now_ns,
                        &stream_validation,
                        &stream_validation_allocated,
                    )).frameWireLen(frame.stream.data.len)
                else
                    try frame.wireLen();
                payload_len = std.math.add(
                    usize,
                    payload_len,
                    frame_len,
                ) catch return error.InvalidFrameLength;
                if (current_retransmittable) {
                    recovery_payload_len = std.math.add(
                        usize,
                        recovery_payload_len,
                        frame_len,
                    ) catch return error.InvalidFrameLength;
                }
            }
            preflight[i] = .{
                .payload_len = payload_len,
                .recovery_payload_len = recovery_payload_len,
                .ack_eliciting = traits.ack_eliciting,
                .in_flight = traits.in_flight,
                .auto_ecn_eligible = traits.autoEcnEligible(),
            };
        }

        const PreparedPacket = struct {
            frames: []const quic.Frame,
            packet_number: u64,
            packet_number_len: u8,
            payload_len: usize,
            recovery_payload_len: usize,
            packet_len: usize,
            ack_eliciting: bool,
            in_flight: bool,
            stream_bytes: u64,
        };
        var prepared: [max_batch_packets]PreparedPacket = undefined;
        std.debug.assert(self.send_batch_stream_scratch.items.len == 0);
        std.debug.assert(
            self.send_batch_packet_stream_scratch.items.len == 0,
        );
        const planned_streams = &self.send_batch_stream_scratch;
        defer planned_streams.clearRetainingCapacity();
        const packet_streams = &self.send_batch_packet_stream_scratch;
        defer packet_streams.clearRetainingCapacity();
        var simulated_pacer = path.pacer;
        const smoothed_rtt = path.rtt_stats.smoothedOrInitial();
        var next_pacing_deadline: ?u64 = null;
        var count: usize = 0;
        var total_stream_bytes: u64 = 0;
        var total_in_flight: usize = 0;
        var total_packet_len: usize = 0;
        const largest_acknowledged = path.space.sent.largestAcknowledged();
        const send_datagram_size = self.sendDatagramSizeFor(path);
        const congestion_available = path.congestion.available();
        const send_flow_available = self.send_flow.available();

        while (count < encryptable) {
            const frames = packets[count];
            const packet_preflight = preflight[count];
            const payload_len = packet_preflight.payload_len;
            const packet_number = path.space.next_packet_number + count;
            const packet_number_len =
                quic.protection.packetNumberLenForPayload(
                    packet_number,
                    largest_acknowledged,
                    payload_len,
                );
            const overhead = try quic.protection.shortPacketLen(.{
                .destination_connection_id = self.pathDestinationCid(path),
                .packet_number = packet_number,
                .packet_number_len = packet_number_len,
                .payload = &.{},
            });
            const packet_len = std.math.add(
                usize,
                overhead,
                payload_len,
            ) catch return error.InvalidPayloadLength;
            if (packet_len > send_datagram_size or
                packet_len > self.endpoint.limits.max_datagram_size)
            {
                return error.DatagramTooLarge;
            }

            const in_flight = packet_preflight.in_flight;
            if (in_flight) {
                if (simulated_pacer.deadlineAt(
                    now_ns,
                    packet_len,
                    path.congestion.congestion_window,
                    smoothed_rtt,
                )) |deadline| {
                    self.pacing_blocked_until_ns = deadline;
                    if (count == 0) return error.PacingLimited;
                    next_pacing_deadline = deadline;
                    break;
                }
                if (packet_len > congestion_available -
                    @min(congestion_available, total_in_flight))
                {
                    if (count == 0) return error.CongestionLimited;
                    break;
                }
            }

            const packet_stream_bytes: u64 = if (comptime pure_datagrams)
                0
            else stream_bytes: {
                packet_streams.clearRetainingCapacity();
                const stream_bytes = try self
                    .collectOutboundStreamCreditIncrements(
                    frames,
                    planned_streams.items,
                    packet_streams,
                );
                if (stream_bytes > send_flow_available -
                    @min(send_flow_available, total_stream_bytes))
                {
                    if (count == 0) {
                        try self.sendDataBlockedAt(now_ns);
                        return error.FlowControlBlocked;
                    }
                    break;
                }
                var blocked_stream_id: ?u64 = null;
                for (packet_streams.items) |credit| {
                    const planned = reservedStreamBytes(
                        planned_streams.items,
                        credit.stream_id,
                    );
                    const available = if (self.findSendStreamEntry(
                        credit.stream_id,
                    )) |entry|
                        entry.flow.available()
                    else
                        self.initialSendStreamDataLimit(credit.stream_id);
                    if (credit.bytes > available - @min(available, planned)) {
                        blocked_stream_id = credit.stream_id;
                        break;
                    }
                }
                if (blocked_stream_id) |stream_id| {
                    if (count == 0) {
                        try self.sendStreamDataBlockedAt(stream_id, now_ns);
                        return error.FlowControlBlocked;
                    }
                    break;
                }
                for (packet_streams.items) |credit| {
                    try addReservedStreamCredit(
                        planned_streams,
                        self.endpoint.allocator,
                        credit.stream_id,
                        credit.bytes,
                    );
                }
                break :stream_bytes stream_bytes;
            };
            prepared[count] = .{
                .frames = frames,
                .packet_number = packet_number,
                .packet_number_len = packet_number_len,
                .payload_len = payload_len,
                .recovery_payload_len = packet_preflight.recovery_payload_len,
                .packet_len = packet_len,
                .ack_eliciting = packet_preflight.ack_eliciting,
                .in_flight = in_flight,
                .stream_bytes = packet_stream_bytes,
            };
            total_stream_bytes += packet_stream_bytes;
            total_packet_len += packet_len;
            if (in_flight) {
                total_in_flight += packet_len;
                simulated_pacer.onPacketSentAt(
                    now_ns,
                    packet_len,
                    path.congestion.congestion_window,
                    smoothed_rtt,
                );
            }
            count += 1;
        }
        if (count == 0) return error.MissingFrame;
        // One socket-level traffic-class setting applies to this sendmmsg/GSO
        // submission. Mark the batch only when every packet that will
        // actually be submitted is eligible; later input outside this paced
        // prefix must not suppress ECN for the current batch.
        var batch_auto_ecn_eligible = true;
        for (preflight[0..count]) |packet| {
            batch_auto_ecn_eligible = batch_auto_ecn_eligible and
                packet.auto_ecn_eligible;
        }
        const batch_ecn: quic.packet_space.EcnCodepoint =
            if (batch_auto_ecn_eligible and path.ecn_path.mayMarkEct0())
                .ect0
            else
                .not_ect;

        try self.scratch.send_packet.ensureTotalCapacity(
            self.endpoint.allocator,
            total_packet_len,
        );
        if (comptime !pure_datagrams) for (planned_streams.items) |credit| {
            _ = try self.sendStreamEntry(credit.stream_id);
        };

        var connection_flow_reserved = false;
        var reserved_stream_count: usize = 0;
        errdefer {
            if (connection_flow_reserved) {
                self.send_flow.used -|= total_stream_bytes;
            }
            for (planned_streams.items[0..reserved_stream_count]) |credit| {
                const entry =
                    self.findSendStreamEntry(credit.stream_id) orelse continue;
                entry.flow.used -|= credit.bytes;
            }
        }
        if (total_stream_bytes != 0) {
            try self.send_flow.reserve(total_stream_bytes);
            connection_flow_reserved = true;
        }
        for (planned_streams.items) |credit| {
            const entry = self.findSendStreamEntry(credit.stream_id).?;
            try entry.flow.reserve(credit.bytes);
            reserved_stream_count += 1;
        }

        var congestion_reserved = false;
        errdefer if (congestion_reserved) {
            path.congestion.discard(total_in_flight);
        };
        if (total_in_flight != 0) {
            try path.congestion.reserve(total_in_flight);
        }
        congestion_reserved = true;

        var tracked_recovery_packets: [max_batch_packets]u64 = undefined;
        var tracked_recovery_count: usize = 0;
        errdefer for (tracked_recovery_packets[0..tracked_recovery_count]) |packet_number| {
            _ = path.recovery.forgetPacketNumber(packet_number);
        };
        var tracked_sent_count: usize = 0;
        errdefer for (prepared[0..tracked_sent_count]) |packet| {
            _ = path.space.sent.forget(packet.packet_number);
        };

        try self.reserveAntiAmplificationFor(path, total_packet_len);
        var anti_amplification_reserved = true;
        errdefer if (anti_amplification_reserved) {
            self.releaseAntiAmplificationFor(path, total_packet_len);
        };

        if (needs_key_update) {
            try self.prepareAeadForEncryption(
                path.space.next_packet_number,
                now_ns,
            );
        }
        self.scratch.send_packet.items.len =
            self.scratch.send_packet.capacity;
        defer self.scratch.send_packet.items.len = 0;
        var datagrams: [max_batch_packets][]const u8 = undefined;
        var packet_offset: usize = 0;
        var protected_count: usize = 0;
        errdefer if (protected_count != 0) {
            path.space.next_packet_number += protected_count;
            if (needs_key_update) {
                self.pending_key_update_ack_threshold =
                    path.space.next_packet_number;
            }
        };
        for (prepared[0..count], 0..) |packet, i| {
            const packet_storage = self.scratch.send_packet.items[packet_offset..][0..packet.packet_len];
            const payload_offset = 1 + self.pathDestinationCid(path).len + @as(usize, packet.packet_number_len);
            const payload = packet_storage[payload_offset..][0..packet.payload_len];
            const recovery_payload: ?[]const u8 = if (comptime pure_datagrams)
                null
            else blk: {
                if (packet.recovery_payload_len != 0) {
                    // Encode once into stable recovery ownership, then copy
                    // those bytes directly through AEAD when the full packet
                    // is retransmittable. RFC 9221 DATAGRAM bytes are omitted
                    // from this stable payload.
                    const tracked = try path.recovery
                        .trackSentUninitializedWithFrames(
                        packet.packet_number,
                        packet.recovery_payload_len,
                        packet.frames,
                    );
                    tracked_recovery_packets[tracked_recovery_count] =
                        packet.packet_number;
                    tracked_recovery_count += 1;
                    var payload_list = std.ArrayList(u8).initBuffer(
                        tracked.payload,
                    );
                    try writeRetransmittableFramesAssumeCapacity(
                        &payload_list,
                        packet.frames,
                        packet.recovery_payload_len == packet.payload_len,
                    );
                    std.debug.assert(
                        payload_list.items.len ==
                            packet.recovery_payload_len,
                    );
                    break :blk tracked.payload;
                }
                break :blk null;
            };
            if (recovery_payload == null or
                packet.recovery_payload_len != packet.payload_len)
            {
                var payload_list = std.ArrayList(u8).initBuffer(payload);
                for (packet.frames) |frame| {
                    try frame.writeAssumeCapacity(&payload_list);
                }
                std.debug.assert(payload_list.items.len == packet.payload_len);
            }
            try path.space.sent.sentInFlightAtWithDatagramSizeAndPathEpoch(
                packet.packet_number,
                packet.ack_eliciting,
                packet.in_flight,
                packet.packet_len,
                packet.packet_len,
                batch_ecn,
                now_ns,
                path_epoch,
            );
            tracked_sent_count += 1;

            const packet_options: quic.protection.ShortPacketOptions = .{
                .destination_connection_id = self.pathDestinationCid(path),
                .packet_number = packet.packet_number,
                .packet_number_len = packet.packet_number_len,
                .fixed_bit = self.nextFixedBit(),
                .spin_bit = self.nextSpinBit(),
                .key_phase = self.send_key_phase.currentKeyPhase(),
                .payload = if (recovery_payload != null and
                    packet.recovery_payload_len == packet.payload_len)
                    recovery_payload.?
                else
                    payload,
            };
            const sealed = if (recovery_payload != null and
                packet.recovery_payload_len == packet.payload_len)
                try self.sealCurrentShortPacketInto(
                    packet_storage,
                    packet_options,
                    path.space.path_id,
                )
            else
                try self.sealCurrentShortPacketInPlace(
                    packet_storage,
                    packet_options,
                    path.space.path_id,
                );
            self.recordPacketEncrypted();
            protected_count += 1;
            datagrams[i] = sealed;
            packet_offset += sealed.len;
        }

        const path_peer = path.peer orelse self.config.peer;
        const path_endpoint = self.pathSendEndpoint(path);
        const send_result = path_endpoint.sendManyBytesProgressWithEcn(
            path_peer,
            datagrams[0..count],
            batch_ecn,
        ) catch |err| switch (err) {
            error.EcnUnavailable => if (self.handleAutomaticEcnUnavailable(batch_ecn)) blk: {
                for (prepared[0..count]) |packet| {
                    std.debug.assert(
                        path.space.sent.rewritePacketEcn(packet.packet_number, .not_ect),
                    );
                }
                break :blk try path_endpoint.sendManyBytesProgressWithEcn(
                    path_peer,
                    datagrams[0..count],
                    .not_ect,
                );
            } else return err,
            else => return err,
        };
        std.debug.assert(send_result.sent_count <= count);

        var sent_packet_len: usize = 0;
        var sent_in_flight: usize = 0;
        var sent_stream_bytes: u64 = 0;
        for (planned_streams.items) |*credit| {
            const entry = self.findSendStreamEntry(credit.stream_id) orelse
                continue;
            var sent_highest_end = entry.highest_sent_end;
            for (prepared[0..send_result.sent_count]) |packet| {
                for (packet.frames) |frame| {
                    if (frame != .stream or
                        frame.stream.stream_id != credit.stream_id) continue;
                    sent_highest_end = @max(
                        sent_highest_end,
                        streamFrameEnd(frame.stream) catch unreachable,
                    );
                }
            }
            credit.committed_bytes = @min(
                credit.bytes,
                sent_highest_end -| entry.highest_sent_end,
            );
        }
        for (prepared[0..send_result.sent_count]) |packet| {
            self.noteOneRttPacketSent(
                path,
                packet.packet_number,
                packet.packet_len,
                now_ns,
                packet.ack_eliciting,
            );
            sent_packet_len += packet.packet_len;
            sent_stream_bytes += packet.stream_bytes;
            if (packet.in_flight) {
                sent_in_flight += packet.packet_len;
                path.pacer.onPacketSentAt(
                    now_ns,
                    packet.packet_len,
                    path.congestion.congestion_window,
                    smoothed_rtt,
                );
                path.congestion.onPacketSent(packet.packet_number);
            }
            if (comptime !pure_datagrams) {
                self.noteSentStreams(packet.frames);
                self.notePeerKeyUpdateAckSent(packet.frames);
                self.noteAckFrequencySent(
                    packet.frames,
                    packet.packet_number,
                    path,
                );
            }
        }
        self.releaseAntiAmplificationFor(
            path,
            total_packet_len - sent_packet_len,
        );
        anti_amplification_reserved = false;
        path.congestion.discard(total_in_flight - sent_in_flight);
        congestion_reserved = false;

        self.send_flow.used -|= total_stream_bytes - sent_stream_bytes;
        for (planned_streams.items) |credit| {
            const entry = self.findSendStreamEntry(credit.stream_id) orelse
                continue;
            entry.flow.used -|= credit.bytes - credit.committed_bytes;
        }
        for (prepared[send_result.sent_count..count]) |packet| {
            _ = path.recovery.forgetPacketNumber(packet.packet_number);
            _ = path.space.sent.forget(packet.packet_number);
        }
        connection_flow_reserved = false;
        reserved_stream_count = 0;
        tracked_recovery_count = 0;
        tracked_sent_count = 0;

        // Protection itself consumes the nonce even if sendmmsg accepts only a
        // prefix. QUIC permits packet-number gaps, so skip the unsent suffix.
        path.space.next_packet_number += protected_count;
        protected_count = 0;
        if (needs_key_update and send_result.sent_count == 0) {
            self.pending_key_update_ack_threshold =
                path.space.next_packet_number;
        }
        self.pacing_blocked_until_ns = next_pacing_deadline;
        return .{
            .sent_count = send_result.sent_count,
            .protected_count = count,
            .send_error = send_result.send_error,
        };
    }

    pub fn sendWithEcn(self: *Connection, frames: []const quic.Frame, ecn: quic.packet_space.EcnCodepoint) Error!void {
        try self.sendWithEcnLoop(frames, ecn);
    }

    fn sendWithEcnLoop(
        self: *Connection,
        frames: []const quic.Frame,
        ecn: quic.packet_space.EcnCodepoint,
    ) Error!void {
        while (true) {
            const now_ns = self.monotonicNowNs();
            self.sendWithEcnAt(frames, ecn, now_ns) catch |err| switch (err) {
                error.PacingLimited => {
                    try self.waitForPacing(now_ns);
                    continue;
                },
                else => return err,
            };
            return;
        }
    }

    pub fn sendAt(self: *Connection, frames: []const quic.Frame, sent_time_ns: u64) Error!void {
        try self.sendAutomaticallyAt(frames, sent_time_ns);
    }

    pub fn sendWithEcnAt(self: *Connection, frames: []const quic.Frame, ecn: quic.packet_space.EcnCodepoint, sent_time_ns: ?u64) Error!void {
        try self.sendWithEcnAtImpl(frames, ecn, sent_time_ns, false);
    }

    /// Send one application packet on an RFC 10069 path.
    ///
    /// Path 0 keeps the existing `send` behavior. Extra paths must be
    /// registered with `addPath`; they use their own packet number space,
    /// congestion controller, pacer, RTT estimator, ECN state and recovery
    /// queue, and the RFC 10069 PPN nonce. Until path validation succeeds only
    /// probing frames are accepted. Connection-wide control state
    /// (HANDSHAKE_DONE and the ACK_FREQUENCY request) is injected on the
    /// initial path only, so an extra-path send defers while it is pending.
    pub fn sendOnPath(
        self: *Connection,
        path_id: u32,
        frames: []const quic.Frame,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        if (path_id == 0) return self.send(frames);
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        if (path.abandoned) return error.PathAbandoned;
        if (!path.validated and !framesArePathProbing(frames)) {
            return error.PathNotValidated;
        }
        if (self.handshake_status.needsHandshakeDone() or
            self.pending_ack_frequency_request != null)
        {
            return error.MultipathControlPending;
        }
        while (true) {
            const now_ns = self.monotonicNowNs();
            self.sendTrackedFramesEcnAtUncheckedWithTraits(
                frames,
                self.autoEcnForFramesOnPath(frames, path),
                now_ns,
                null,
                path,
                0,
            ) catch |err| switch (err) {
                error.PacingLimited => {
                    try self.waitForPacing(now_ns);
                    continue;
                },
                else => return err,
            };
            return;
        }
    }

    /// Start RFC 9000 path validation on an RFC 10069 path above the initial
    /// path. Sends a fresh PATH_CHALLENGE on that path; application frames
    /// are rejected until the peer echoes the challenge in a PATH_RESPONSE on
    /// the same path.
    pub fn sendPathChallengeOnPath(
        self: *Connection,
        path_id: u32,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        if (path_id == 0) return error.InvalidPathId;
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        return self.sendPathChallengeOnPathAt(path, self.monotonicNowNs());
    }

    /// Send one PATH_CHALLENGE for `path`, arm the RFC 9000 §8.2.4 retry
    /// deadline, and count the transmission. A failed send restores the
    /// previous challenge state so the attempt is not consumed.
    fn sendPathChallengeOnPathAt(
        self: *Connection,
        path: *quic.path.State,
        now_ns: u64,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        var challenge: [8]u8 = undefined;
        try secure_random.fill(self.endpoint.io, &challenge);
        const previous_challenge = path.challenge;
        const previous_transmissions = path.challenge_transmissions;
        const previous_deadline = path.challenge_deadline_ns;
        path.challenge = challenge;
        path.validated = false;
        const pto_ns = self.basePtoNanosFor(path);
        path.challenge_deadline_ns = std.math.add(
            u64,
            now_ns,
            pto_ns,
        ) catch std.math.maxInt(u64);
        const frames = [_]quic.Frame{.{ .path_challenge = .{
            .data = challenge,
        } }};
        // RFC 9000 §8.2.1 / RFC 10069 §3.1: a PATH_CHALLENGE datagram is
        // expanded to at least 1200 bytes so validation also proves the path
        // supports the QUIC minimum MTU.
        var padded: [2]quic.Frame = undefined;
        const send_frames = try self.padPathValidationFramesOnPath(
            path,
            &frames,
            &padded,
        );
        self.sendOnPath(path.space.path_id, send_frames) catch |err| {
            path.challenge = previous_challenge;
            path.challenge_transmissions = previous_transmissions;
            path.challenge_deadline_ns = previous_deadline;
            return err;
        };
        path.challenge_transmissions +|= 1;
    }

    /// Advertise an RFC 10069 PATH_STATUS for a path. `backup` asks the peer
    /// to keep the path for failover without scheduling ordinary traffic on
    /// it. Each path keeps its own monotonically increasing status sequence.
    pub fn sendPathStatus(
        self: *Connection,
        path_id: u32,
        status: quic.path.Status,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        path.local_status = status;
        path.local_status_sequence += 1;
        const frame = quic.Frame{ .path_status_backup = .{
            .path_id = path_id,
            .sequence_number = path.local_status_sequence,
        } };
        const frames = switch (status) {
            .backup => [_]quic.Frame{frame},
            .available => [_]quic.Frame{.{ .path_status_available = .{
                .path_id = path_id,
                .sequence_number = path.local_status_sequence,
            } }},
        };
        return self.sendOnPath(path_id, &frames);
    }

    /// Peer-requested RFC 10069 status for a path, or null when the path is
    /// unknown. Schedulers use this to keep backup paths out of rotation.
    pub fn pathStatus(
        self: *Connection,
        path_id: u32,
    ) ?quic.path.Status {
        const path = self.pathState(path_id) orelse return null;
        return path.peer_status;
    }

    /// Round-robin over path 0 and registered paths that can carry ordinary
    /// traffic. Skips unvalidated, abandoned and peer-requested backup paths;
    /// returns null when no path is eligible.
    pub fn nextSchedulablePath(self: *Connection) ?u32 {
        return self.path_scheduler.next(
            &self.path0,
            self.extra_paths.items,
        );
    }

    /// Issue and advertise a local connection ID bound to an RFC 10069 path.
    /// The peer uses this CID as the destination when sending on that path.
    pub fn sendPathNewConnectionId(
        self: *Connection,
        path_id: u32,
        connection_id: []const u8,
        stateless_reset_token: [16]u8,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        if (path_id == 0) return error.InvalidPathId;
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        if (path.abandoned) return error.PathAbandoned;
        // RFC 10069 section 3.2: proactively issue a CID for an unused path ID
        // before validation, so the peer can open the path with this CID.
        // Application frames on the path still require validation.
        if (connection_id.len == 0 or
            connection_id.len > quic.connection_id.max_connection_id_len)
        {
            return error.InvalidConnectionId;
        }
        // RFC 10069 §2.2: active_connection_id_limit applies per path.
        if (self.local_connection_ids.countPathCids(path_id) >=
            self.config.peer_active_connection_id_limit)
        {
            return error.ActiveConnectionIdLimit;
        }
        const sequence = try self.local_connection_ids.issueForPath(
            connection_id,
            stateless_reset_token,
            path_id,
        );
        const frames = [_]quic.Frame{.{ .path_new_connection_id = .{
            .path_id = path_id,
            .sequence_number = sequence,
            .retire_prior_to = 0,
            .connection_id = connection_id,
            .stateless_reset_token = stateless_reset_token,
        } }};
        // RFC 10069 section 3.2.1 sends this frame on an existing open path
        // (the path ID is frame metadata), so a CID for an unused path can be
        // pre-provisioned before that path is validated. A validated target
        // path keeps carrying its own CID frame.
        const send_path = if (path.validated)
            path_id
        else
            self.firstOpenPathId() orelse return error.PathAbandoned;
        return self.sendOnPath(send_path, &frames);
    }

    /// Raise the local RFC 10069 path-ID ceiling and advertise it with
    /// MAX_PATH_ID. The value may only increase (RFC 10069 §4.6); the limit is
    /// committed only after the frame is queued for delivery.
    pub fn sendMaxPathId(
        self: *Connection,
        maximum_path_id: u64,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        const current = self.local_max_path_id orelse
            return error.InvalidFrame;
        if (maximum_path_id > quic.max_path_id_value or
            maximum_path_id <= current)
        {
            return error.InvalidFrame;
        }
        const frames = [_]quic.Frame{.{ .max_path_id = .{
            .maximum_path_id = maximum_path_id,
        } }};
        const send_path = self.firstOpenPathId() orelse
            return error.PathAbandoned;
        try self.sendOnPath(send_path, &frames);
        self.local_max_path_id = maximum_path_id;
    }

    /// Current path-ID ceiling for paths this endpoint may open: the peer's
    /// initial_max_path_id raised by received MAX_PATH_ID frames.
    pub fn peerMaxPathId(self: *const Connection) ?u64 {
        return self.peer_max_path_id;
    }

    /// Current path-ID ceiling advertised to the peer: the local
    /// initial_max_path_id raised by `sendMaxPathId`.
    pub fn localMaxPathId(self: *const Connection) ?u64 {
        return self.local_max_path_id;
    }

    /// Open a locally initiated RFC 10069 path within the peer's current
    /// MAX_PATH_ID ceiling.
    pub fn openPath(
        self: *Connection,
        path_id: u32,
        peer: ?net.IpAddress,
    ) PathRegistryError!*quic.path.State {
        const limit = self.peer_max_path_id orelse
            return error.MultipathNotNegotiated;
        return self.addPath(path_id, limit, peer);
    }

    /// Register a peer-initiated RFC 10069 path within the local MAX_PATH_ID
    /// ceiling this endpoint advertised.
    pub fn acceptPath(
        self: *Connection,
        path_id: u32,
        peer: ?net.IpAddress,
    ) PathRegistryError!*quic.path.State {
        const limit = self.local_max_path_id orelse
            return error.MultipathNotNegotiated;
        return self.addPath(path_id, limit, peer);
    }

    /// Latest PATHS_BLOCKED maximum reported by the peer, or null.
    pub fn peerPathsBlocked(self: *const Connection) ?u64 {
        return self.peer_paths_blocked;
    }

    /// Latest PATH_CIDS_BLOCKED report from the peer, or null.
    pub fn peerPathCidsBlocked(
        self: *const Connection,
    ) ?quic.PathCidsBlockedFrame {
        return self.peer_path_cids_blocked;
    }

    /// Tell the peer that locally initiated paths are blocked by its current
    /// MAX_PATH_ID ceiling (RFC 10069 §4.7, informational).
    pub fn sendPathsBlocked(
        self: *Connection,
        maximum_path_id: u64,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        const frames = [_]quic.Frame{.{ .paths_blocked = .{
            .maximum_path_id = maximum_path_id,
        } }};
        const send_path = self.firstOpenPathId() orelse
            return error.PathAbandoned;
        try self.sendOnPath(send_path, &frames);
    }

    /// Tell the peer that no unused connection ID is available for a path
    /// (RFC 10069 §4.7, informational).
    pub fn sendPathCidsBlocked(
        self: *Connection,
        path_id: u32,
        next_sequence_number: u64,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        const frames = [_]quic.Frame{.{ .path_cids_blocked = .{
            .path_id = path_id,
            .next_sequence_number = next_sequence_number,
        } }};
        const send_path = self.firstOpenPathId() orelse
            return error.PathAbandoned;
        try self.sendOnPath(send_path, &frames);
    }

    /// Store a peer PATH_NEW_CONNECTION_ID as this path's destination CID.
    /// CIDs stay connection-unique, sequences are per path, and stale
    /// sequence numbers are ignored.
    fn receivePathNewConnectionId(
        self: *Connection,
        frame: quic.PathNewConnectionIdFrame,
    ) Error!void {
        const id = std.math.cast(u32, frame.path_id) orelse return;
        const target = self.pathState(id) orelse return;
        if (target.abandoned) return;
        if (frame.connection_id.len == 0 or
            frame.connection_id.len > quic.connection_id.max_connection_id_len)
        {
            return error.InvalidFrame;
        }
        if (frame.retire_prior_to > frame.sequence_number) {
            return error.InvalidFrame;
        }
        if (std.mem.eql(
            u8,
            frame.connection_id,
            self.config.peer_connection_id,
        )) return error.DuplicateConnectionId;
        for (self.extra_paths.items) |*path| {
            if (path == target) continue;
            const existing = path.peerConnectionId();
            if (existing.len != 0 and
                std.mem.eql(u8, existing, frame.connection_id))
            {
                return error.DuplicateConnectionId;
            }
        }
        if (target.peer_cid_sequence) |last| {
            if (frame.sequence_number <= last) return;
            // RFC 9000 §5.1.2 applies per path (RFC 10069 §4.4): a Retire
            // Prior To above the replaced CID's sequence requires the
            // receiver to retire it. Any CID this endpoint stops using may
            // also be retired voluntarily, but doing that on every rotation
            // can ping-pong with peers that replace retired CIDs, so only
            // the mandatory case sends the frame.
            if (frame.retire_prior_to > last) {
                self.sendPathRetireConnectionId(id, last) catch |err| switch (err) {
                    error.PacingLimited,
                    error.MultipathControlPending,
                    error.PathNotValidated,
                    error.PathAbandoned,
                    => {},
                    else => return @errorCast(err),
                };
            }
        }
        target.peer_cid_sequence = frame.sequence_number;
        target.peer_connection_id_len = @intCast(frame.connection_id.len);
        @memcpy(
            target.peer_connection_id[0..frame.connection_id.len],
            frame.connection_id,
        );
    }

    /// Retire one of the peer's path-bound CIDs (the peer issued it with
    /// PATH_NEW_CONNECTION_ID for this path). Sent on the first open path,
    /// since PATH_RETIRE_CONNECTION_ID may travel on any path.
    pub fn sendPathRetireConnectionId(
        self: *Connection,
        path_id: u32,
        sequence_number: u64,
    ) (Error || error{ MultipathControlPending, InvalidPathId })!void {
        if (self.pathState(path_id) == null) return error.InvalidPathId;
        const frames = [_]quic.Frame{.{ .path_retire_connection_id = .{
            .path_id = path_id,
            .sequence_number = sequence_number,
        } }};
        const send_path = self.firstOpenPathId() orelse
            return error.PathAbandoned;
        return self.sendOnPath(send_path, &frames);
    }

    /// Retire a local CID the peer no longer uses on this path. The sequence
    /// must be active and bound to the same path.
    fn receivePathRetireConnectionId(
        self: *Connection,
        frame: quic.PathRetireConnectionIdFrame,
    ) Error!void {
        const id = std.math.cast(u32, frame.path_id) orelse return;
        const target = self.pathState(id) orelse return;
        if (target.abandoned) return;
        if (self.local_connection_ids.pathIdForSequence(
            frame.sequence_number,
        )) |bound| {
            if (bound != id) return error.InvalidFrame;
        }
        try self.local_connection_ids.retireExceptPacketDestination(
            frame.sequence_number,
            null,
        );
    }

    /// Move retransmittable frames still pending on an abandoned path to an
    /// open path. The target's PTO retransmits the copied payload on its own
    /// packet-number space, so failover does not strand unacknowledged stream
    /// data (RFC 10069 §5.6 cross-path retransmission).
    fn migrateAbandonedPathRecovery(
        from: *quic.path.State,
        to: *quic.path.State,
    ) void {
        if (from == to) return;
        while (from.recovery.pendingCount() != 0) {
            const packet_number = to.space.next_packet_number;
            if (packet_number > quic.protection.max_packet_number) return;
            const moved = from.recovery.migrateFirstTo(
                &to.recovery,
                packet_number,
            ) catch return;
            if (!moved) return;
            // The synthetic number is never sealed; it only gives the target
            // queue an in-flight identity until its PTO probe resends the
            // payload under a real number.
            to.space.next_packet_number = packet_number + 1;
        }
    }

    /// Abandon an RFC 10069 path, including the initial path.
    ///
    /// RFC 10069 §3.4 recommends sending PATH_ABANDON on another open path,
    /// so the frame travels on the first open path and never on the path being
    /// abandoned. Afterwards the path refuses further sends and its
    /// peer-issued connection IDs are treated as immediately retired. Path 0
    /// can only be abandoned when another validated path exists.
    pub fn abandonPath(
        self: *Connection,
        path_id: u32,
        error_code: u64,
    ) (Error || error{InvalidPathId})!void {
        const frames = [_]quic.Frame{.{ .path_abandon = .{
            .path_id = path_id,
            .error_code = error_code,
        } }};
        if (path_id == 0) {
            if (self.path0.abandoned) return;
            const other = self.firstUsablePathId() orelse
                return error.InvalidPathId;
            try self.sendOnPath(other, &frames);
            self.path0.abandoned = true;
            self.path0.abandon_sent = true;
            self.path0.peer_connection_id_len = 0;
            if (self.firstUsablePathId()) |target_id| {
                if (self.pathState(target_id)) |target| {
                    migrateAbandonedPathRecovery(&self.path0, target);
                }
            }
            return;
        }
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        if (path.abandoned) return;
        const send_path = self.firstOpenPathId() orelse
            return error.InvalidPathId;
        try self.sendOnPath(send_path, &frames);
        path.abandoned = true;
        path.abandon_sent = true;
        path.peer_connection_id_len = 0;
        if (self.firstOpenPathId()) |target_id| {
            if (self.pathState(target_id)) |target| {
                migrateAbandonedPathRecovery(path, target);
            }
        }
    }

    /// Handle a received PATH_ABANDON. The path stops carrying packets; if we
    /// have not abandoned it ourselves, answer with PATH_ABANDON on another
    /// open path. Unknown paths and repeated frames for an already-abandoned
    /// path never trigger a second response.
    fn receivePathAbandon(
        self: *Connection,
        frame: quic.PathAbandonFrame,
    ) Error!void {
        const id = std.math.cast(u32, frame.path_id) orelse return;
        const response = [_]quic.Frame{.{ .path_abandon = .{
            .path_id = frame.path_id,
            .error_code = frame.error_code,
        } }};
        if (id == 0) {
            if (self.path0.abandoned) {
                // Repeated PATH_ABANDON: finish a response deferred while the
                // only other path was still unvalidated.
                self.path0.abandon_received = true;
                if (!self.path0.abandon_sent) {
                    if (self.firstUsablePathId()) |other| {
                        try self.sendOnPath(other, &response);
                        self.path0.abandon_sent = true;
                    }
                }
                return;
            }
            if (!self.hasOpenExtraPath()) {
                // RFC 10069 §3.4: PATH_ABANDON for the only open path closes
                // the connection; there is nowhere left to respond.
                self.path0.abandoned = true;
                self.path0.abandon_received = true;
                self.path0.peer_connection_id_len = 0;
                try self.closeTransportAt(
                    @intFromEnum(quic.TransportErrorCode.no_viable_path),
                    @intFromEnum(quic.FrameType.path_abandon),
                    "initial path abandoned",
                    nsToMs(self.monotonicNowNs()),
                    null,
                );
                return;
            }
            if (!self.path0.abandon_sent) {
                // Another path exists but may not be validated yet; a later
                // retransmission of PATH_ABANDON completes the response.
                if (self.firstUsablePathId()) |other| {
                    try self.sendOnPath(other, &response);
                    self.path0.abandon_sent = true;
                }
            }
            self.path0.abandoned = true;
            self.path0.abandon_received = true;
            self.path0.peer_connection_id_len = 0;
            if (self.firstUsablePathId()) |target_id| {
                if (self.pathState(target_id)) |target| {
                    migrateAbandonedPathRecovery(&self.path0, target);
                }
            }
            return;
        }
        const target = self.pathState(id) orelse return;
        // A peer PATH_ABANDON after we already abandoned the path is the
        // peer's acknowledgement; never answer twice, but finish a response
        // that was deferred while no open path was available.
        if (target.abandoned) {
            target.abandon_received = true;
            if (!target.abandon_sent) {
                if (self.firstOpenPathId()) |send_path| {
                    try self.sendOnPath(send_path, &response);
                    target.abandon_sent = true;
                }
            }
            return;
        }
        if (!target.abandon_sent) {
            if (self.firstOpenPathId()) |send_path| {
                try self.sendOnPath(send_path, &response);
                target.abandon_sent = true;
            }
        }
        target.abandoned = true;
        target.abandon_received = true;
        target.peer_connection_id_len = 0;
        if (self.firstOpenPathId()) |send_path| {
            if (self.pathState(send_path)) |open| {
                migrateAbandonedPathRecovery(target, open);
            }
        }
    }

    /// RFC 10069 §4.6: MAX_PATH_ID raises the ceiling for paths this endpoint
    /// may open. Non-increasing values are ignored so loss and reordering
    /// cannot lower it.
    fn receiveMaxPathId(self: *Connection, frame: quic.PathIdFrame) Error!void {
        const current = self.peer_max_path_id orelse
            return error.InvalidFrame;
        if (frame.maximum_path_id <= current) return;
        self.peer_max_path_id = frame.maximum_path_id;
    }

    /// RFC 10069 §4.7: PATHS_BLOCKED reports the ceiling the peer hit. Keep a
    /// current report so the application can decide whether to raise
    /// MAX_PATH_ID; reports below the advertised ceiling are outdated.
    fn receivePathsBlocked(self: *Connection, frame: quic.PathIdFrame) void {
        const local_max = self.receiveMultipathLimit() orelse return;
        if (frame.maximum_path_id != local_max) return;
        if (self.peer_paths_blocked) |last| {
            if (frame.maximum_path_id <= last) return;
        }
        self.peer_paths_blocked = frame.maximum_path_id;
    }

    /// RFC 10069 §4.7: PATH_CIDS_BLOCKED reports that the peer ran out of
    /// unused connection IDs for a path. Informational; unknown or abandoned
    /// paths are ignored.
    fn receivePathCidsBlocked(
        self: *Connection,
        frame: quic.PathCidsBlockedFrame,
    ) void {
        const path_id = std.math.cast(u32, frame.path_id) orelse return;
        const target = self.pathState(path_id) orelse return;
        if (target.abandoned) return;
        if (self.peer_path_cids_blocked) |last| {
            if (last.path_id == frame.path_id and
                frame.next_sequence_number <= last.next_sequence_number)
            {
                return;
            }
        }
        self.peer_path_cids_blocked = frame;
    }

    fn receivePathStatus(
        self: *Connection,
        path_id: u64,
        sequence_number: u64,
        status: quic.path.Status,
    ) void {
        const id = std.math.cast(u32, path_id) orelse return;
        const target = self.pathState(id) orelse return;
        // RFC 10069 §3.4: multipath frames for an abandoned path are ignored.
        if (target.abandoned) return;
        if (target.peer_status_sequence) |last| {
            if (sequence_number <= last) return;
        }
        target.peer_status = status;
        target.peer_status_sequence = sequence_number;
    }

    fn sendWithEcnAtImpl(
        self: *Connection,
        frames: []const quic.Frame,
        ecn: quic.packet_space.EcnCodepoint,
        sent_time_ns: ?u64,
        automatic_ecn: bool,
    ) Error!void {
        if (frames.len != 0 and
            ((self.handshake_status.needsHandshakeDone() and
                !frame_traits.containsHandshakeDone(frames)) or
                (self.pending_ack_frequency_request != null and
                    !containsAckFrequency(frames))))
        {
            var stack: [pending_control_frame_stack_capacity]quic.Frame =
                undefined;
            const pending = try appendPendingControlFrames(
                self,
                &stack,
                frames,
            );
            defer if (pending.frames.ptr != stack[0..].ptr) {
                self.endpoint.allocator.free(pending.frames);
            };
            // Keep caller frames first so scheduling HANDSHAKE_DONE cannot
            // reorder the application's first 1-RTT frame.
            try self.sendWithEcnAtRaw(
                pending.frames,
                ecn,
                sent_time_ns,
                automatic_ecn,
            );
            self.noteAckFrequencySent(
                pending.frames,
                self.path0.space.next_packet_number - 1,
                &self.path0,
            );
            return;
        }
        try self.sendWithEcnAtRaw(frames, ecn, sent_time_ns, automatic_ecn);
        self.noteAckFrequencySent(
            frames,
            self.path0.space.next_packet_number - 1,
            &self.path0,
        );
    }

    fn sendWithEcnAtRaw(
        self: *Connection,
        frames: []const quic.Frame,
        ecn: quic.packet_space.EcnCodepoint,
        sent_time_ns: ?u64,
        automatic_ecn: bool,
    ) Error!void {
        self.pacing_blocked_until_ns = null;
        if (self.close_info != null or self.idle_timed_out) return error.ConnectionClosed;
        if (self.path0.abandoned) return error.PathAbandoned;
        // Preserve the legacy explicit-disable contract without coupling that
        // connection-global compatibility latch to automatic per-path ECN.
        if (!automatic_ecn and ecn != .not_ect and self.path0.space.sent.ecnDisabled()) {
            return error.EcnDisabled;
        }
        try self.validateNextPacketNumber();
        const validated_traits = try self.validateOutboundFrames(frames);
        const packet_streams = &self.send_batch_packet_stream_scratch;
        std.debug.assert(packet_streams.items.len == 0);
        defer packet_streams.clearRetainingCapacity();
        const stream_bytes = try self.collectOutboundStreamCredits(
            frames,
            packet_streams,
            sent_time_ns,
        );
        const prepared = try self.prepareFramesForSend(
            frames,
            sent_time_ns,
            validated_traits,
            &self.path0,
        );
        // Congestion reserve occurs again at the final packet commit, but its
        // capacity check must precede lazy STREAM state creation. Otherwise a
        // packet that can fit only the STREAM header returns
        // CongestionLimited after consuming a local stream ID/state slot.
        if (prepared.is_in_flight and
            prepared.packet_len > self.congestionAvailable())
        {
            return error.CongestionLimited;
        }
        const qlog_now_ns = sent_time_ns orelse self.monotonicNowNs();

        // Pacing preflight above is deliberately mutation-free. Once it
        // succeeds, materialize any new stream entries before flow-control
        // checks so MAX_STREAM_DATA can subsequently refer to a stream whose
        // first attempted write was flow-control blocked.
        for (packet_streams.items) |credit| {
            _ = try self.sendStreamEntry(credit.stream_id);
        }

        if (stream_bytes > self.send_flow.available()) {
            packet_streams.clearRetainingCapacity();
            try self.sendDataBlockedAt(sent_time_ns);
            return error.FlowControlBlocked;
        }
        for (packet_streams.items) |credit| {
            const available = if (self.findSendStreamEntry(credit.stream_id)) |entry|
                entry.flow.available()
            else
                self.initialSendStreamDataLimit(credit.stream_id);
            if (credit.bytes > available) {
                packet_streams.clearRetainingCapacity();
                try self.sendStreamDataBlockedAt(
                    credit.stream_id,
                    sent_time_ns,
                );
                return error.FlowControlBlocked;
            }
        }

        var reserved_connection: u64 = 0;
        var stack_reserved_streams: [16]ReservedStreamCredit = undefined;
        var reserved_streams: std.ArrayList(ReservedStreamCredit) =
            .initBuffer(&stack_reserved_streams);
        var reserved_streams_allocated = false;
        defer if (reserved_streams_allocated) {
            reserved_streams.deinit(self.endpoint.allocator);
        };
        errdefer {
            for (reserved_streams.items) |reserved| {
                if (self.findSendStreamEntry(reserved.stream_id)) |entry| {
                    entry.flow.used -|= reserved.bytes;
                }
            }
            self.send_flow.used -|= reserved_connection;
        }

        if (stream_bytes > 0) {
            try self.send_flow.reserve(stream_bytes);
            reserved_connection = stream_bytes;
        }
        for (packet_streams.items) |credit| {
            if (credit.bytes == 0) continue;
            const entry = (self.findSendStreamEntry(credit.stream_id) orelse unreachable);
            // Record a zero-sized reservation before mutating stream flow so an
            // allocator failure cannot leave `entry.flow.used` inflated.  Once
            // reserve succeeds, update the rollback byte count in place.
            try appendReservedStreamCredit(&reserved_streams, &reserved_streams_allocated, self.endpoint.allocator, .{
                .stream_id = credit.stream_id,
                .bytes = 0,
            });
            const reserved_index = reserved_streams.items.len - 1;
            try entry.flow.reserve(credit.bytes);
            reserved_streams.items[reserved_index].bytes = credit.bytes;
        }
        try self.sendPreparedFramesEcnAtUnchecked(
            prepared,
            ecn,
            sent_time_ns,
            automatic_ecn,
            &self.path0,
            self.pmtu_path_epoch,
            self.config.peer,
        );
        self.observePacketSent(
            qlog_now_ns,
            self.path0.space.next_packet_number - 1,
            prepared.packet_len,
            frames,
            0,
        );
        self.noteSentStreams(frames);
    }

    fn collectOutboundStreamCredits(
        self: *Connection,
        frames: []const quic.Frame,
        credits: *std.ArrayList(ReservedStreamCredit),
        sent_time_ns: ?u64,
    ) Error!u64 {
        std.debug.assert(credits.items.len == 0);
        errdefer credits.clearRetainingCapacity();
        var validation_stack: [16]SendStreamPreflightEntry = undefined;
        var validation: std.ArrayList(SendStreamPreflightEntry) =
            .initBuffer(&validation_stack);
        var validation_allocated = false;
        defer if (validation_allocated) {
            validation.deinit(self.endpoint.allocator);
        };
        for (frames) |frame| {
            if (frame != .stream) continue;
            _ = try self.validateStreamFrameForBatchSendAt(
                frame.stream,
                sent_time_ns,
                &validation,
                &validation_allocated,
            );
        }

        return self.collectOutboundStreamCreditIncrements(
            frames,
            &.{},
            credits,
        );
    }

    fn collectOutboundStreamCreditIncrements(
        self: *Connection,
        frames: []const quic.Frame,
        prior: []const ReservedStreamCredit,
        credits: *std.ArrayList(ReservedStreamCredit),
    ) Error!u64 {
        std.debug.assert(credits.items.len == 0);
        errdefer credits.clearRetainingCapacity();

        var connection_increment: u64 = 0;
        for (frames) |frame| {
            if (frame != .stream) continue;
            const base_highest_end = if (self.findSendStreamEntry(
                frame.stream.stream_id,
            )) |entry| entry.highest_sent_end else 0;
            const prior_increment = reservedStreamBytes(
                prior,
                frame.stream.stream_id,
            );
            const current_increment = reservedStreamBytes(
                credits.items,
                frame.stream.stream_id,
            );
            const planned_highest_end = std.math.add(
                u64,
                base_highest_end,
                std.math.add(
                    u64,
                    prior_increment,
                    current_increment,
                ) catch return error.InvalidFrameLength,
            ) catch return error.InvalidFrameLength;
            const end = try streamFrameEnd(frame.stream);
            try addReservedStreamCredit(
                credits,
                self.endpoint.allocator,
                frame.stream.stream_id,
                0,
            );
            if (end <= planned_highest_end) continue;
            const increment = end - planned_highest_end;
            try addReservedStreamCredit(
                credits,
                self.endpoint.allocator,
                frame.stream.stream_id,
                increment,
            );
            connection_increment = std.math.add(
                u64,
                connection_increment,
                increment,
            ) catch return error.InvalidFrameLength;
        }
        return connection_increment;
    }

    pub fn datagramSendEnabled(self: *const Connection) bool {
        return self.config.peer_max_datagram_frame_size != null;
    }

    pub fn datagramReceiveEnabled(self: *const Connection) bool {
        return self.config.local_max_datagram_frame_size != null;
    }

    pub fn datagramsEnabled(self: *const Connection) bool {
        return self.datagramSendEnabled() and self.datagramReceiveEnabled();
    }

    pub fn maxDatagramPayloadSize(self: *const Connection) ?usize {
        const frame_limit = self.config.peer_max_datagram_frame_size orelse return null;
        const datagram_size = self.currentSendDatagramSize();
        var candidate = maxDatagramPayloadForFrameSize(
            @min(frame_limit, datagram_size),
        ) orelse return null;
        // max_datagram_frame_size limits the DATAGRAM frame itself, whereas
        // the path MTU limits the complete protected QUIC packet. Account for
        // the short header, adaptive packet number, and AEAD tag so callers can
        // rely on this value instead of discovering a smaller bound at send().
        while (true) : (candidate -= 1) {
            const frame_size = datagramFrameWireSizeForLength(
                candidate,
                true,
            ) orelse return null;
            const packet_number_len =
                quic.protection.packetNumberLenForPayload(
                    self.path0.space.next_packet_number,
                    self.path0.space.sent.largestAcknowledged(),
                    frame_size,
                );
            const packet_overhead = 1 +
                self.config.peer_connection_id.len +
                @as(usize, packet_number_len) +
                quic.protection.aead_tag_len;
            if (frame_size <= datagram_size -| packet_overhead) {
                return candidate;
            }
            if (candidate == 0) return null;
        }
    }

    pub fn sendDatagram(self: *Connection, data: []const u8) Error!void {
        try self.validateDatagramSend(data);
        while (true) {
            const now_ns = self.monotonicNowNs();
            self.trySendDatagramAtValidated(data, now_ns) catch |err| switch (err) {
                error.PacingLimited => {
                    try self.waitForPacing(now_ns);
                    continue;
                },
                else => return err,
            };
            break;
        }
        self.datagrams_sent_count +|= 1;
    }

    /// Attempt one unreliable DATAGRAM send without sleeping or receiving.
    /// Event-loop owners can retry after congestion or the exposed pacing
    /// deadline while preserving exactly-once application accounting.
    pub fn trySendDatagram(self: *Connection, data: []const u8) Error!void {
        try self.validateDatagramSend(data);
        try self.trySendDatagramAtValidated(data, self.monotonicNowNs());
        self.datagrams_sent_count +|= 1;
    }

    /// Send one unreliable DATAGRAM, waiting for congestion credit for at
    /// most `timeout`. No application send queue is retained: timeout means
    /// this payload was not submitted and may be retried by the caller.
    pub fn sendDatagramWithTimeout(
        self: *Connection,
        data: []const u8,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendDatagramWithDeadline(data, .fromNow(
            self.endpoint.io,
            .{ .raw = timeout, .clock = .awake },
        ));
    }

    /// Send one unreliable DATAGRAM under a caller-owned absolute awake-clock
    /// deadline. While congestion-blocked, the connection remains the sole UDP
    /// owner and processes ACKs and transport timers before retrying. Pacing
    /// sleeps are admitted only when their scheduled wake precedes the same
    /// deadline. Received application frames remain queued in connection state.
    pub fn sendDatagramWithDeadline(
        self: *Connection,
        data: []const u8,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        while (true) {
            self.trySendDatagramWithDeadline(data, deadline) catch |err| switch (err) {
                error.CongestionLimited => {
                    try self.servicePacketServicingTimersDeadline(deadline);
                    continue;
                },
                else => |other| return other,
            };
            return;
        }
    }

    pub fn sendDatagrams(
        self: *Connection,
        payloads: []const []const u8,
        committed_count: *usize,
    ) Error!void {
        committed_count.* = 0;
        try self.validateDatagrams(payloads);
        while (committed_count.* < payloads.len) {
            var batch_committed: usize = 0;
            self.trySendDatagramsValidated(
                payloads[committed_count.*..],
                &batch_committed,
            ) catch |err| {
                committed_count.* += batch_committed;
                switch (err) {
                    error.CongestionLimited => {
                        try self.servicePacketServicingTimers();
                        continue;
                    },
                    error.PacingLimited => {
                        try self.waitForPacingAvailability();
                        continue;
                    },
                    else => |other| return other,
                }
            };
            if (batch_committed == 0) return error.Unexpected;
            committed_count.* += batch_committed;
        }
    }

    /// Send an ordered batch of unreliable DATAGRAM payloads under one
    /// absolute awake-clock deadline. Payloads are packed into QUIC packets
    /// up to the path-MTU and configured frame-count limits. Every payload and
    /// required packet number is validated before the first packet is emitted.
    /// `committed_count` reports the logical payload prefix accepted by the
    /// socket, even when encryption consumed more packet numbers during a
    /// partial batch submission.
    pub fn sendDatagramsWithTimeout(
        self: *Connection,
        payloads: []const []const u8,
        committed_count: *usize,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_count.* = 0;
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendDatagramsWithDeadline(
            payloads,
            committed_count,
            .fromNow(self.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    pub fn sendDatagramsWithDeadline(
        self: *Connection,
        payloads: []const []const u8,
        committed_count: *usize,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_count.* = 0;
        _ = try deadline_policy.usableAwake(self.endpoint.io, deadline);
        try self.validateDatagrams(payloads);

        while (committed_count.* < payloads.len) {
            _ = try deadline_policy.usableAwake(self.endpoint.io, deadline);
            var batch_committed: usize = 0;
            bounded_send.runVoid(self.endpoint.io, deadline, Connection.trySendDatagramsValidated, .{ self, payloads[committed_count.*..], &batch_committed }) catch |err| {
                committed_count.* += batch_committed;
                switch (err) {
                    error.CongestionLimited => {
                        try self.servicePacketServicingTimersDeadline(deadline);
                        continue;
                    },
                    error.PacingLimited => {
                        try self.waitForPacingAvailabilityWithDeadline(deadline);
                        continue;
                    },
                    else => |other| return other,
                }
            };
            if (batch_committed == 0) return error.Unexpected;
            committed_count.* += batch_committed;
        }
    }

    /// Submit at most one socket batch of unreliable DATAGRAM payloads. The
    /// output count is the socket-visible logical-payload prefix, including
    /// when the backend reports an error after accepting some packed packets.
    pub fn trySendDatagrams(
        self: *Connection,
        payloads: []const []const u8,
        committed_count: *usize,
    ) Error!void {
        committed_count.* = 0;
        if (payloads.len == 0) return;
        const batch_len = @min(max_batch_packets, payloads.len);
        try self.validateDatagrams(payloads[0..batch_len]);
        return self.trySendDatagramsValidated(payloads, committed_count);
    }

    /// Submit one bounded DATAGRAM window without reading peer packets or
    /// waiting for pacing. Progress is cleared before budget admission.
    pub fn trySendDatagramsWithDeadline(self: *Connection, payloads: []const []const u8, committed_count: *usize, deadline: std.Io.Clock.Timestamp) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_count.* = 0;
        return bounded_send.runVoid(self.endpoint.io, deadline, Connection.trySendDatagrams, .{ self, payloads, committed_count });
    }

    pub fn trySendDatagramsWithTimeout(self: *Connection, payloads: []const []const u8, committed_count: *usize, timeout: std.Io.Duration) (Error || quic.runtime.ReceiveTimeoutError)!void {
        committed_count.* = 0;
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.trySendDatagramsWithDeadline(payloads, committed_count, .fromNow(self.endpoint.io, .{ .clock = .awake, .raw = timeout }));
    }

    pub fn validateDatagrams(
        self: Connection,
        payloads: []const []const u8,
    ) Error!void {
        if (payloads.len == 0) return;
        const max_payload = self.maxDatagramPayloadSize() orelse
            return error.DatagramsNotEnabled;
        for (payloads) |payload| {
            if (payload.len > max_payload) return error.DatagramTooLarge;
        }
        if (!self.handshake_status.needsHandshakeDone() and
            self.pending_ack_frequency_request == null)
        {
            const last_packet_number = std.math.add(
                u64,
                self.path0.space.next_packet_number,
                payloads.len - 1,
            ) catch return error.InvalidPacketNumber;
            if (last_packet_number <= quic.protection.max_packet_number and
                quic.protection.packetNumberLen(
                    self.path0.space.next_packet_number,
                    self.path0.space.sent.largestAcknowledged(),
                ) == quic.protection.packetNumberLen(
                    last_packet_number,
                    self.path0.space.sent.largestAcknowledged(),
                ))
            {
                // At most one packet per payload is required. If even that
                // upper bound stays within one packet-number width, the
                // per-payload limit above proves every possible grouping fits.
                return;
            }
        }
        var payload_offset: usize = 0;
        var packet_offset: usize = 0;
        while (payload_offset < payloads.len) {
            const payload_end = payload_offset +
                @min(max_batch_packets, payloads.len - payload_offset);
            var frame_storage: [max_batch_packets]quic.Frame = undefined;
            var packets: [max_batch_packets][]const quic.Frame = undefined;
            var packet_payload_ends: [max_batch_packets]usize = undefined;
            var packet_payload_lens: [max_batch_packets]usize = undefined;
            const packet_count = try self.planDatagramPacketPrefix(
                payloads[payload_offset..payload_end],
                packet_offset,
                &frame_storage,
                &packets,
                &packet_payload_ends,
                &packet_payload_lens,
            );
            payload_offset = payload_end;
            packet_offset = std.math.add(
                usize,
                packet_offset,
                packet_count,
            ) catch return error.InvalidPacketNumber;
        }
    }

    fn trySendDatagramsValidated(
        self: *Connection,
        payloads: []const []const u8,
        committed_count: *usize,
    ) Error!void {
        committed_count.* = 0;
        if (payloads.len == 0) return;
        var frame_storage: [max_batch_packets]quic.Frame = undefined;
        var packets: [max_batch_packets][]const quic.Frame = undefined;
        var packet_payload_ends: [max_batch_packets]usize = undefined;
        var packet_payload_lens: [max_batch_packets]usize = undefined;
        const packet_count = try self.planDatagramPacketPrefix(
            payloads,
            0,
            &frame_storage,
            &packets,
            &packet_payload_ends,
            &packet_payload_lens,
        );
        const result = try self.sendDatagramPacketsProgressAt(
            packets[0..packet_count],
            packet_payload_lens[0..packet_count],
            self.monotonicNowNs(),
        );
        committed_count.* = if (result.sent_count == 0)
            0
        else
            packet_payload_ends[result.sent_count - 1];
        self.datagrams_sent_count +|= committed_count.*;
        if (result.send_error) |err| return err;
    }

    fn planDatagramPacketPrefix(
        self: Connection,
        payloads: []const []const u8,
        packet_offset: usize,
        frame_storage: *[max_batch_packets]quic.Frame,
        packets: *[max_batch_packets][]const quic.Frame,
        packet_payload_ends: *[max_batch_packets]usize,
        packet_payload_lens: *[max_batch_packets]usize,
    ) Error!usize {
        const payload_limit = @min(max_batch_packets, payloads.len);
        const packet_frame_limit = @max(
            @as(usize, 1),
            @min(max_batch_packets, self.config.max_frames_per_packet),
        );
        var payload_index: usize = 0;
        var packet_count: usize = 0;
        while (payload_index < payload_limit) {
            const frame_start = payload_index;
            var frame_count: usize = 0;
            var payload_len: usize = 0;
            while (payload_index < payload_limit and
                frame_count < packet_frame_limit)
            {
                frame_storage[payload_index] = .{ .datagram = .{
                    .data = payloads[payload_index],
                    .length_present = true,
                } };
                const frame_len = datagramFrameWireSizeForLength(
                    payloads[payload_index].len,
                    true,
                ) orelse return error.InvalidFrameLength;
                const candidate_payload_len = std.math.add(
                    usize,
                    payload_len,
                    frame_len,
                ) catch return error.InvalidFrameLength;
                const current_packet_offset = std.math.add(
                    usize,
                    packet_offset,
                    packet_count,
                ) catch return error.InvalidPacketNumber;
                const packet_len = if (current_packet_offset == 0 and
                    (self.handshake_status.needsHandshakeDone() or
                        self.pending_ack_frequency_request != null))
                    try self.packetLenForFramesAtOffset(
                        current_packet_offset,
                        frame_storage[frame_start .. payload_index + 1],
                    )
                else blk: {
                    const packet_number = std.math.add(
                        u64,
                        self.path0.space.next_packet_number,
                        current_packet_offset,
                    ) catch return error.InvalidPacketNumber;
                    if (packet_number > quic.protection.max_packet_number) {
                        return error.InvalidPacketNumber;
                    }
                    const packet_number_len =
                        quic.protection.packetNumberLenForPayload(
                            packet_number,
                            self.path0.space.sent.largestAcknowledged(),
                            candidate_payload_len,
                        );
                    break :blk try quic.protection.shortPacketLenForPayloadLen(
                        self.config.peer_connection_id.len,
                        packet_number,
                        packet_number_len,
                        candidate_payload_len,
                    );
                };
                if (packet_len > self.currentSendDatagramSize()) {
                    if (frame_count == 0) return error.DatagramTooLarge;
                    break;
                }
                payload_len = candidate_payload_len;
                payload_index += 1;
                frame_count += 1;
            }
            packets[packet_count] = frame_storage[frame_start..payload_index];
            packet_payload_ends[packet_count] = payload_index;
            packet_payload_lens[packet_count] = payload_len;
            packet_count += 1;
        }
        return packet_count;
    }

    /// Perform one DATAGRAM send attempt while bounding any pacing wait.
    /// Congestion exhaustion is returned to the caller without reading UDP so
    /// protocol adapters can drive their own packet router under the same
    /// deadline.
    /// Relative-timeout counterpart to `trySendDatagramWithDeadline`. A
    /// non-positive duration returns `Timeout` before DATAGRAM validation or
    /// any socket submission.
    pub fn trySendDatagramWithTimeout(
        self: *Connection,
        data: []const u8,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        return self.trySendDatagramWithDeadline(
            data,
            (try deadline_policy.fromTimeout(self.endpoint.io, timeout)).?,
        );
    }

    pub fn trySendDatagramWithDeadline(
        self: *Connection,
        data: []const u8,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (deadline.clock != .awake or
            deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0)
        {
            return error.Timeout;
        }
        try self.validateDatagramSend(data);
        while (true) {
            const now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(deadline, now_ns)) {
                return error.Timeout;
            }
            bounded_send.runVoid(self.endpoint.io, deadline, Connection.trySendDatagramAtValidated, .{ self, data, now_ns }) catch |err| switch (err) {
                error.PacingLimited => {
                    const pacing_deadline =
                        self.pacing_blocked_until_ns orelse return err;
                    const caller_ns = std.math.cast(
                        u64,
                        deadline.raw.nanoseconds,
                    ) orelse std.math.maxInt(u64);
                    if (pacing_deadline >= caller_ns) return error.Timeout;
                    try self.waitForPacing(now_ns);
                    continue;
                },
                else => |other| return other,
            };
            self.datagrams_sent_count +|= 1;
            return;
        }
    }

    /// Send a validated DATAGRAM once, coalescing a delayed cumulative ACK
    /// when it fits. The fallback errors are produced before socket submission,
    /// so retrying the DATAGRAM alone cannot duplicate application data and
    /// leaves the ACK pending for its normal timer.
    fn trySendDatagramAtValidated(
        self: *Connection,
        data: []const u8,
        sent_time_ns: u64,
    ) Error!void {
        return datagram_send.sendOne(
            Error,
            self,
            data,
            self.ack_eliciting_since_last_ack != 0 or
                self.immediate_ack_requested,
            sent_time_ns,
        );
    }

    /// Relative-timeout counterpart to `trySendDatagramOnceWithDeadline`. A
    /// non-positive duration returns `Timeout` before any send attempt.
    pub fn trySendDatagramOnceWithTimeout(
        self: *Connection,
        data: []const u8,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        return self.trySendDatagramOnceWithDeadline(
            data,
            (try deadline_policy.fromTimeout(self.endpoint.io, timeout)).?,
        );
    }

    /// Perform exactly one DATAGRAM send attempt under a caller-owned
    /// deadline. Unlike `trySendDatagramWithDeadline`, pacing never sleeps:
    /// it returns `PacingLimited`, or `Timeout` when the earliest retry would
    /// already exhaust the caller's budget.
    pub fn trySendDatagramOnceWithDeadline(
        self: *Connection,
        data: []const u8,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (deadline.clock != .awake or
            deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0)
        {
            return error.Timeout;
        }
        bounded_send.runVoid(self.endpoint.io, deadline, Connection.trySendDatagram, .{ self, data }) catch |err| switch (err) {
            error.PacingLimited => {
                const pacing_deadline =
                    self.pacing_blocked_until_ns orelse return err;
                const caller_ns = std.math.cast(
                    u64,
                    deadline.raw.nanoseconds,
                ) orelse std.math.maxInt(u64);
                if (pacing_deadline >= caller_ns) return error.Timeout;
                return err;
            },
            else => |other| return other,
        };
    }

    fn validateDatagramSend(self: *const Connection, data: []const u8) Error!void {
        const max_payload = self.maxDatagramPayloadSize() orelse return error.DatagramsNotEnabled;
        if (data.len > max_payload) return error.DatagramTooLarge;
    }

    pub fn popDatagram(self: *Connection, out: []u8) Error!?[]u8 {
        return self.datagram_recv_queue.popInto(
            self.endpoint.allocator,
            out,
        ) catch error.DatagramBufferTooSmall;
    }

    /// Receive one unreliable DATAGRAM into caller storage. Queued payloads
    /// retain FIFO priority. When the queue is empty, the first fitting
    /// DATAGRAM in the next authenticated packet is copied directly from the
    /// decoded frame; later DATAGRAMs in that packet remain queued in order.
    pub fn receiveDatagram(self: *Connection, out: []u8) Error![]u8 {
        return self.receiveDatagramUntil(out, null) catch |err| switch (err) {
            error.Timeout => unreachable,
            else => |other| return @errorCast(other),
        };
    }

    pub fn receiveDatagramWithTimeout(
        self: *Connection,
        out: []u8,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)![]u8 {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.receiveDatagramWithDeadline(out, .fromNow(
            self.endpoint.io,
            .{ .raw = timeout, .clock = .awake },
        ));
    }

    pub fn receiveDatagramWithDeadline(
        self: *Connection,
        out: []u8,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)![]u8 {
        return self.receiveDatagramUntil(
            out,
            try deadline_policy.usableAwake(self.endpoint.io, deadline),
        );
    }

    /// Fill an arrival-ordered caller-owned batch of application DATAGRAM
    /// payloads. The transport drains queued payloads first, then consumes
    /// whole socket receive batches directly into the supplied buffers.
    /// `received_count` preserves the committed prefix on failure.
    pub fn receiveDatagrams(
        self: *Connection,
        outputs: [][]u8,
        received_count: *usize,
    ) Error!void {
        return datagram_receive.receiveManyUntil(
            Error,
            self,
            outputs,
            received_count,
            null,
        ) catch |err| switch (err) {
            error.Timeout => unreachable,
            else => |other| return @errorCast(other),
        };
    }

    /// Relative-timeout counterpart to `receiveDatagrams`.
    pub fn receiveDatagramsWithTimeout(
        self: *Connection,
        outputs: [][]u8,
        received_count: *usize,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        received_count.* = 0;
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.receiveDatagramsWithDeadline(
            outputs,
            received_count,
            .fromNow(self.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
        );
    }

    /// Absolute-deadline counterpart to `receiveDatagrams`.
    pub fn receiveDatagramsWithDeadline(
        self: *Connection,
        outputs: [][]u8,
        received_count: *usize,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        received_count.* = 0;
        return datagram_receive.receiveManyUntil(
            Error,
            self,
            outputs,
            received_count,
            try deadline_policy.usableAwake(self.endpoint.io, deadline),
        );
    }

    /// Receive and apply one socket batch, invoking `visitor` for every QUIC
    /// DATAGRAM payload without copying it into the connection queue or an
    /// application buffer. Each payload is borrowed from transient packet
    /// storage and is valid only for the duration of its callback. Recursive
    /// receive attempts on the same connection return
    /// `error.ConcurrencyUnavailable`.
    ///
    /// The caller supplies raw receive storage and descriptor slots so the
    /// steady path performs no receive-buffer allocation. Existing queued
    /// DATAGRAMs are intentionally unaffected; this is a packet-pump API for
    /// consumers that own DATAGRAM delivery from their first receive.
    pub fn visitDatagramBatchIntoServicingTimers(
        self: *Connection,
        storage: []u8,
        datagrams: []quic.runtime.ReceivedBytesView,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || quic.runtime.ReceiveTimeoutError ||
        callbackErrorSet(visitor))!usize {
        return self.visitDatagramBatchIntoServicingTimersUntil(
            storage,
            datagrams,
            null,
            context,
            visitor,
        );
    }

    /// Relative-timeout counterpart to
    /// `visitDatagramBatchIntoServicingTimers`.
    pub fn visitDatagramBatchIntoServicingTimersTimeout(
        self: *Connection,
        storage: []u8,
        datagrams: []quic.runtime.ReceivedBytesView,
        timeout: std.Io.Duration,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || quic.runtime.ReceiveTimeoutError ||
        callbackErrorSet(visitor))!usize {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.visitDatagramBatchIntoServicingTimersDeadline(
            storage,
            datagrams,
            .fromNow(self.endpoint.io, .{
                .raw = timeout,
                .clock = .awake,
            }),
            context,
            visitor,
        );
    }

    /// Absolute-deadline counterpart to
    /// `visitDatagramBatchIntoServicingTimers`.
    pub fn visitDatagramBatchIntoServicingTimersDeadline(
        self: *Connection,
        storage: []u8,
        datagrams: []quic.runtime.ReceivedBytesView,
        deadline: std.Io.Clock.Timestamp,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || quic.runtime.ReceiveTimeoutError ||
        callbackErrorSet(visitor))!usize {
        return self.visitDatagramBatchIntoServicingTimersUntil(
            storage,
            datagrams,
            try deadline_policy.usableAwake(self.endpoint.io, deadline),
            context,
            visitor,
        );
    }

    fn receiveDatagramUntil(
        self: *Connection,
        out: []u8,
        deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)![]u8 {
        return datagram_receive.receiveUntil(Error, self, out, deadline);
    }

    pub fn datagramReceiveQueueLen(self: Connection) usize {
        return self.datagram_recv_queue.count();
    }

    pub fn datagramReceiveQueueBytes(self: Connection) usize {
        return self.datagram_recv_queue.payloadByteCount();
    }

    /// Remove queued transport copies belonging to one authenticated packet
    /// after an application protocol has routed that packet's frame payloads
    /// directly. Packet identity remains stable across GRO batch visitation.
    pub fn discardDatagramsForPacket(
        self: *Connection,
        packet_number: u64,
    ) usize {
        return self.datagram_recv_queue.discardPacket(
            self.endpoint.allocator,
            packet_number,
        );
    }

    pub fn queuedDatagramsForPacket(
        self: Connection,
        packet_number: u64,
    ) usize {
        return self.datagram_recv_queue.countPacket(packet_number);
    }

    pub fn datagramsSent(self: Connection) u64 {
        return self.datagrams_sent_count;
    }

    pub fn datagramsReceived(self: Connection) u64 {
        return self.datagrams_received_count;
    }

    pub fn datagramsDroppedIncoming(self: Connection) u64 {
        return self.datagrams_dropped_incoming_count;
    }

    /// Process-local identifier that remains unchanged across structure moves,
    /// QUIC connection-ID rotation, NAT rebinding, and active migration.
    pub fn stableId(self: *const Connection) StableConnectionId {
        return self.stable_id;
    }

    /// Return a stable, allocation-free observability snapshot.
    ///
    /// This complements qlog's event stream for fast control loops and
    /// WebTransport-style APIs that need counters/gauges without JSON encoding
    /// or heap traffic on the packet path.
    pub fn stats(self: Connection) ConnectionStats {
        return .{
            .packets_sent = self.packets_sent_count,
            .packets_received = self.packets_received_count,
            .packets_lost = self.packets_lost_count,
            .bytes_sent = self.bytes_sent_count,
            .bytes_received = self.bytes_received_count,
            .bytes_in_flight = self.path0.congestion.bytes_in_flight,
            .congestion_window = self.path0.congestion.congestion_window,
            .congestion_available = self.path0.congestion.available(),
            .pacing_rate_bytes_per_second = self.pacingRateBytesPerSecond(),
            .max_pacing_rate_bytes_per_second = self.maxPacingRateBytesPerSecond(),
            .outgoing_streams_created = self.outgoing_streams_created_count,
            .incoming_streams_created = self.incoming_streams_created_count,
            .active_send_streams = self.stream_send_flows.items.len,
            .active_receive_streams = self.stream_recv_flows.items.len,
            .closed_peer_stream_ranges = self.closed_peer_bidi_streams.rangeCount() +
                self.closed_peer_uni_streams.rangeCount(),
            .closed_local_stream_ranges = self.closed_local_bidi_streams.rangeCount() +
                self.closed_local_uni_streams.rangeCount(),
            .datagrams_sent = self.datagrams_sent_count,
            .datagrams_received = self.datagrams_received_count,
            .datagrams_dropped_incoming = self.datagrams_dropped_incoming_count,
            .datagram_receive_queue_len = self.datagram_recv_queue.count(),
            .datagram_receive_queue_bytes = self.datagram_recv_queue.payloadByteCount(),
            .smoothed_rtt_ns = if (self.path0.rtt_stats.has_measurement) self.path0.rtt_stats.smoothed_rtt else null,
            .rtt_variance_ns = if (self.path0.rtt_stats.has_measurement) self.path0.rtt_stats.rtt_var else null,
            .min_rtt_ns = if (self.path0.rtt_stats.has_measurement) self.path0.rtt_stats.min_rtt else null,
            .latest_rtt_ns = if (self.path0.rtt_stats.has_measurement) self.path0.rtt_stats.latest_rtt else null,
            .pending_recovery_count = self.path0.recovery.pendingCount(),
            .pto_backoff_count = self.path0.pto_count,
            .ecn_validation_failed = self.path0.ecn_path.state() == .failed or
                self.path0.space.sent.ecnDisabled(),
            .authentication_failures = self.receive_authentication_failures,
            .local_key_update_count = self.send_key_phase.keyUpdateCount(),
            .peer_key_update_count = self.receive_key_phase.keyUpdateCount(),
            .failed_path_validations = self.failedPathValidationCount(),
            .path_challenges_dropped = self.path_validation.droppedChallengeCount(),
            .sent_packet_stats = self.path0.space.sent.stats(),
            .received_packet_stats = self.path0.space.received.stats(),
            .recovery_queue_stats = self.path0.recovery.stats(),
        };
    }

    pub fn getStats(self: Connection) ConnectionStats {
        return self.stats();
    }

    /// Snapshot one RFC 10069 path's state and cumulative wire accounting.
    pub fn pathStats(self: *Connection, path_id: u32) ?runtime.PathStats {
        const path = if (path_id == 0)
            &self.path0
        else
            self.findPath(path_id) orelse return null;
        return .{
            .path_id = path.space.path_id,
            .validated = path.validated,
            .abandoned = path.abandoned,
            .local_status = path.local_status,
            .peer_status = path.peer_status,
            .packets_sent = path.packets_sent,
            .bytes_sent = path.bytes_sent,
            .packets_received = path.packets_received,
            .bytes_received = path.bytes_received,
            .bytes_in_flight = path.congestion.bytes_in_flight,
            .congestion_window = path.congestion.congestion_window,
            .congestion_available = path.congestion.available(),
            .smoothed_rtt_ns = if (path.rtt_stats.has_measurement)
                path.rtt_stats.smoothed_rtt
            else
                null,
            .latest_rtt_ns = if (path.rtt_stats.has_measurement)
                path.rtt_stats.latest_rtt
            else
                null,
            .pto_backoff_count = path.pto_count,
            .ecn_validation = path.ecn_path.state(),
            .peer_connection_id_len = path.peerConnectionId().len,
        };
    }

    pub fn getPathStats(self: *Connection, path_id: u32) ?runtime.PathStats {
        return self.pathStats(path_id);
    }

    pub fn sendStreamStats(
        self: *const Connection,
        stream_id: u64,
    ) ?SendStreamStats {
        if (self.stream_send_index.count() == 0) return null;
        const index = self.stream_send_index.get(stream_id) orelse return null;
        if (index >= self.stream_send_flows.items.len) return null;
        const entry = &self.stream_send_flows.items[index];
        if (entry.stream_id != stream_id) return null;
        return sendStreamStatsFromEntry(entry);
    }

    pub fn getSendStreamStats(
        self: *const Connection,
        stream_id: u64,
    ) ?SendStreamStats {
        return self.sendStreamStats(stream_id);
    }

    /// Reserve the next locally initiated stream ID without allocating stream
    /// transport state. State is created lazily by the first STREAM/control
    /// operation, matching QUIC's rule that opening a stream is not visible on
    /// the wire until it is used.
    pub fn openStream(self: *Connection) Error!u64 {
        return self.openLocalStream(.bidirectional);
    }

    /// Attempt to reserve one bidirectional stream without sleeping while a
    /// STREAMS_BLOCKED notification is paced.
    pub fn tryOpenStream(self: *Connection) Error!u64 {
        return self.tryOpenLocalStream(.bidirectional);
    }

    /// Reserve one stream and its protocol reset prefix in one transaction.
    /// Prefix/state allocation completes before consuming a QUIC stream ID.
    /// No prefix is sent until first use or cancellation.
    pub fn tryOpenStreamWithResetPrefix(self: *Connection, direction: StreamDirection, prefix: []const u8) Error!u64 {
        if (self.close_info != null or self.idle_timed_out) return error.ConnectionClosed;
        if (!self.config.reliable_reset.peer) return error.InvalidFrame;
        const prepared = try reset_prefix.Prefix.init(prefix);
        try self.stream_send_index.ensureUnusedCapacity(self.endpoint.allocator, 1);
        try self.stream_send_flows.ensureUnusedCapacity(self.endpoint.allocator, 1);
        const id = try self.tryOpenLocalStream(direction);
        const entry = self.sendStreamEntry(id) catch unreachable;
        entry.required_reset_prefix = prepared;
        return id;
    }

    /// Bind a protocol prefix to an already reserved send direction. Repeated
    /// identical bindings are harmless; a terminal stream cannot gain a new
    /// reliable-prefix promise after a reset was submitted.
    pub fn setStreamResetPrefix(self: *Connection, stream_id: u64, prefix: []const u8) Error!void {
        if (self.close_info != null or self.idle_timed_out) return error.ConnectionClosed;
        if (!self.config.reliable_reset.peer) return error.InvalidFrame;
        _ = quic.varint.length(stream_id) catch return error.InvalidFrameLength;
        if (!streamHasSendSide(self.config.local_endpoint, stream_id)) return error.StreamStateError;
        const prepared = try reset_prefix.Prefix.init(prefix);
        const entry = try self.sendStreamEntry(stream_id);
        if (entry.required_reset_prefix) |*existing| {
            if (!std.mem.eql(u8, existing.bytes(), prefix)) return error.InvalidFrame;
            return;
        }
        if (entry.reset_sent != null) return error.InvalidFrame;
        entry.required_reset_prefix = prepared;
    }

    /// Reserve one bidirectional stream when peer credit is already present.
    ///
    /// Unlike `openStreamWithDeadline`, this never reads the endpoint socket
    /// or waits. Unlike `tryOpenStream`, it also emits no STREAMS_BLOCKED
    /// packet. Shared-endpoint dispatchers can therefore poll after routing a
    /// packet or servicing a timer without creating a second socket owner.
    /// `null` leaves the stream-ID cursor unchanged and means the caller must
    /// wait for externally driven MAX_STREAMS progress.
    pub fn pollOpenStream(self: *Connection) Error!?u64 {
        return self.pollOpenLocalStream(.bidirectional);
    }

    /// Peek at the next local stream ID without reserving transport credit.
    /// Protocol adapters with a second shared namespace use this to reject a
    /// cursor mismatch before either irreversible reservation is consumed.
    pub fn nextLocalBidirectionalStreamId(self: *const Connection) u64 {
        return self.next_local_bidi_stream_id;
    }

    pub fn nextLocalUnidirectionalStreamId(self: *const Connection) u64 {
        return self.next_local_uni_stream_id;
    }

    /// Wait for peer bidirectional-stream credit until `timeout` expires.
    ///
    /// The relative timeout is converted once to an absolute awake-clock
    /// deadline, so unrelated packets and transport timer wakeups cannot
    /// extend the caller's bound. A failed wait never advances the stream ID.
    pub fn openStreamWithTimeout(
        self: *Connection,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!u64 {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.openStreamWithDeadline(.fromNow(
            self.endpoint.io,
            .{ .raw = timeout, .clock = .awake },
        ));
    }

    /// Wait for peer bidirectional-stream credit under an absolute awake
    /// deadline while continuing to receive packets and service QUIC timers.
    pub fn openStreamWithDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!u64 {
        return self.openLocalStreamWithDeadline(.bidirectional, deadline);
    }

    pub fn openUnidirectionalStream(self: *Connection) Error!u64 {
        return self.openLocalStream(.unidirectional);
    }

    /// Attempt to reserve one unidirectional stream without sleeping while a
    /// STREAMS_BLOCKED notification is paced.
    pub fn tryOpenUnidirectionalStream(self: *Connection) Error!u64 {
        return self.tryOpenLocalStream(.unidirectional);
    }

    /// Socket-free unidirectional counterpart to `pollOpenStream`.
    pub fn pollOpenUnidirectionalStream(self: *Connection) Error!?u64 {
        return self.pollOpenLocalStream(.unidirectional);
    }

    pub fn pollOpenUniStream(self: *Connection) Error!?u64 {
        return self.pollOpenUnidirectionalStream();
    }

    /// Wait for peer unidirectional-stream credit until `timeout` expires.
    pub fn openUnidirectionalStreamWithTimeout(
        self: *Connection,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!u64 {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.openUnidirectionalStreamWithDeadline(.fromNow(
            self.endpoint.io,
            .{ .raw = timeout, .clock = .awake },
        ));
    }

    /// Wait for peer unidirectional-stream credit under an absolute awake
    /// deadline while continuing to receive packets and service QUIC timers.
    pub fn openUnidirectionalStreamWithDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!u64 {
        return self.openLocalStreamWithDeadline(.unidirectional, deadline);
    }

    /// Short alias matching common QUIC APIs.
    pub fn openUniStream(self: *Connection) Error!u64 {
        return self.openUnidirectionalStream();
    }

    pub fn openUniStreamWithTimeout(
        self: *Connection,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!u64 {
        return self.openUnidirectionalStreamWithTimeout(timeout);
    }

    pub fn openUniStreamWithDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!u64 {
        return self.openUnidirectionalStreamWithDeadline(deadline);
    }

    fn openLocalStreamWithDeadline(
        self: *Connection,
        direction: StreamDirection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!u64 {
        // Reject another clock domain before STREAMS_BLOCKED or any socket I/O.
        // Every retry then reuses this exact timestamp rather than refreshing
        // a relative timeout after an unrelated packet or transport timer.
        if (deadline.clock != .awake or
            deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0)
        {
            return error.Timeout;
        }
        while (true) {
            if (self.close_info != null or self.idle_timed_out) {
                return error.ConnectionClosed;
            }
            if (!self.localStreamLimitExceeded(direction)) {
                // No other owner may mutate a Connection concurrently, so the
                // immediately following reservation cannot lose this credit.
                return self.reserveLocalStream(direction);
            }
            self.sendStreamsBlockedWithDeadline(
                direction,
                deadline,
            ) catch |err| switch (err) {
                // Only an ACK can restore congestion credit. Keep receiving
                // under the caller's deadline, then retry the notification.
                error.CongestionLimited => {},
                else => |other| return other,
            };
            try self.servicePacketServicingTimersDeadline(deadline);
        }
    }

    fn openLocalStream(
        self: *Connection,
        direction: StreamDirection,
    ) Error!u64 {
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        if (self.localStreamLimitExceeded(direction)) {
            try self.sendStreamsBlocked(direction);
            return error.StreamLimitExceeded;
        }
        return self.reserveLocalStream(direction);
    }

    fn tryOpenLocalStream(
        self: *Connection,
        direction: StreamDirection,
    ) Error!u64 {
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        if (self.localStreamLimitExceeded(direction)) {
            try self.sendStreamsBlockedAt(direction, self.monotonicNowNs());
            return error.StreamLimitExceeded;
        }
        return self.reserveLocalStream(direction);
    }

    fn pollOpenLocalStream(
        self: *Connection,
        direction: StreamDirection,
    ) Error!?u64 {
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        if (self.localStreamLimitExceeded(direction)) return null;
        return try self.reserveLocalStream(direction);
    }

    fn localStreamLimitExceeded(
        self: *const Connection,
        direction: StreamDirection,
    ) bool {
        const stream_id, const limit = switch (direction) {
            .bidirectional => .{
                self.next_local_bidi_stream_id,
                self.peer_max_streams_bidi,
            },
            .unidirectional => .{
                self.next_local_uni_stream_id,
                self.peer_max_streams_uni,
            },
        };
        return streamCountForId(stream_id) > limit;
    }

    fn reserveLocalStream(
        self: *Connection,
        direction: StreamDirection,
    ) Error!u64 {
        const next = switch (direction) {
            .bidirectional => &self.next_local_bidi_stream_id,
            .unidirectional => &self.next_local_uni_stream_id,
        };
        const stream_id = next.*;
        next.* = std.math.add(u64, stream_id, 4) catch
            return error.StreamLimitExceeded;
        self.outgoing_streams_created_count +|= 1;
        return stream_id;
    }

    /// Snapshot the immediately usable application STREAM credit.
    ///
    /// This does not reserve bytes and can race a subsequent send in a
    /// concurrent owner; connection adapters serialize mutation and use it as
    /// a sizing hint before the transport performs authoritative preflight.
    pub fn connectionSendAvailable(self: *const Connection) u64 {
        return self.send_flow.available();
    }

    /// Snapshot only one stream's immediately usable flow-control credit.
    /// Callers refreshing many streams can combine this with one connection,
    /// congestion, and path-MTU snapshot instead of rebuilding a full
    /// `SendCredit` value for every stream.
    pub fn streamSendAvailable(
        self: *const Connection,
        stream_id: u64,
    ) u64 {
        return if (self.isClosedStream(stream_id))
            0
        else if (self.stream_send_index.count() == 0)
            self.initialSendStreamDataLimit(stream_id)
        else if (self.stream_send_index.get(stream_id)) |index|
            if (index < self.stream_send_flows.items.len and
                self.stream_send_flows.items[index].stream_id == stream_id)
                self.stream_send_flows.items[index].flow.available()
            else
                self.initialSendStreamDataLimit(stream_id)
        else
            self.initialSendStreamDataLimit(stream_id);
    }

    pub fn streamSendCredit(
        self: Connection,
        stream_id: u64,
    ) SendCredit {
        return .{
            .connection = self.connectionSendAvailable(),
            .stream = self.streamSendAvailable(stream_id),
            .congestion = self.path0.congestion.available(),
            .max_datagram_size = self.currentSendDatagramSize(),
        };
    }

    pub fn recvStreamStats(
        self: *const Connection,
        stream_id: u64,
    ) ?RecvStreamStats {
        if (self.stream_recv_index.count() == 0) return null;
        const index = self.stream_recv_index.get(stream_id) orelse return null;
        if (index >= self.stream_recv_flows.items.len) return null;
        const entry = &self.stream_recv_flows.items[index];
        if (entry.stream_id != stream_id) return null;
        return recvStreamStatsFromEntry(entry);
    }

    pub fn getRecvStreamStats(
        self: *const Connection,
        stream_id: u64,
    ) ?RecvStreamStats {
        return self.recvStreamStats(stream_id);
    }

    /// Whether accepted TLS 0-RTT supplied bytes or FIN to this active receive
    /// stream. A later 1-RTT continuation retains the provenance marker.
    pub fn recvStreamReceivedEarlyData(
        self: *const Connection,
        stream_id: u64,
    ) bool {
        if (self.stream_recv_index.count() == 0) return false;
        const index = self.stream_recv_index.get(stream_id) orelse return false;
        if (index >= self.stream_recv_flows.items.len or
            self.stream_recv_flows.items[index].stream_id != stream_id)
        {
            return false;
        }
        return self.stream_recv_flows.items[index].received_early_data;
    }

    pub fn keepAliveEnabled(self: *const Connection) bool {
        return self.config.keep_alive_period_ms != 0;
    }

    /// Effective keep-alive interval in milliseconds.
    ///
    /// The configured period is first capped to half the negotiated idle
    /// timeout when one exists, then raised to at least 1.5x PTO so a keep-alive
    /// PING does not race normal loss recovery on high-latency paths.
    pub fn keepAliveIntervalMillis(self: *const Connection) ?u64 {
        if (!self.keepAliveEnabled()) return null;
        var interval = self.config.keep_alive_period_ms;
        if (self.effectiveIdleTimeoutMillis()) |idle_timeout| {
            interval = @min(interval, @max(@as(u64, 1), idle_timeout / 2));
        }
        const base_pto_ns = self.basePtoNanos();
        const floor_ns = std.math.add(
            u64,
            base_pto_ns,
            base_pto_ns / 2,
        ) catch std.math.maxInt(u64);
        return @max(interval, nanosToMillisCeil(floor_ns));
    }

    pub fn keepAliveDeadlineMillis(self: *const Connection) ?u64 {
        if (self.close_info != null or self.idle_timed_out) return null;
        if (!self.handshakeConfirmed() or self.keep_alive_ping_sent) return null;
        const interval = self.keepAliveIntervalMillis() orelse return null;
        const anchor = self.last_peer_activity_ms orelse
            (self.last_activity_ms orelse return null);
        return std.math.add(u64, anchor, interval) catch std.math.maxInt(u64);
    }

    pub fn keepAlivePingOutstanding(self: Connection) bool {
        return self.keep_alive_ping_sent;
    }

    pub fn sendKeepAlive(self: *Connection) Error!bool {
        return self.sendKeepAliveAt(nanosToMillisFloor(self.monotonicNowNs()));
    }

    pub fn sendKeepAliveAt(self: *Connection, now_ms: u64) Error!bool {
        if (self.close_info != null or self.idle_timed_out) return false;
        if (!self.handshakeConfirmed()) return false;
        const frames = [_]quic.Frame{.{ .ping = {} }};
        try self.sendTrackedFramesEcnAt(&frames, .not_ect, millisToNanos(now_ms));
        self.keep_alive_ping_sent = true;
        return true;
    }

    pub fn serviceKeepAliveAt(self: *Connection, now_ms: u64) Error!bool {
        const deadline = self.keepAliveDeadlineMillis() orelse return false;
        if (now_ms < deadline) return false;
        return try self.sendKeepAliveAt(now_ms);
    }

    /// Earliest connection timer for socket/event-loop integration.
    ///
    /// Mature QUIC loops arm one kernel timer for the next item of transport
    /// work instead of polling loss detection, deferred stream credit, idle
    /// timeout, keep-alive, path-validation, close, and key-discard timers
    /// independently. This selector is read-only: callers still dispatch the
    /// typed helper matching `kind` when the deadline becomes due.
    pub fn nextTimerDeadline(self: *const Connection) ?TimerDeadline {
        if (self.idle_timed_out) return null;
        if (self.close_info) |close_info| {
            if (close_info.state == .closed) return null;
            var terminal: ?TimerDeadline = null;
            if (close_info.expires_ms) |deadline| {
                considerTimerDeadline(&terminal, .{
                    .kind = .close,
                    .deadline_ns = millisToNanos(deadline),
                });
            }
            if (close_info.state == .closing) {
                if (close_info.response_deadline_ns) |deadline| {
                    considerTimerDeadline(&terminal, .{
                        .kind = .close_response,
                        .deadline_ns = deadline,
                    });
                }
            }
            return terminal;
        }
        var next: ?TimerDeadline = null;
        if (self.path_response_retry_deadline_ns) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .path_response,
                .deadline_ns = deadline,
            });
        }
        if (self.stop_sending_reset_retry_deadline_ns) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .stop_sending_reset,
                .deadline_ns = deadline,
            });
        }
        if (self.streams_blocked_response_retry_deadline_ns) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .streams_blocked_response,
                .deadline_ns = deadline,
            });
        }
        // Internal path-validation work wins ties with the generic pacing
        // notification so one dispatcher turn performs the queued send.
        if (self.path_validation_retry_deadline_ns) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .path_validation,
                .deadline_ns = deadline,
            });
        }
        if (self.pacing_blocked_until_ns) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .pacing,
                .deadline_ns = deadline,
            });
        }
        if (self.stream_release_retry_deadline_ns) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .peer_stream_credit,
                .deadline_ns = deadline,
            });
        }
        if (self.receive_credit_retry_deadline_ns) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .receive_credit,
                .deadline_ns = deadline,
            });
        }
        if (self.ack_delay_deadline_ns) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .ack_delay,
                .deadline_ns = deadline,
            });
        }
        if (self.lossDetectionTimerDeadline()) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = switch (deadline.kind) {
                    .loss_time => .loss_time,
                    .pto => .pto,
                },
                .deadline_ns = deadline.deadline_ns,
            });
        }
        if (self.pmtuProbeTransmissionDeadline()) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .pmtu_probe,
                .deadline_ns = deadline,
            });
        }
        if (self.pmtuProbeDeadline()) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .pmtu_raise,
                .deadline_ns = deadline,
            });
        }
        if (self.pathValidationDeadline()) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .path_validation,
                .deadline_ns = deadline,
            });
        }
        if (self.keepAliveDeadlineMillis()) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .keep_alive,
                .deadline_ns = millisToNanos(deadline),
            });
        }
        if (self.idleTimeoutDeadlineMillis()) |deadline| {
            considerTimerDeadline(&next, .{
                .kind = .idle_timeout,
                .deadline_ns = millisToNanos(deadline),
            });
        }
        if (self.oneRttKeyDiscardDeadline()) |deadline| {
            if (deadline >= 0) {
                considerTimerDeadline(&next, .{
                    .kind = .key_discard,
                    .deadline_ns = std.math.cast(u64, deadline) orelse
                        std.math.maxInt(u64),
                });
            } else {
                considerTimerDeadline(&next, .{
                    .kind = .key_discard,
                    .deadline_ns = 0,
                });
            }
        }
        return next;
    }

    pub fn serviceNextTimerAt(self: *Connection, now_ns: u64) Error!?TimerDeadline {
        const deadline = self.nextTimerDeadline() orelse return null;
        if (now_ns < deadline.deadline_ns) return null;

        switch (deadline.kind) {
            .path_response => {
                self.path_response_retry_deadline_ns = null;
                self.sendPendingPathResponseAt(now_ns) catch |err| {
                    self.schedulePathResponseRetry(err, now_ns);
                };
            },
            .stop_sending_reset => {
                self.stop_sending_reset_retry_deadline_ns = null;
                self.flushPendingStopSendingResetAt(now_ns) catch |err| {
                    self.scheduleStopSendingResetRetry(err, now_ns);
                };
            },
            .streams_blocked_response => {
                self.streams_blocked_response_retry_deadline_ns = null;
                self.flushPendingStreamsBlockedResponseAt(now_ns) catch |err| {
                    self.scheduleStreamsBlockedResponseRetry(err, now_ns);
                };
            },
            // Pacing is application-owned pending work rather than a queued
            // transport frame. Clearing the hint emits one endpoint timer
            // event so the application can retry without spinning.
            .pacing => self.pacing_blocked_until_ns = null,
            .ack_delay => {
                try self.serviceAckDelayTimerAt(now_ns);
            },
            .peer_stream_credit => {
                self.stream_release_retry_deadline_ns = null;
                self.flushRequestedStreamReleasesAt(now_ns) catch |err| {
                    self.scheduleStreamReleaseRetry(err, now_ns);
                };
            },
            .receive_credit => {
                self.receive_credit_retry_deadline_ns = null;
                self.flushPendingReceiveCreditAt(now_ns) catch |err| {
                    self.scheduleReceiveCreditRetry(err, now_ns);
                };
            },
            .loss_time, .pto => {
                _ = try self.serviceLossDetectionTimer(now_ns);
            },
            .pmtu_probe => {
                try self.transmitReadyPmtuProbeAt(now_ns);
            },
            .pmtu_raise => {
                if (self.servicePmtuTimerAt(now_ns)) {
                    try self.transmitReadyPmtuProbeAt(now_ns);
                }
            },
            .path_validation => {
                const retry_due = if (self.path_validation_retry_deadline_ns) |retry|
                    now_ns >= retry
                else
                    false;
                const expired = try self.checkPathValidationTimeouts(now_ns);
                // Retrying only by moving an expired challenge back to the
                // pending queue leaves a blocking receive with no next path
                // deadline, so it can sleep forever after a lost
                // PATH_RESPONSE. Emit the retry immediately and arm it for the
                // current PTO; subsequent receive waits remain timer-driven.
                if ((expired != 0 or retry_due) and
                    self.path_validation.pendingChallengeCount() != 0)
                {
                    self.path_validation_retry_deadline_ns = null;
                    _ = self.sendPendingPathChallengesAt(
                        now_ns,
                        self.ptoPeriod(),
                    ) catch |err| switch (err) {
                        // A 1200-byte validation datagram may need more
                        // candidate-path credit. Keep the challenge pending
                        // and let the receive loop wait for another datagram.
                        error.AntiAmplificationLimited,
                        error.CongestionLimited,
                        error.PacingLimited,
                        => {
                            self.notePathValidationSendBlocked(err, now_ns);
                            return deadline;
                        },
                        else => |other| return other,
                    };
                }
            },
            .keep_alive => {
                _ = try self.serviceKeepAliveAt(nanosToMillisFloor(now_ns));
            },
            .idle_timeout => {
                _ = self.checkIdleTimeout(nanosToMillisFloor(now_ns));
            },
            .close => {
                _ = self.checkCloseExpired(nanosToMillisFloor(now_ns));
            },
            .close_response => {
                self.close_info.?.response_deadline_ns = null;
                self.resendClose() catch {
                    self.scheduleCloseResponseAt(now_ns);
                };
            },
            .key_discard => {
                _ = self.discardExpiredOneRttKeys(
                    std.math.cast(i64, now_ns) orelse std.math.maxInt(i64),
                );
            },
        }
        return deadline;
    }

    pub fn congestionAlgorithm(self: *const Connection) quic.congestion.Algorithm {
        return self.path0.congestion.algorithm;
    }

    pub fn congestionWindow(self: *const Connection) usize {
        return self.path0.congestion.congestion_window;
    }

    pub fn congestionAvailable(self: *const Connection) usize {
        return self.path0.congestion.available();
    }

    pub fn bytesInFlight(self: *const Connection) usize {
        return self.path0.congestion.bytes_in_flight;
    }

    pub fn hystartEnabled(self: *const Connection) bool {
        return self.path0.congestion.hystart.enabled;
    }

    pub fn hystartPhase(self: *const Connection) quic.hystart.Phase {
        return self.path0.congestion.hystart.phase;
    }

    pub fn pacingEnabled(self: *const Connection) bool {
        return self.path0.pacer.enabled;
    }

    /// Returns the configured hard pacing ceiling in bytes per second.
    /// Null means pacing follows only the congestion-derived rate.
    pub fn maxPacingRateBytesPerSecond(self: *const Connection) ?u64 {
        return self.path0.pacer.maxPacingRateBytesPerSecond();
    }

    /// Returns the effective finite pacing rate in bytes per second.
    pub fn pacingRateBytesPerSecond(self: *const Connection) ?u64 {
        return self.path0.pacer.rateBytesPerSecond(
            self.path0.congestion.congestion_window,
            self.path0.rtt_stats.smoothedOrInitial(),
        );
    }

    /// Changes the pacing ceiling using the connection's monotonic clock.
    /// Dispatcher-owned connections should instead use the matching
    /// `Dispatcher` method so its endpoint timer index is refreshed.
    pub fn setMaxPacingRateBytesPerSecond(
        self: *Connection,
        max_rate_bytes_per_second: ?u64,
    ) void {
        self.setMaxPacingRateBytesPerSecondAt(
            max_rate_bytes_per_second,
            self.monotonicNowNs(),
        );
    }

    /// Timestamped form for event loops that already sampled the awake clock.
    pub fn setMaxPacingRateBytesPerSecondAt(
        self: *Connection,
        max_rate_bytes_per_second: ?u64,
        now_ns: u64,
    ) void {
        if (self.maxPacingRateBytesPerSecond() ==
            max_rate_bytes_per_second)
        {
            return;
        }
        self.path0.pacer.setMaxPacingRateBytesPerSecondAt(
            max_rate_bytes_per_second,
            now_ns,
            self.path0.congestion.congestion_window,
            self.path0.rtt_stats.smoothedOrInitial(),
        );
        self.config.max_pacing_rate_bytes_per_second =
            max_rate_bytes_per_second;
        self.pacing_blocked_until_ns = null;
    }

    pub fn pacingBudgetAt(self: *const Connection, now_ns: u64) usize {
        return self.path0.pacer.budgetAt(now_ns, self.path0.congestion.congestion_window, self.path0.rtt_stats.smoothedOrInitial());
    }

    pub fn pacingDeadlineAt(self: *const Connection, now_ns: u64, packet_size: usize) ?u64 {
        return self.pacingDeadlineFor(&self.path0, now_ns, packet_size);
    }

    fn pacingDeadlineFor(
        self: *const Connection,
        path: *const quic.path.State,
        now_ns: u64,
        packet_size: usize,
    ) ?u64 {
        _ = self;
        return path.pacer.deadlineAt(
            now_ns,
            packet_size,
            path.congestion.congestion_window,
            path.rtt_stats.smoothedOrInitial(),
        );
    }

    /// Wake-up published by the most recent send attempt that pacing deferred.
    /// Shared endpoint owners use this to replace an already-due loss timer
    /// without sleeping or repeatedly servicing the same connection.
    pub fn pendingPacingDeadline(self: *const Connection) ?u64 {
        return self.pacing_blocked_until_ns;
    }

    pub fn nextPacketPacingDeadlineAt(self: *const Connection, now_ns: u64, payload_len: usize) Error!?u64 {
        const packet_number_len = quic.protection.packetNumberLenForPayload(
            self.path0.space.next_packet_number,
            self.path0.space.sent.largestAcknowledged(),
            payload_len,
        );
        const packet_len = try quic.protection.shortPacketLen(.{
            .destination_connection_id = self.config.peer_connection_id,
            .packet_number = self.path0.space.next_packet_number,
            .packet_number_len = packet_number_len,
            .payload = &.{},
        });
        const full_packet_len = std.math.add(usize, packet_len, payload_len) catch return error.InvalidPayloadLength;
        return self.pacingDeadlineAt(now_ns, full_packet_len);
    }

    /// Exact protected size for a future packet containing `frames`.
    ///
    /// HTTP/3 batch planners use this read-only query before handing borrowed
    /// frame slices to `sendManyProgressAt`. Accounting for the packet-number
    /// offset avoids a fixed-overhead guess when a batch crosses a truncated
    /// packet-number length boundary.
    pub fn packetLenForFramesAtOffset(
        self: *const Connection,
        packet_offset: usize,
        frames: []const quic.Frame,
    ) Error!usize {
        if (frames.len == 0) return error.MissingFrame;
        const packet_number = std.math.add(
            u64,
            self.path0.space.next_packet_number,
            packet_offset,
        ) catch return error.InvalidPacketNumber;
        if (packet_number > quic.protection.max_packet_number) {
            return error.InvalidPacketNumber;
        }
        var payload_len: usize = 0;
        for (frames) |frame| {
            payload_len = std.math.add(
                usize,
                payload_len,
                try frame.wireLen(),
            ) catch return error.InvalidFrameLength;
        }
        if (packet_offset == 0 and
            self.handshake_status.needsHandshakeDone())
        {
            payload_len = std.math.add(usize, payload_len, 1) catch
                return error.InvalidFrameLength;
        }
        if (packet_offset == 0 and
            self.pending_ack_frequency_request != null and
            !containsAckFrequency(frames))
        {
            payload_len = std.math.add(
                usize,
                payload_len,
                try (quic.Frame{
                    .ack_frequency = self.pending_ack_frequency_request.?,
                }).wireLen(),
            ) catch return error.InvalidFrameLength;
        }
        const packet_number_len =
            quic.protection.packetNumberLenForPayload(
                packet_number,
                self.path0.space.sent.largestAcknowledged(),
                payload_len,
            );
        const overhead = try quic.protection.shortPacketLen(.{
            .destination_connection_id = self.config.peer_connection_id,
            .packet_number = packet_number,
            .packet_number_len = packet_number_len,
            .payload = &.{},
        });
        return std.math.add(usize, overhead, payload_len) catch
            return error.InvalidPayloadLength;
    }

    /// Wait until a previously reported pacing deadline becomes writable.
    ///
    /// Blocking protocol adapters call this only after
    /// `sendManyProgressAt` returns `PacingLimited`; event-loop users can keep
    /// integrating `pacingDeadlineAt` into their own scheduler.
    pub fn waitForPacingAvailability(self: *Connection) Error!void {
        try self.waitForPacing(self.monotonicNowNs());
    }

    /// Relative-timeout counterpart to
    /// `waitForPacingAvailabilityWithDeadline`. A non-positive duration
    /// returns `Timeout` without inspecting the pacing timer.
    pub fn waitForPacingAvailabilityWithTimeout(
        self: *Connection,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        return self.waitForPacingAvailabilityWithDeadline(
            (try deadline_policy.fromTimeout(self.endpoint.io, timeout)).?,
        );
    }

    /// Wait for the currently exposed pacing wake-up without exceeding a
    /// caller-owned absolute awake-clock deadline.
    pub fn waitForPacingAvailabilityWithDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (deadline.clock != .awake or
            deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0)
        {
            return error.Timeout;
        }
        const now_ns = self.monotonicNowNs();
        const pacing_deadline =
            self.pacing_blocked_until_ns orelse return error.PacingLimited;
        const caller_ns = std.math.cast(
            u64,
            deadline.raw.nanoseconds,
        ) orelse std.math.maxInt(u64);
        if (pacing_deadline >= caller_ns) return error.Timeout;
        try self.waitForPacing(now_ns);
    }

    pub fn sendAckFrequency(self: *Connection, ack_eliciting_threshold: u64, request_max_ack_delay: u64, reordering_threshold: u64) Error!u64 {
        if (!self.ackFrequencySendEnabled()) {
            return error.AckFrequencyDisabled;
        }
        try validateRequestedMaxAckDelay(
            request_max_ack_delay,
            self.config.peer_min_ack_delay,
        );
        try self.validateNextPacketNumber();
        const sequence_number = self.ack_frequency_send_next_sequence;
        const frames = [_]quic.Frame{.{ .ack_frequency = .{
            .sequence_number = sequence_number,
            .ack_eliciting_threshold = ack_eliciting_threshold,
            .request_max_ack_delay = request_max_ack_delay,
            .reordering_threshold = reordering_threshold,
        } }};
        try self.send(&frames);
        // ACK_FREQUENCY sequence numbers are part of the peer-visible state
        // machine.  Only advance after the packet is successfully staged/sent;
        // otherwise a transient validation or transport error would create a
        // local gap and make the next retry appear newer than what actually
        // reached the peer.
        return sequence_number;
    }

    pub fn sendImmediateAck(self: *Connection) Error!void {
        if (!self.ackFrequencySendEnabled()) {
            return error.AckFrequencyDisabled;
        }
        try self.send(&[_]quic.Frame{.{ .immediate_ack = {} }});
    }

    pub fn ackFrequencyThreshold(self: Connection) u64 {
        return self.ack_eliciting_threshold;
    }

    pub fn automaticAckFrequencyPending(self: Connection) bool {
        return self.pending_ack_frequency_request != null;
    }

    pub fn requestedMaxAckDelay(self: Connection) u64 {
        return self.requested_max_ack_delay;
    }

    pub fn ackReorderingThreshold(self: Connection) u64 {
        return self.ack_reordering_threshold;
    }

    /// Configure this endpoint's local ACK cadence.
    ///
    /// This is the local counterpart to receiving an ACK_FREQUENCY frame. It is
    /// useful for embedded runtimes and benchmarks that know their event-loop
    /// batching policy without negotiating the extension first. `max_ack_delay`
    /// is expressed in microseconds, matching ACK_FREQUENCY.
    pub fn configureAckPolicy(
        self: *Connection,
        ack_eliciting_threshold: u64,
        max_ack_delay: u64,
        reordering_threshold: u64,
    ) void {
        self.ack_eliciting_threshold = ack_eliciting_threshold;
        self.requested_max_ack_delay = max_ack_delay;
        self.ack_reordering_threshold = reordering_threshold;
    }

    pub fn immediateAckRequested(self: Connection) bool {
        return self.immediate_ack_requested;
    }

    fn sendDataBlocked(self: *Connection) Error!void {
        return self.sendDataBlockedAt(null);
    }

    fn sendDataBlockedAt(
        self: *Connection,
        sent_time_ns: ?u64,
    ) Error!void {
        if (!self.send_flow.shouldSendBlocked()) return;
        const frames = [_]quic.Frame{self.send_flow.dataBlockedFrame()};
        if (sent_time_ns) |now_ns|
            try self.sendTrackedFramesEcnAt(&frames, .not_ect, now_ns)
        else
            try self.sendTrackedFrames(&frames);
        self.send_flow.markBlockedSent();
    }

    fn sendStreamDataBlocked(self: *Connection, stream_id: u64) Error!void {
        return self.sendStreamDataBlockedAt(stream_id, null);
    }

    fn sendStreamDataBlockedAt(
        self: *Connection,
        stream_id: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        const entry = try self.sendStreamEntry(stream_id);
        if (!entry.flow.shouldSendBlocked()) return;
        const frames = [_]quic.Frame{entry.flow.streamDataBlockedFrame(stream_id)};
        if (sent_time_ns) |now_ns|
            try self.sendTrackedFramesEcnAt(&frames, .not_ect, now_ns)
        else
            try self.sendTrackedFrames(&frames);
        entry.flow.markBlockedSent();
    }

    fn sendTrackedFrames(self: *Connection, frames: []const quic.Frame) Error!void {
        try self.sendTrackedFramesEcn(frames, .not_ect);
    }

    /// Send internal control frames without allowing pacing sleep to outlive
    /// an application operation's absolute awake-clock deadline. Congestion
    /// remains observable so the caller can pump ACK progress before retrying.
    fn sendTrackedFramesWithDeadline(
        self: *Connection,
        frames: []const quic.Frame,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        while (true) {
            const now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(deadline, now_ns)) return error.Timeout;
            bounded_send.runVoid(self.endpoint.io, deadline, Connection.sendTrackedFramesEcnAt, .{ self, frames, .not_ect, now_ns }) catch |err| switch (err) {
                error.PacingLimited => {
                    const pacing_deadline =
                        self.pacing_blocked_until_ns orelse return err;
                    const caller_ns = std.math.cast(
                        u64,
                        deadline.raw.nanoseconds,
                    ) orelse std.math.maxInt(u64);
                    if (pacing_deadline >= caller_ns) return error.Timeout;
                    try self.waitForPacing(now_ns);
                    continue;
                },
                else => |other| return other,
            };
            return;
        }
    }

    fn sendTrackedFramesEcn(self: *Connection, frames: []const quic.Frame, ecn: quic.packet_space.EcnCodepoint) Error!void {
        while (true) {
            const now_ns = self.monotonicNowNs();
            self.sendTrackedFramesEcnAt(frames, ecn, now_ns) catch |err| switch (err) {
                error.PacingLimited => {
                    try self.waitForPacing(now_ns);
                    continue;
                },
                else => return err,
            };
            return;
        }
    }

    fn sendTrackedFramesEcnAt(self: *Connection, frames: []const quic.Frame, ecn: quic.packet_space.EcnCodepoint, sent_time_ns: ?u64) Error!void {
        const validated_traits = try self.validateOutboundFrames(frames);
        try self.sendTrackedFramesEcnAtUncheckedWithTraits(
            frames,
            ecn,
            sent_time_ns,
            validated_traits,
            &self.path0,
            self.pmtu_path_epoch,
        );
    }

    fn sendTrackedFramesEcnAtUnchecked(self: *Connection, frames: []const quic.Frame, ecn: quic.packet_space.EcnCodepoint, sent_time_ns: ?u64) Error!void {
        return self.sendTrackedFramesEcnAtUncheckedWithTraits(
            frames,
            ecn,
            sent_time_ns,
            null,
            &self.path0,
            self.pmtu_path_epoch,
        );
    }

    fn sendTrackedFramesEcnAtUncheckedWithTraits(
        self: *Connection,
        frames: []const quic.Frame,
        ecn: quic.packet_space.EcnCodepoint,
        sent_time_ns: ?u64,
        validated_traits: ?frame_traits.Traits,
        path: *quic.path.State,
        path_epoch: u32,
    ) Error!void {
        try self.validateNextPacketNumberFor(path);
        if (frames.len != 0 and
            ((self.handshake_status.needsHandshakeDone() and
                !frame_traits.containsHandshakeDone(frames)) or
                (self.pending_ack_frequency_request != null and
                    !containsAckFrequency(frames))))
        {
            var stack: [pending_control_frame_stack_capacity]quic.Frame =
                undefined;
            const pending = try appendPendingControlFrames(
                self,
                &stack,
                frames,
            );
            defer if (pending.frames.ptr != stack[0..].ptr) {
                self.endpoint.allocator.free(pending.frames);
            };
            try self.sendTrackedFramesEcnAtUncheckedRaw(
                pending.frames,
                ecn,
                sent_time_ns,
                null,
                path,
                path_epoch,
            );
            self.noteAckFrequencySent(
                pending.frames,
                path.space.next_packet_number - 1,
                path,
            );
            return;
        }
        try self.sendTrackedFramesEcnAtUncheckedRaw(
            frames,
            ecn,
            sent_time_ns,
            validated_traits,
            path,
            path_epoch,
        );
        self.noteAckFrequencySent(
            frames,
            path.space.next_packet_number - 1,
            path,
        );
    }

    fn noteAckFrequencySent(
        self: *Connection,
        frames: []const quic.Frame,
        packet_number: u64,
        path: *quic.path.State,
    ) void {
        const frame = newestAckFrequencyFrame(frames) orelse return;
        self.pending_ack_frequency_request = null;
        self.ack_frequency_send_next_sequence = @max(
            self.ack_frequency_send_next_sequence,
            frame.sequence_number +| 1,
        );
        if (self.latest_in_flight_ack_frequency) |latest| {
            if (frame.sequence_number <= latest.sequence_number) return;
        }
        const recovery_group_id = path.recovery.groupIdForPacketNumber(
            packet_number,
        ) orelse return;
        self.latest_in_flight_ack_frequency = .{
            .sequence_number = frame.sequence_number,
            .recovery_group_id = recovery_group_id,
            .request_max_ack_delay_us = frame.request_max_ack_delay,
        };
        self.unconfirmed_max_ack_delay_us = @max(
            self.unconfirmed_max_ack_delay_us orelse 0,
            frame.request_max_ack_delay,
        );
    }

    fn notePeerKeyUpdateAckSent(
        self: *Connection,
        frames: []const quic.Frame,
    ) void {
        const packet_number = self.peer_key_phase_order
            .unacknowledgedUpdate() orelse return;
        for (frames) |frame| {
            if (frame != .ack) continue;
            if (!ackFrameContainsPacketNumber(frame.ack, packet_number)) {
                continue;
            }
            self.peer_key_phase_order.clearUnacknowledgedUpdate();
            return;
        }
    }

    fn ackFrequencyRequestAcknowledged(
        self: *Connection,
        ack: quic.AckFrame,
    ) bool {
        const latest = self.latest_in_flight_ack_frequency orelse
            return false;
        if (!self.path0.recovery.ackAcknowledgesGroup(
            latest.recovery_group_id,
            ack,
        )) return false;
        self.path0.rtt_stats.max_ack_delay = std.math.mul(
            u64,
            latest.request_max_ack_delay_us,
            std.time.ns_per_us,
        ) catch std.math.maxInt(u64);
        self.latest_in_flight_ack_frequency = null;
        self.unconfirmed_max_ack_delay_us = null;
        return true;
    }

    fn sendTrackedFramesEcnAtUncheckedRaw(
        self: *Connection,
        frames: []const quic.Frame,
        ecn: quic.packet_space.EcnCodepoint,
        sent_time_ns: ?u64,
        validated_traits: ?frame_traits.Traits,
        path: *quic.path.State,
        path_epoch: u32,
    ) Error!void {
        const prepared = try self.prepareFramesForSend(
            frames,
            sent_time_ns,
            validated_traits,
            path,
        );
        const qlog_now_ns = sent_time_ns orelse self.monotonicNowNs();
        try self.sendPreparedFramesEcnAtUnchecked(
            prepared,
            ecn,
            sent_time_ns,
            false,
            path,
            path_epoch,
            path.peer orelse self.config.peer,
        );
        self.observePacketSent(
            qlog_now_ns,
            path.space.next_packet_number - 1,
            prepared.packet_len,
            frames,
            path.space.path_id,
        );
    }

    const PreparedFrames = struct {
        frames: []const quic.Frame,
        payload_len: usize,
        recovery_payload_len: usize,
        packet_number_len: u8,
        packet_len: usize,
        is_ack_eliciting: bool,
        is_in_flight: bool,
        contains_handshake_done: bool,
        largest_acknowledged_sent: ?u64,
    };

    fn prepareFramesForSend(
        self: *Connection,
        frames: []const quic.Frame,
        sent_time_ns: ?u64,
        validated_traits: ?frame_traits.Traits,
        path: *const quic.path.State,
    ) Error!PreparedFrames {
        var payload_len: usize = 0;
        var recovery_payload_len: usize = 0;
        var traits: frame_traits.Traits = validated_traits orelse .{};
        const all_payload_bytes_retransmittable = if (validated_traits) |value|
            value.allPayloadBytesRetransmittable()
        else
            false;
        for (frames) |frame| {
            const frame_len = try frame.wireLen();
            payload_len = std.math.add(
                usize,
                payload_len,
                frame_len,
            ) catch return error.InvalidFrameLength;
            if (!all_payload_bytes_retransmittable) {
                const current = frame_traits.classify(frame);
                if (validated_traits == null) try traits.merge(current);
                if (current.retransmittable) {
                    recovery_payload_len = std.math.add(
                        usize,
                        recovery_payload_len,
                        frame_len,
                    ) catch return error.InvalidFrameLength;
                }
            }
        }
        if (all_payload_bytes_retransmittable) {
            recovery_payload_len = payload_len;
        }
        const packet_number_len = quic.protection.packetNumberLenForPayload(
            path.space.next_packet_number,
            path.space.sent.largestAcknowledged(),
            payload_len,
        );
        const packet_len = try quic.protection.shortPacketLenForPayloadLen(
            self.config.peer_connection_id.len,
            path.space.next_packet_number,
            packet_number_len,
            payload_len,
        );
        if (packet_len > self.sendDatagramSizeFor(path)) return error.DatagramTooLarge;
        if (traits.in_flight) if (sent_time_ns) |now_ns| {
            if (self.pacingDeadlineFor(path, now_ns, packet_len)) |deadline| {
                self.pacing_blocked_until_ns = deadline;
                return error.PacingLimited;
            }
        };

        return .{
            .frames = frames,
            .payload_len = payload_len,
            .recovery_payload_len = recovery_payload_len,
            .packet_number_len = packet_number_len,
            .packet_len = packet_len,
            .is_ack_eliciting = traits.ack_eliciting,
            .is_in_flight = traits.in_flight,
            .contains_handshake_done = traits.handshake_done,
            .largest_acknowledged_sent = traits.largest_acknowledged,
        };
    }

    fn sendPreparedFramesEcnAtUnchecked(
        self: *Connection,
        prepared: PreparedFrames,
        ecn: quic.packet_space.EcnCodepoint,
        sent_time_ns: ?u64,
        automatic_ecn: bool,
        path: *quic.path.State,
        path_epoch: u32,
        peer: net.IpAddress,
    ) Error!void {
        const packet_number = path.space.next_packet_number;
        std.debug.assert(
            self.scratch.send_packet.capacity >= prepared.packet_len,
        );
        var tracked_congestion = false;
        if (prepared.is_in_flight) {
            try path.congestion.reserve(prepared.packet_len);
            tracked_congestion = true;
        }
        errdefer {
            if (tracked_congestion) {
                path.congestion.discard(prepared.packet_len);
            }
        }
        var tracked_recovery = false;
        // This rollback must live at function scope. Non-HANDSHAKE_DONE sends
        // leave the allocation block before packet protection/socket errors can
        // occur, so a block-local errdefer would leak recovery state.
        errdefer if (tracked_recovery) {
            _ = path.recovery.forgetPacketNumber(packet_number);
        };
        var recovery_payload: ?[]const u8 = null;
        var recovery_group_id: ?u64 = null;
        if (prepared.recovery_payload_len != 0) {
            const tracked = try path.recovery
                .trackSentUninitializedWithFrames(
                packet_number,
                prepared.recovery_payload_len,
                prepared.frames,
            );
            tracked_recovery = true;
            var payload_list = std.ArrayList(u8).initBuffer(
                tracked.payload,
            );
            try writeRetransmittableFramesAssumeCapacity(
                &payload_list,
                prepared.frames,
                prepared.recovery_payload_len == prepared.payload_len,
            );
            std.debug.assert(
                payload_list.items.len == prepared.recovery_payload_len,
            );
            recovery_payload = tracked.payload;
            recovery_group_id = tracked.group_id;
        }
        const payload_in_packet_storage = recovery_payload == null or
            prepared.recovery_payload_len != prepared.payload_len;
        const payload = if (payload_in_packet_storage) blk: {
            const packet_storage = self.scratch.send_packet.allocatedSlice()[0..prepared.packet_len];
            const payload_offset = 1 + self.pathDestinationCid(path).len +
                @as(usize, prepared.packet_number_len);
            var encoded = std.ArrayList(u8).initBuffer(
                packet_storage[payload_offset..][0..prepared.payload_len],
            );
            for (prepared.frames) |frame| {
                try frame.writeAssumeCapacity(&encoded);
            }
            std.debug.assert(encoded.items.len == prepared.payload_len);
            break :blk encoded.items;
        } else recovery_payload.?;

        try path.space.sent.sentInFlightAtWithExactDatagramMetadataAndPathEpoch(
            packet_number,
            prepared.is_ack_eliciting,
            prepared.is_in_flight,
            prepared.packet_len,
            prepared.packet_len,
            ecn,
            sent_time_ns orelse self.monotonicNowNs(),
            null,
            path_epoch,
            prepared.largest_acknowledged_sent,
        );
        var tracked_sent = true;
        errdefer if (tracked_sent) {
            _ = path.space.sent.forget(packet_number);
        };
        try self.sendPayloadPacketWithPacketNumberLenAt(
            packet_number,
            payload,
            prepared.packet_number_len,
            ecn,
            sent_time_ns,
            prepared.is_ack_eliciting,
            prepared.is_in_flight,
            automatic_ecn,
            payload_in_packet_storage,
            path,
            peer,
        );
        self.notePeerKeyUpdateAckSent(prepared.frames);
        if (prepared.contains_handshake_done) {
            self.handshake_status.onHandshakeDoneTracked(
                recovery_group_id orelse unreachable,
            );
        }
        tracked_sent = false;
        tracked_recovery = false;
        path.space.next_packet_number += 1;
    }

    fn validateOutboundFrames(
        self: *const Connection,
        frames: []const quic.Frame,
    ) Error!frame_traits.Traits {
        if (frames.len == 0) return error.MissingFrame;
        var combined: frame_traits.Traits = .{};
        for (frames) |frame| {
            _ = try self.validateOutboundFrameAndTraits(frame, &combined);
            if (frame == .reset_stream_at) try self.validateResetPrefixQueued(frame.reset_stream_at, &[_][]const quic.Frame{frames});
        }
        return combined;
    }

    fn validateOutboundFrameAndTraits(
        self: *const Connection,
        frame: quic.Frame,
        traits: *OutboundFrameTraits,
    ) Error!bool {
        try quic.validateFrameForPacketType(frame, .one_rtt);
        switch (frame) {
            .padding, .ack, .connection_close, .application_close => {},
            .new_token => |new_token| {
                // RFC 9000 server-only frames should be blocked before the
                // packet is encoded.  s2n-quic/tquic gate HANDSHAKE_DONE and
                // NEW_TOKEN at transmission time; doing so here keeps generic
                // send() from bypassing the dedicated helpers.
                if (self.config.local_endpoint != .server) return error.InvalidFrame;
                if (new_token.token.len == 0) return error.InvalidFrame;
            },
            .handshake_done => {
                if (self.config.local_endpoint != .server) return error.InvalidFrame;
            },
            .datagram => |datagram| {
                const frame_limit = self.config.peer_max_datagram_frame_size orelse return error.DatagramsNotEnabled;
                const frame_size = datagramFrameWireSize(datagram) orelse return error.InvalidFrameLength;
                if (frame_size > frame_limit) return error.DatagramTooLarge;
            },
            .reset_stream => |reset| {
                if (self.findSendStreamEntryConst(reset.stream_id)) |entry| {
                    if (entry.required_reset_prefix != null) return error.InvalidFrame;
                }
            },
            .reset_stream_at => |reset| {
                if (!self.config.reliable_reset.peer) return error.InvalidFrame;
                if (self.findSendStreamEntryConst(reset.stream_id)) |entry| {
                    if (entry.required_reset_prefix) |*prefix| {
                        if (reset.reliable_size < prefix.len) return error.InvalidFrame;
                    }
                }
            },
            .ack_frequency => |ack_frequency| {
                if (!self.ackFrequencySendEnabled()) {
                    return error.AckFrequencyDisabled;
                }
                try validateRequestedMaxAckDelay(
                    ack_frequency.request_max_ack_delay,
                    self.config.peer_min_ack_delay,
                );
            },
            .immediate_ack => if (!self.ackFrequencySendEnabled()) {
                return error.AckFrequencyDisabled;
            },
            // RFC 10069 §3: an endpoint must not send PATH_* frames unless
            // the peer advertised initial_max_path_id, and no referenced path
            // may exceed the peer's current ceiling (initial or MAX_PATH_ID).
            .path_ack,
            .path_abandon,
            .path_status_backup,
            .path_status_available,
            .path_new_connection_id,
            .path_retire_connection_id,
            .max_path_id,
            .paths_blocked,
            .path_cids_blocked,
            => {
                const peer_max = self.peer_max_path_id orelse
                    return error.InvalidFrame;
                if (quic.multipathPathIdExceedsLimit(frame, peer_max)) {
                    return error.InvalidFrame;
                }
            },
            else => {},
        }
        return traits.observeRetransmittable(frame);
    }

    fn validateResetPrefixQueued(self: *const Connection, reset: quic.ResetStreamAtFrame, packets: anytype) Error!void {
        const entry = self.findSendStreamEntryConst(reset.stream_id) orelse return;
        if (entry.required_reset_prefix) |*prefix| {
            if (!prefix.queuedIn(reset.stream_id, packets)) return error.InvalidFrame;
        }
    }

    pub fn pmtudCurrentSize(self: Connection) usize {
        return self.path0.pmtud.currentSize();
    }

    pub fn pmtudShouldProbe(self: *const Connection) bool {
        return self.path0.pmtud.shouldProbe();
    }

    pub fn currentSendDatagramSize(self: *const Connection) usize {
        const configured = @min(
            self.config.max_datagram_size,
            self.endpoint.limits.max_datagram_size,
        );
        return @min(configured, self.path0.pmtud.currentSize());
    }

    /// RFC 9000 path MTU is per path: extra paths size packets from their own
    /// PMTU state instead of inheriting the initial path's probes.
    fn sendDatagramSizeFor(
        self: *const Connection,
        path: *const quic.path.State,
    ) usize {
        const configured = @min(
            self.config.max_datagram_size,
            self.endpoint.limits.max_datagram_size,
        );
        return @min(configured, path.pmtud.currentSize());
    }

    /// Worst-case bytes of one short packet that do not belong to STREAM data:
    /// the short header, AEAD tag, a maximum-width STREAM frame header, and any
    /// control frame the packetizer appends to the first 1-RTT packet. Senders
    /// that slice application data into one-packet writes subtract this from
    /// `currentSendDatagramSize()`; the fixed 128-byte reserve this replaces
    /// left roughly 7% of every full-size datagram empty.
    pub fn streamPacketReserve(self: *const Connection) usize {
        const datagram = self.currentSendDatagramSize();
        const length_len = quic.varint.length(datagram) catch 8;
        // 1-byte short header, peer connection ID, 4-byte packet number,
        // 16-byte AEAD tag, and the maximum STREAM frame header (type,
        // 8-byte stream ID, 8-byte offset, length).
        var reserve = 1 + self.config.peer_connection_id.len + 4 + 16 +
            1 + 8 + 8 + length_len;
        if (self.handshake_status.needsHandshakeDone()) reserve += 1;
        if (self.pending_ack_frequency_request) |request| {
            reserve += (quic.Frame{ .ack_frequency = request }).wireLen() catch 64;
        }
        return reserve;
    }

    fn applyCurrentPmtuToPath(self: *Connection) void {
        const datagram_size = self.currentSendDatagramSize();
        self.path0.congestion.onMtuUpdate(datagram_size);
        self.path0.pacer.onMtuUpdate(datagram_size);
    }

    fn pmtuProbeEpochBump(self: *Connection) void {
        self.pmtu_probe_epoch +%= 1;
        if (self.pmtu_probe_epoch == 0) self.pmtu_probe_epoch = 1;
    }

    fn pmtuPathEpochBump(self: *Connection) void {
        self.pmtu_path_epoch = nextPathEpoch(self.pmtu_path_epoch);
    }

    fn resetRecoveryForPath(
        self: *Connection,
        preserve_rtt: bool,
    ) void {
        self.resetSpinBit();
        self.resetEcnForPath();
        if (!preserve_rtt) {
            const peer_max_ack_delay_ns = self.path0.rtt_stats.max_ack_delay;
            self.path0.rtt_stats = .init(peer_max_ack_delay_ns);
        }
        self.path0.pmtud.resetForPath();
        self.clearPmtuProbeRetry();
        self.pmtuProbeEpochBump();
        self.pmtuPathEpochBump();
        self.loss_time_deadline_ns = null;
        self.path0.congestion = .initWithOptions(
            self.currentSendDatagramSize(),
            self.config.congestion_algorithm,
            self.config.enable_hystart,
        );
        self.applyCurrentPmtuToPath();
        self.path0.pacer.reset();
        self.pacing_blocked_until_ns = null;
        self.path0.pto_count = 0;
        self.pto_jitter_state.rearm();
        self.last_persistent_congestion_packet_number = null;
    }

    fn reportAckedPmtuEvidence(
        self: *Connection,
        acked: quic.packet_space.SentPacketTracker.AckResult,
    ) void {
        const packet_number = acked.largest_pmtu_acked_packet_number orelse
            return;
        const datagram_size = acked.largest_pmtu_acked_datagram_size orelse
            return;
        self.path0.pmtud.onMtuSizedPacketAcked(packet_number, datagram_size);
    }

    fn autoEcnForFrames(
        self: Connection,
        frames: []const quic.Frame,
    ) quic.packet_space.EcnCodepoint {
        return self.autoEcnForFramesOnPath(frames, &self.path0);
    }

    /// RFC 9000 ECN marking is per path: an extra path must never inherit the
    /// initial path's validation state.
    fn autoEcnForFramesOnPath(
        self: Connection,
        frames: []const quic.Frame,
        path: *const quic.path.State,
    ) quic.packet_space.EcnCodepoint {
        _ = self;
        if (!(frame_traits.analyze(frames) catch return .not_ect)
            .autoEcnEligible()) return .not_ect;
        if (!path.ecn_path.mayMarkEct0()) return .not_ect;
        return .ect0;
    }

    fn resetEcnForPath(self: *Connection) void {
        self.ecn_path_baseline_pending =
            self.path0.space.sent.hasUnacknowledgedEct() or
            self.path0.space.sent.hasAcknowledgedEctBeyondEcnWatermark();
        self.path0.ecn_path.resetForPath();
    }

    pub fn reportLostPmtuEvidence(self: *Connection, generation: u32, now_ns: ?u64) void {
        const now = now_ns orelse return;
        if (generation == 0) return;
        var previous_packet_number: ?u64 = null;
        for (self.path0.space.sent.packets.items) |packet| {
            if (packet.lost_generation != generation) continue;
            // Losses from the retired path must neither count nor bridge a
            // burst on the current path after migration.
            if (packet.pmtu_path_epoch != self.pmtu_path_epoch) continue;
            const new_loss_burst = if (previous_packet_number) |previous|
                previous +| 1 != packet.packet_number
            else
                true;
            previous_packet_number = packet.packet_number;
            const result = self.path0.pmtud.onPacketLost(
                packet.packet_number,
                packet.datagram_size,
                packet.pmtu_probe_size != null,
                new_loss_burst,
                now,
            );
            if (result.mtu_dropped) {
                self.applyCurrentPmtuToPath();
                self.path0.pacer.reset();
                return;
            }
        }
        if (self.path0.pmtud.finishLossBurst(now).mtu_dropped) {
            self.applyCurrentPmtuToPath();
            self.path0.pacer.reset();
        }
    }

    pub fn pmtuProbeDeadline(self: *const Connection) ?u64 {
        return self.path0.pmtud.probeDeadlineNs();
    }

    fn pmtuProbeTransmissionDeadline(self: *const Connection) ?u64 {
        if (!self.path0.pmtud.shouldProbe()) return null;
        return self.pmtu_probe_retry_deadline_ns orelse 0;
    }

    fn clearPmtuProbeRetry(self: *Connection) void {
        self.pmtu_probe_retry_deadline_ns = null;
        self.pmtu_probe_retry_attempts = 0;
    }

    fn schedulePmtuProbeRetry(
        self: *Connection,
        err: Error,
        now_ns: u64,
    ) void {
        if (!self.path0.pmtud.shouldProbe() or
            self.close_info != null or self.idle_timed_out)
        {
            self.clearPmtuProbeRetry();
            return;
        }
        if (err == error.PacingLimited) {
            if (self.pacing_blocked_until_ns) |deadline| {
                if (deadline > now_ns) {
                    self.pmtu_probe_retry_deadline_ns = deadline;
                    return;
                }
            }
        }
        const index = @min(
            @as(usize, self.pmtu_probe_retry_attempts),
            stream_release_retry_backoff_ns.len - 1,
        );
        self.pmtu_probe_retry_attempts +|= 1;
        self.pmtu_probe_retry_deadline_ns = std.math.add(
            u64,
            now_ns,
            stream_release_retry_backoff_ns[index],
        ) catch std.math.maxInt(u64);
    }

    fn transmitReadyPmtuProbeAt(
        self: *Connection,
        now_ns: u64,
    ) Error!void {
        self.pmtu_probe_retry_deadline_ns = null;
        _ = self.sendPmtuProbeAt(
            // Handshake-created connections cap this value to the peer's
            // max_udp_payload_size, so timer-driven probes cannot exceed the
            // authenticated transport-parameter limit.
            self.config.max_datagram_size,
            now_ns,
        ) catch |err| switch (err) {
            error.DatagramTooLarge, error.MessageOversize => {
                if (!self.path0.pmtud.onProbeSendTooLarge(
                    self.config.max_datagram_size,
                    now_ns,
                )) return err;
                self.clearPmtuProbeRetry();
                return;
            },
            error.AntiAmplificationLimited,
            error.CongestionLimited,
            error.PacingLimited,
            => {
                self.schedulePmtuProbeRetry(err, now_ns);
                return;
            },
            else => |other| return other,
        };
        self.clearPmtuProbeRetry();
    }

    pub fn servicePmtuTimerAt(self: *Connection, now_ns: u64) bool {
        if (!self.path0.pmtud.serviceRaiseTimer(now_ns, self.config.max_datagram_size)) return false;
        self.applyCurrentPmtuToPath();
        return true;
    }

    pub fn sendPmtuProbeAt(self: *Connection, peer_max_udp_payload: usize, sent_time_ns: ?u64) Error!?usize {
        try self.validateNextPacketNumber();
        const probe_size = self.path0.pmtud.probeSize(peer_max_udp_payload) orelse {
            self.clearPmtuProbeRetry();
            return null;
        };
        if (probe_size > self.config.max_datagram_size) return error.DatagramTooLarge;

        const packet_number = self.path0.space.next_packet_number;
        const packet_number_len: u8 = 4;
        const overhead = 1 + self.config.peer_connection_id.len + packet_number_len + quic.protection.aead_tag_len;
        if (probe_size <= overhead + 1) return null;
        const target_payload_len = probe_size - overhead;
        std.debug.assert(self.scratch.send_packet.capacity >= probe_size);

        // Build PING plus PADDING directly in the final packet payload region,
        // then let the in-place protector overwrite it with ciphertext.
        const packet_storage = self.scratch.send_packet.allocatedSlice();
        const payload_offset = overhead - quic.protection.aead_tag_len;
        const payload = packet_storage[payload_offset..][0..target_payload_len];
        @memset(payload, 0);
        payload[0] = @intFromEnum(quic.FrameType.ping);

        try self.path0.congestion.reserve(probe_size);
        errdefer self.path0.congestion.discard(probe_size);
        try self.path0.space.sent.sentInFlightAtWithPmtuAndDatagramSizeAndEpochAndPathEpoch(
            packet_number,
            true,
            true,
            probe_size,
            probe_size,
            .not_ect,
            sent_time_ns,
            probe_size,
            self.pmtu_probe_epoch,
            self.pmtu_path_epoch,
        );
        errdefer _ = self.path0.space.sent.forget(packet_number);
        // PING/PADDING probes carry no application data that needs recovery.
        // The sent-packet tracker retains their identity for ACK/loss and
        // bytes-in-flight accounting. Never enqueue them in generic recovery:
        // a PTO retransmission would strip probe identity and could not validate
        // the larger path size even if its copy were acknowledged.
        try self.sendPayloadPacketWithPacketNumberLenAt(
            packet_number,
            payload,
            packet_number_len,
            .not_ect,
            sent_time_ns,
            true,
            true,
            false,
            true,
            &self.path0,
            self.config.peer,
        );
        self.path0.space.next_packet_number += 1;
        self.path0.pmtud.onProbeSentWithIdentity(
            packet_number,
            self.pmtu_probe_epoch,
            probe_size,
        );
        self.clearPmtuProbeRetry();
        self.refreshLossTimeDeadline();
        self.applyCurrentPmtuToPath();
        return probe_size;
    }

    pub fn peerAddressValidated(self: Connection) bool {
        return self.peer_address_validated;
    }

    /// Return the currently selected peer UDP path. Authenticated probing-only
    /// packets are answered on their source path without changing this value;
    /// authenticated non-probing traffic commits a NAT rebinding or migration.
    pub fn peerAddress(self: Connection) net.IpAddress {
        return self.config.peer;
    }

    /// Return the UDP endpoint selected for current-path sends. The endpoint
    /// remains caller-owned and must outlive the connection.
    pub fn sendEndpoint(self: Connection) *quic.runtime.Endpoint {
        return self.send_endpoint;
    }

    pub fn setPeerAddressValidated(self: *Connection, validated: bool) void {
        self.peer_address_validated = validated;
        if (validated) {
            self.peer_preferred_address_migration_active = false;
            self.peer_address_bytes_received = 0;
            self.peer_address_bytes_sent = 0;
            self.path_validation_retry_deadline_ns = null;
            self.last_validated_peer_path = .init(
                self.config.peer,
                self.send_endpoint,
                self.config.peer_connection_id,
                self.spin_bit_value,
                self.spin_largest_received_packet_number,
            );
        }
    }

    fn validateReceiveEndpoint(self: *const Connection, received_on: ?*quic.runtime.Endpoint) Error!*quic.runtime.Endpoint {
        const endpoint = received_on orelse self.endpoint;
        // RFC 10069 paths may own independent local sockets; require only
        // that the endpoint belongs to the same runtime/io as the connection.
        if (endpoint.io.userdata != self.endpoint.io.userdata or
            endpoint.io.vtable != self.endpoint.io.vtable)
        {
            return error.InvalidReceiveEndpoint;
        }
        return endpoint;
    }

    fn commitReceiveEndpoint(
        self: *Connection,
        received_on: *quic.runtime.Endpoint,
        frames: []const quic.Frame,
        path_id: u32,
    ) void {
        // RFC 10069 extra paths never migrate the connection's send endpoint;
        // each path owns its local socket (or shares the current one).
        if (path_id != 0) return;
        if (received_on == self.send_endpoint or !hasNonProbingFrame(frames)) {
            return;
        }
        if (self.config.local_endpoint == .client and
            self.peer_preferred_address_migration_active and
            received_on == self.last_validated_peer_path.endpoint)
        {
            // Delayed traffic on the retained server path is valid during
            // preferred-address probing, but only validation failure may
            // restore that local socket as the send path.
            return;
        }
        if (received_on == self.endpoint or
            received_on == self.preferred_endpoint)
        {
            // RFC 9000 commits a path change only after authenticated
            // non-probing traffic. Probing packets retain an exact response
            // endpoint separately without moving ordinary sends.
            self.send_endpoint = received_on;
            if (self.peer_address_validated and
                self.last_validated_peer_path.peer.eql(&self.config.peer))
            {
                self.last_validated_peer_path.endpoint = received_on;
            }
        }
    }

    fn rememberCurrentValidatedPeerPath(self: *Connection) void {
        if (!self.peer_address_validated) return;
        self.last_validated_peer_path = .init(
            self.config.peer,
            self.send_endpoint,
            self.config.peer_connection_id,
            self.spin_bit_value,
            self.spin_largest_received_packet_number,
        );
    }

    /// Apply role-specific source-address policy before authentication. Clients
    /// accept only their selected server tuple plus the retained validated tuple
    /// during preferred-address migration. Servers that advertised
    /// disable_active_migration discard a new client IP while still allowing a
    /// source-port NAT rebinding within the non-system port class. Every server
    /// rejects system/non-system port-scope transitions. These drops precede
    /// packet-number reconstruction, reset-token comparison, and frame parsing.
    fn shouldDiscardPeerAddressBeforeAuthentication(
        self: *const Connection,
        from: net.IpAddress,
    ) bool {
        if (self.config.local_endpoint == .server) {
            // Match s2n-quic's RFC 6335-aware default migration policy. User
            // and dynamic ports can be rewritten by NATs and are one
            // non-system class; crossing into or out of the privileged system
            // range is not treated as ordinary rebinding.
            if (peerAddressCrossesSystemPortScope(
                self.config.peer,
                from,
            )) return true;
            // RFC 9000 section 9 allows an endpoint that advertised
            // disable_active_migration to drop traffic from a new peer IP.
            // A source-port change can be NAT rebinding and remains eligible
            // for authentication and the normal rebinding path below.
            return self.config.local_disable_active_migration and
                !peerAddressSameIp(self.config.peer, from);
        }
        if (self.config.peer.eql(&from)) return false;
        return !self.peer_preferred_address_migration_active or
            !self.last_validated_peer_path.peer.eql(&from);
    }

    pub fn recordPeerAddressBytesReceived(self: *Connection, bytes: usize) void {
        if (self.peer_address_validated) return;
        self.peer_address_bytes_received = std.math.add(usize, self.peer_address_bytes_received, bytes) catch std.math.maxInt(usize);
    }

    pub fn recordPeerAddressDatagramReceived(self: *Connection, now_ns: u64, bytes: usize) Error!?LossDetectionTimerDeadline {
        const was_blocked = self.antiAmplificationLimitRemaining() == 0;
        self.recordPeerAddressBytesReceived(bytes);
        if (!was_blocked) return null;
        return try self.serviceLossDetectionTimer(now_ns);
    }

    pub fn antiAmplificationLimitRemaining(self: Connection) ?usize {
        // RFC 9000 section 8.1 limits only servers before address
        // validation. A client probing a preferred address or initiating
        // migration must be able to send PATH_CHALLENGE before receiving any
        // bytes on that path.
        if (!self.isAntiAmplificationLimited()) return null;
        const limit = std.math.mul(usize, self.peer_address_bytes_received, anti_amplification_multiplier) catch std.math.maxInt(usize);
        if (self.peer_address_bytes_sent >= limit) return 0;
        return limit - self.peer_address_bytes_sent;
    }

    fn reserveAntiAmplification(self: *Connection, bytes: usize) Error!void {
        const remaining = self.antiAmplificationLimitRemaining() orelse return;
        if (bytes > remaining) return error.AntiAmplificationLimited;
        self.peer_address_bytes_sent = std.math.add(usize, self.peer_address_bytes_sent, bytes) catch std.math.maxInt(usize);
    }

    fn releaseAntiAmplification(self: *Connection, bytes: usize) void {
        if (!self.isAntiAmplificationLimited()) return;
        self.peer_address_bytes_sent -|= bytes;
    }

    /// RFC 9000 §8.1 anti-amplification for one path. Path 0 keeps the
    /// connection-level migration accounting; extra paths track their own
    /// received/sent budget until validation succeeds.
    fn antiAmplificationLimitRemainingFor(
        self: *const Connection,
        path: *const quic.path.State,
    ) ?usize {
        if (path.space.path_id == 0) {
            return self.antiAmplificationLimitRemaining();
        }
        if (self.config.local_endpoint != .server or path.validated) {
            return null;
        }
        const limit = std.math.mul(
            usize,
            path.anti_amplification_received,
            anti_amplification_multiplier,
        ) catch std.math.maxInt(usize);
        if (path.anti_amplification_sent >= limit) return 0;
        return limit - path.anti_amplification_sent;
    }

    fn reserveAntiAmplificationFor(
        self: *Connection,
        path: *quic.path.State,
        bytes: usize,
    ) Error!void {
        const remaining = self.antiAmplificationLimitRemainingFor(path) orelse
            return;
        if (bytes > remaining) return error.AntiAmplificationLimited;
        if (path.space.path_id == 0) {
            self.peer_address_bytes_sent = std.math.add(
                usize,
                self.peer_address_bytes_sent,
                bytes,
            ) catch std.math.maxInt(usize);
        } else {
            path.anti_amplification_sent = std.math.add(
                usize,
                path.anti_amplification_sent,
                bytes,
            ) catch std.math.maxInt(usize);
        }
    }

    fn releaseAntiAmplificationFor(
        self: *Connection,
        path: *quic.path.State,
        bytes: usize,
    ) void {
        if (path.space.path_id == 0) {
            self.releaseAntiAmplification(bytes);
            return;
        }
        if (self.config.local_endpoint != .server or path.validated) return;
        path.anti_amplification_sent -|= bytes;
    }

    fn isAntiAmplificationLimited(self: Connection) bool {
        return self.config.local_endpoint == .server and
            !self.peer_address_validated;
    }

    pub fn findCandidatePathBudget(
        self: *const Connection,
        peer: net.IpAddress,
    ) ?usize {
        for (self.candidate_path_budgets, 0..) |entry, index| {
            const budget = entry orelse continue;
            if (budget.peer.eql(&peer)) return index;
        }
        return null;
    }

    fn candidatePathBudgetReferenced(
        self: *const Connection,
        peer: net.IpAddress,
    ) bool {
        for (self.path_response_targets.items[self.path_response_target_head..]) |target| {
            const candidate = target.peer orelse continue;
            if (candidate.eql(&peer)) return true;
        }
        return false;
    }

    fn prepareCandidatePathBudget(
        self: *Connection,
        peer: net.IpAddress,
    ) Error!usize {
        if (self.findCandidatePathBudget(peer)) |index| return index;
        for (self.candidate_path_budgets, 0..) |entry, index| {
            if (entry == null) return index;
        }
        for (0..self.candidate_path_budgets.len) |offset| {
            const index = (self.candidate_path_eviction_cursor + offset) %
                self.candidate_path_budgets.len;
            const existing = self.candidate_path_budgets[index].?;
            if (self.candidatePathBudgetReferenced(existing.peer)) continue;
            self.candidate_path_eviction_cursor =
                (index + 1) % self.candidate_path_budgets.len;
            return index;
        }
        return error.PathValidationLimit;
    }

    fn recordCandidatePathBytesReceived(
        self: *Connection,
        index: usize,
        peer: net.IpAddress,
        bytes: usize,
    ) void {
        if (self.config.local_endpoint != .server) return;
        const slot = &self.candidate_path_budgets[index];
        if (slot.* == null or !slot.*.?.peer.eql(&peer)) {
            slot.* = .{ .peer = peer };
        }
        slot.*.?.bytes_received = std.math.add(
            usize,
            slot.*.?.bytes_received,
            bytes,
        ) catch std.math.maxInt(usize);
    }

    fn takeCandidatePathBudget(
        self: *Connection,
        peer: net.IpAddress,
    ) ?CandidatePathBudget {
        const index = self.findCandidatePathBudget(peer) orelse return null;
        const budget = self.candidate_path_budgets[index].?;
        self.candidate_path_budgets[index] = null;
        return budget;
    }

    fn sendPayloadPacketAt(
        self: *Connection,
        packet_number: u64,
        payload: []const u8,
        sent_time_ns: ?u64,
        pace_packet: bool,
        payload_in_packet_storage: bool,
    ) Error!void {
        try self.sendPayloadPacketWithPacketNumberLenAt(
            packet_number,
            payload,
            quic.protection.packetNumberLenForPayload(packet_number, self.path0.space.sent.largestAcknowledged(), payload.len),
            .not_ect,
            sent_time_ns,
            true,
            pace_packet,
            false,
            payload_in_packet_storage,
            &self.path0,
            self.config.peer,
        );
    }

    fn sealCurrentShortPacketInto(
        self: *const Connection,
        packet: []u8,
        options: quic.protection.ShortPacketOptions,
        path_id: u32,
    ) Error![]u8 {
        if (path_id != 0) {
            // Extra RFC 10069 paths use the PPN nonce. Prepared key sets are
            // cached for the initial path only, so build the adjusted value
            // key set per packet; this path is not on the single-path fast
            // path.
            return quic.protection.sealShortPacketInto(
                packet,
                quic.protection.withPathIv(
                    self.send_key_phase.currentKeys(),
                    path_id,
                ),
                options,
            );
        }
        if (comptime quic.protection.prepared_packet_protection_enabled) {
            if (self.prepared_keys.send()) |prepared| {
                return quic.protection.sealShortPacketIntoPrepared(
                    packet,
                    prepared,
                    options,
                );
            }
        }
        return quic.protection.sealShortPacketInto(
            packet,
            self.send_key_phase.currentKeys(),
            options,
        );
    }

    fn sealCurrentShortPacketInPlace(
        self: *const Connection,
        packet: []u8,
        options: quic.protection.ShortPacketOptions,
        path_id: u32,
    ) Error![]u8 {
        if (path_id != 0) {
            return quic.protection.sealShortPacketInPlace(
                packet,
                quic.protection.withPathIv(
                    self.send_key_phase.currentKeys(),
                    path_id,
                ),
                options,
            );
        }
        if (comptime quic.protection.prepared_packet_protection_enabled) {
            if (self.prepared_keys.send()) |prepared| {
                return quic.protection.sealShortPacketInPlacePrepared(
                    packet,
                    prepared,
                    options,
                );
            }
        }
        return quic.protection.sealShortPacketInPlace(
            packet,
            self.send_key_phase.currentKeys(),
            options,
        );
    }

    fn sendPayloadPacketWithPacketNumberLenAt(
        self: *Connection,
        packet_number: u64,
        payload: []const u8,
        packet_number_len: u8,
        ecn: quic.packet_space.EcnCodepoint,
        sent_time_ns: ?u64,
        ack_eliciting: bool,
        pace_packet: bool,
        automatic_ecn: bool,
        payload_in_packet_storage: bool,
        path: *quic.path.State,
        peer: net.IpAddress,
    ) Error!void {
        const sizing_options: quic.protection.ShortPacketOptions = .{
            .destination_connection_id = self.pathDestinationCid(path),
            .packet_number = packet_number,
            .packet_number_len = packet_number_len,
            // Header-bit values do not affect packet length. Keep sizing
            // mutation-free; the fixed-bit generator advances only when the
            // packet has passed pacing preflight and will actually be sealed.
            .fixed_bit = true,
            .spin_bit = false,
            .key_phase = self.send_key_phase.currentKeyPhase(),
            .payload = payload,
        };
        const packet_len = try quic.protection.shortPacketLen(sizing_options);
        const now_ns = sent_time_ns orelse self.monotonicNowNs();
        if (pace_packet) {
            if (path.pacer.deadlineAt(
                now_ns,
                packet_len,
                path.congestion.congestion_window,
                path.rtt_stats.smoothedOrInitial(),
            )) |deadline| {
                self.pacing_blocked_until_ns = deadline;
                return error.PacingLimited;
            }
        }
        // Connection initialization reserves a full single-packet buffer, so
        // no allocation can occur after this transaction starts mutating
        // key-update, anti-amplification, or nonce state.
        std.debug.assert(self.scratch.send_packet.capacity >= packet_len);

        // Pacing is a retryable preflight result. Check it before key updates
        // or AEAD sealing so a deferred retransmission cannot consume a nonce
        // and then retry the same packet number. Recovery/congestion callers
        // can safely roll back their metadata without hidden crypto state.
        try self.prepareAeadForEncryption(packet_number, sent_time_ns);
        try self.reserveAntiAmplificationFor(path, packet_len);
        errdefer self.releaseAntiAmplificationFor(path, packet_len);
        const packet_options: quic.protection.ShortPacketOptions = .{
            .destination_connection_id = self.pathDestinationCid(path),
            .packet_number = packet_number,
            .packet_number_len = packet_number_len,
            .fixed_bit = self.nextFixedBit(),
            .spin_bit = self.nextSpinBit(),
            .key_phase = self.send_key_phase.currentKeyPhase(),
            .payload = payload,
        };
        const packet_storage = self.scratch.send_packet.allocatedSlice();
        const packet = if (payload_in_packet_storage) blk: {
            const payload_offset = 1 + self.pathDestinationCid(path).len +
                @as(usize, packet_number_len);
            std.debug.assert(
                payload.ptr == packet_storage.ptr + payload_offset,
            );
            break :blk try self.sealCurrentShortPacketInPlace(
                packet_storage[0..packet_len],
                packet_options,
                path.space.path_id,
            );
        } else try self.sealCurrentShortPacketInto(
            packet_storage,
            packet_options,
            path.space.path_id,
        );
        self.recordPacketEncrypted();
        // AEAD sealing consumes the (key phase, packet number) nonce even when
        // the UDP socket subsequently accepts no datagram. Callers roll back
        // recovery, congestion, flow credit, and sent-map state on that error,
        // but the packet number itself must never be reused for new plaintext.
        errdefer path.space.next_packet_number = packet_number + 1;
        const path_endpoint = self.pathSendEndpoint(path);
        path_endpoint.sendBytesWithEcn(peer, packet, ecn) catch |err| switch (err) {
            error.EcnUnavailable => if (automatic_ecn and
                self.handleAutomaticEcnUnavailable(ecn))
            blk: {
                std.debug.assert(
                    path.space.sent.rewritePacketEcn(packet_number, .not_ect),
                );
                break :blk try path_endpoint.sendBytesWithEcn(
                    peer,
                    packet,
                    .not_ect,
                );
            } else return err,
            else => return err,
        };
        self.noteOneRttPacketSent(path, packet_number, packet.len, now_ns, ack_eliciting);
        if (pace_packet) {
            path.pacer.onPacketSentAt(
                now_ns,
                packet.len,
                path.congestion.congestion_window,
                path.rtt_stats.smoothedOrInitial(),
            );
            path.congestion.onPacketSent(packet_number);
        }
        self.pacing_blocked_until_ns = null;
    }

    fn aeadConfidentialityLimit(self: Connection) u64 {
        return @min(
            self.config.aead_confidentiality_limit,
            self.send_key_phase.currentKeys().confidentialityLimit(),
        );
    }

    fn aeadIntegrityLimit(self: Connection) u64 {
        return @min(
            self.config.aead_integrity_limit,
            self.receive_key_phase.currentKeys().integrityLimit(),
        );
    }

    fn prepareAeadForEncryption(
        self: *Connection,
        packet_number: u64,
        now_ns: ?u64,
    ) Error!void {
        const limit = self.aeadConfidentialityLimit();
        if (self.send_key_generation_encrypted_packets < limit) return;
        if (limit == 0 or self.pending_key_update_ack_threshold != null) {
            try self.enterAeadLimitReached("confidentiality limit", null, false);
            return error.AeadLimitReached;
        }
        self.advanceSendKeyPhase(packet_number, now_ns);
    }

    fn recordPacketEncrypted(self: *Connection) void {
        self.send_key_generation_encrypted_packets +|= 1;
    }

    fn advanceSendKeyPhase(
        self: *Connection,
        first_packet_number: u64,
        now_ns: ?u64,
    ) void {
        self.send_key_phase.initiateKeyUpdate();
        self.prepared_keys.replaceSend(self.send_key_phase.currentKeys());
        self.pending_key_update_ack_threshold = first_packet_number;
        self.send_key_generation_encrypted_packets = 0;
        if (self.config.qlog_observer) |observer| {
            observer.keyUpdated(
                self.qlogEventTime(now_ns orelse self.monotonicNowNs()),
                "local_update",
                oneRttKeyType(self.config.local_endpoint),
                self.send_key_phase.keyUpdateCount(),
            );
        }
    }

    fn recordAuthenticationFailureAt(self: *Connection, now_ns: ?u64) Error!void {
        self.receive_authentication_failures +|= 1;
        if (self.receive_authentication_failures < self.aeadIntegrityLimit()) return;
        try self.enterAeadLimitReached("integrity limit", nsToMs(now_ns), true);
        return error.AeadLimitReached;
    }

    /// Resolve a failed 1-RTT authentication attempt as either a stateless
    /// reset or an ordinary AEAD integrity failure.
    ///
    /// RFC 9000 section 10.3 permits reset-token comparison only after packet
    /// processing fails. In-place receive paths therefore copy the trailing
    /// candidate before decryption, but call this helper only from an
    /// `AuthenticationFailed` catch. A matching reset does not consume the
    /// peer's AEAD integrity budget and moves directly to draining for three
    /// current application-data PTOs.
    fn handleAuthenticationFailureAt(
        self: *Connection,
        reset_candidate: ?[quic.stateless_reset.token_len]u8,
        now_ns: ?u64,
    ) Error {
        if (reset_candidate) |candidate| {
            if (self.peer_connection_ids.detectStatelessResetToken(candidate) != null) {
                const event_now_ns = now_ns orelse self.monotonicNowNs();
                self.enterStatelessResetDraining(
                    nanosToMillisFloor(event_now_ns),
                    nanosToMillisCeil(self.basePtoNanos()),
                ) catch |err| return err;
                return error.ConnectionClosed;
            }
        }
        self.recordAuthenticationFailureAt(now_ns) catch |err| return err;
        return error.AuthenticationFailed;
    }

    fn handlePacketProtectionErrorAt(
        self: *Connection,
        protection_error: quic.protection.Error,
        reset_candidate: ?[quic.stateless_reset.token_len]u8,
        now_ns: ?u64,
    ) Error {
        if (protection_error == error.AuthenticationFailed) {
            return self.handleAuthenticationFailureAt(
                reset_candidate,
                now_ns,
            );
        }
        if (protection_error == error.InvalidReservedBits) {
            self.closeTransportAt(
                @intFromEnum(quic.TransportErrorCode.protocol_violation),
                0,
                "reserved bits",
                nsToMs(now_ns),
                null,
            ) catch |err| return err;
        }
        return protection_error;
    }

    fn enterAeadLimitReached(
        self: *Connection,
        reason_phrase: []const u8,
        now_ms: ?u64,
        send_close: bool,
    ) Error!void {
        const code = @intFromEnum(quic.TransportErrorCode.aead_limit_reached);
        if (send_close) {
            // Integrity exhaustion counts failed decryptions and does not
            // consume outgoing confidentiality budget, so RFC 9001 permits a
            // final protected CONNECTION_CLOSE. Socket/allocation failure must
            // not prevent the mandatory local terminal transition.
            self.closeLocally(.{
                .application = false,
                .error_code = code,
                .frame_type = 0,
                .reason_phrase = reason_phrase,
                .now_ms = now_ms,
            }) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => return,
            };
            return;
        }
        // Once outgoing confidentiality keys are exhausted, even a close
        // packet would exceed their AEAD limit. In both cases record terminal
        // state locally so no further packet can be processed or emitted.
        try self.setCloseInfo(.{
            .application = false,
            .error_code = code,
            .frame_type = 0,
            .reason_phrase = reason_phrase,
            .state = .closing,
            .now_ms = now_ms,
            .pto_ms = null,
        });
    }

    pub fn retransmitPto(self: *Connection) Error!bool {
        return self.retransmitPtoAt(self.monotonicNowNs());
    }

    pub fn retransmitPtoAt(self: *Connection, now_ns: ?u64) Error!bool {
        return (try self.retransmitPtoProbesAt(now_ns, 1)) != 0;
    }

    pub fn retransmitPtoProbesAt(self: *Connection, now_ns: ?u64, max_probes: usize) Error!usize {
        if (max_probes == 0) return 0;
        var total: usize = 0;
        if (!self.path0.abandoned) {
            total += try self.retransmitPtoProbesForPath(
                &self.path0,
                self.pmtu_path_epoch,
                now_ns,
                max_probes,
            );
        }
        for (self.extra_paths.items) |*path| {
            if (path.abandoned) continue;
            if (total >= max_probes) break;
            total += try self.retransmitPtoProbesForPath(
                path,
                0,
                now_ns,
                max_probes - total,
            );
        }
        return total;
    }

    fn retransmitPtoProbesForPath(
        self: *Connection,
        path: *quic.path.State,
        path_epoch: u32,
        now_ns: ?u64,
        max_probes: usize,
    ) Error!usize {
        if (max_probes == 0) return 0;
        if (path.recovery.pendingCount() == 0) {
            if (path.space.sent
                .latestNonProbeAckElicitingInFlightSentTimeForPathEpoch(
                path_epoch,
            ) == null) {
                return 0;
            }
            try self.sendPtoFallbackProbeOnPath(path, path_epoch, now_ns);
            self.incrementPtoCountFor(path);
            return 1;
        }
        const limit = @min(max_probes, path.recovery.pendingCount());
        // The GSO/sendmmsg probe batch is a path-0 fast path; extra paths use
        // the single-candidate loop so their per-path state stays isolated.
        if (path.space.path_id == 0 and limit > 1) {
            return try self.retransmitPtoProbeBatchesAt(now_ns, limit);
        }
        var sent_count: usize = 0;
        while (sent_count < limit) : (sent_count += 1) {
            const candidate = path.recovery.ptoCandidateAt(sent_count) orelse break;
            try self.retransmitCandidateOnPath(
                candidate,
                .pto_probe,
                now_ns,
                path,
                path_epoch,
            );
        }
        if (sent_count != 0) self.incrementPtoCountFor(path);
        return sent_count;
    }

    fn ptoProbeRequestsImmediateAck(self: Connection) bool {
        // A peer transport-parameter advertisement, rather than the legacy
        // direct-key enable flag alone, proves that IMMEDIATE_ACK is legal.
        return self.config.enable_ack_frequency and
            self.config.peer_min_ack_delay != null;
    }

    /// Probe an outstanding flight whose original packet carried no
    /// retransmittable bytes (for example a pure RFC 9221 DATAGRAM). A
    /// negotiated peer receives a fresh IMMEDIATE_ACK; legacy peers receive a
    /// PING with normal recovery ownership. Neither path replays unreliable
    /// application payload.
    fn sendPtoFallbackProbeAt(
        self: *Connection,
        sent_time_ns: ?u64,
    ) Error!void {
        return self.sendPtoFallbackProbeOnPath(
            &self.path0,
            self.pmtu_path_epoch,
            sent_time_ns,
        );
    }

    fn sendPtoFallbackProbeOnPath(
        self: *Connection,
        path: *quic.path.State,
        path_epoch: u32,
        sent_time_ns: ?u64,
    ) Error!void {
        try self.validateNextPacketNumberFor(path);
        const packet_number = path.space.next_packet_number;
        const request_immediate_ack = self.ptoProbeRequestsImmediateAck();
        const payload = [_]u8{if (request_immediate_ack)
            @intFromEnum(quic.FrameType.immediate_ack)
        else
            @intFromEnum(quic.FrameType.ping)};
        const packet_number_len = quic.protection.packetNumberLenForPayload(
            packet_number,
            path.space.sent.largestAcknowledged(),
            payload.len,
        );
        const packet_len = try quic.protection.shortPacketLen(.{
            .destination_connection_id = self.config.peer_connection_id,
            .packet_number = packet_number,
            .packet_number_len = packet_number_len,
            .payload = &payload,
        });
        if (packet_len > self.sendDatagramSizeFor(path) or
            packet_len > self.endpoint.limits.max_datagram_size)
        {
            return error.DatagramTooLarge;
        }
        std.debug.assert(self.scratch.send_packet.capacity >= packet_len);

        path.congestion.onPtoProbeSent(packet_len);
        errdefer path.congestion.discard(packet_len);
        // IMMEDIATE_ACK is deliberately not retransmitted: every future PTO
        // creates a fresh request. Legacy PING retains recovery ownership.
        const tracked_recovery = !request_immediate_ack;
        if (tracked_recovery) _ = try path.recovery.trackSent(
            packet_number,
            &payload,
        );
        errdefer if (tracked_recovery) {
            _ = path.recovery.forgetPacketNumber(packet_number);
        };
        try path.space.sent.sentAtWithDatagramSizeAndPathEpoch(
            packet_number,
            true,
            packet_len,
            packet_len,
            .not_ect,
            sent_time_ns orelse self.monotonicNowNs(),
            path_epoch,
        );
        errdefer _ = path.space.sent.forget(packet_number);
        try self.sendPayloadPacketWithPacketNumberLenAt(
            packet_number,
            &payload,
            packet_number_len,
            .not_ect,
            sent_time_ns,
            true,
            true,
            false,
            false,
            path,
            path.peer orelse self.config.peer,
        );
        path.space.next_packet_number += 1;
    }

    pub fn retransmitPacketThresholdLoss(self: *Connection) Error!bool {
        return self.retransmitSinglePacketThresholdLoss();
    }

    /// Retransmit multiple payload groups already declared lost by ACK-driven
    /// packet-threshold detection.
    ///
    /// `applyReceivedFrames` marks all eligible sent packets lost in one pass,
    /// so event loops should drain more than one recovery candidate before
    /// waiting for PTO. Stopping cleanly when the reduced congestion window is
    /// full or pacing defers the next packet lets a later ACK/timer resume the
    /// same queue without turning ordinary loss recovery into an
    /// application-visible send failure.
    pub fn retransmitPacketThresholdLosses(
        self: *Connection,
        max_retransmissions: usize,
    ) Error!usize {
        if (self.path0.abandoned) return 0;
        var retransmitted: usize = 0;
        while (retransmitted < max_retransmissions) {
            const largest = self.path0.space.sent.largestAcknowledged() orelse break;
            const candidate = self.path0.recovery.packetThresholdCandidate(
                largest,
                quic.packet_space.default_packet_threshold,
            ) orelse break;
            self.retransmitCandidate(
                candidate,
                .congestion_controlled,
            ) catch |err| switch (err) {
                error.CongestionLimited, error.PacingLimited => break,
                else => return err,
            };
            retransmitted += 1;
        }
        return retransmitted;
    }

    /// Retransmit packet-threshold losses already marked on an RFC 10069 path
    /// above the initial path. Path 0 delegates to the existing API.
    pub fn retransmitPathPacketThresholdLosses(
        self: *Connection,
        path_id: u32,
        max_retransmissions: usize,
    ) (Error || error{InvalidPathId})!usize {
        if (path_id == 0) {
            return self.retransmitPacketThresholdLosses(max_retransmissions);
        }
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        if (path.abandoned) return 0;
        var retransmitted: usize = 0;
        while (retransmitted < max_retransmissions) {
            const largest = path.space.sent.largestAcknowledged() orelse break;
            const candidate = path.recovery.packetThresholdCandidate(
                largest,
                quic.packet_space.default_packet_threshold,
            ) orelse break;
            self.retransmitCandidateOnPath(
                candidate,
                .congestion_controlled,
                null,
                path,
                0,
            ) catch |err| switch (err) {
                error.CongestionLimited, error.PacingLimited => break,
                else => return err,
            };
            retransmitted += 1;
        }
        return retransmitted;
    }

    fn retransmitSinglePacketThresholdLoss(
        self: *Connection,
    ) Error!bool {
        const largest = self.path0.space.sent.largestAcknowledged() orelse return false;
        const candidate = self.path0.recovery.packetThresholdCandidate(largest, quic.packet_space.default_packet_threshold) orelse return false;
        try self.retransmitCandidate(candidate, .congestion_controlled);
        return true;
    }

    pub fn retransmitTimeThresholdLoss(self: *Connection, now_ns: u64, loss_delay_ns: u64) Error!bool {
        if (self.path0.abandoned) return false;
        const pto_anchor_before =
            self.path0.space.sent.latestAckElicitingInFlightSentTimeForPathEpoch(
                self.pmtu_path_epoch,
            );
        const largest = self.path0.space.sent.largestAcknowledged();
        if (largest == null and self.path0.pmtud.active_probe_packet_number == null) {
            return false;
        }
        const lost = self.path0.space.sent.detectTimeThresholdLossForProbeAndPathEpoch(
            now_ns,
            loss_delay_ns,
            largest,
            self.path0.pmtud.active_probe_packet_number,
            self.path0.pmtud.active_probe_epoch,
            self.pmtu_path_epoch,
        );
        if (loss_delay_ns == self.path0.rtt_stats.lossDelay()) {
            self.loss_time_deadline_ns = lost.next_loss_time_ns;
        } else {
            self.refreshLossTimeDeadline();
        }
        if (lost.bytes > 0 or lost.probe_bytes > 0) {
            const loss_generation = self.path0.space.sent.currentLossGeneration();
            self.recordPacketsLost(lost.packets);
            self.observeLostPackets(now_ns, "time_threshold");
            self.path0.congestion.onLostAt(
                lost.current_path_bytes,
                lost.current_path_largest_nonprobe_sent_time_ns,
                now_ns,
            );
            self.path0.congestion.discard(lost.current_path_probe_bytes);
            if (lost.active_pmtu_probe_packet_number) |packet_number| {
                self.path0.pmtud.onProbeLostWithIdentity(
                    packet_number,
                    lost.active_pmtu_probe_epoch,
                    lost.active_pmtu_probe_size.?,
                    self.config.max_datagram_size,
                    now_ns,
                );
            }
            self.reportLostPmtuEvidence(loss_generation, now_ns);
            self.applyCurrentPmtuToPath();
            if (lost.current_path_bytes > 0) {
                _ = self.applyPersistentCongestionIfDetected();
            }
        }
        if (self.path0.space.sent.latestAckElicitingInFlightSentTimeForPathEpoch(
            self.pmtu_path_epoch,
        ) !=
            pto_anchor_before)
        {
            // Loss state is committed before retransmission. Rearm here so a
            // later DatagramTooLarge/pacing/socket error cannot leave the new
            // PTO anchor using the prior epoch. A successful retransmission
            // then advances once more for the newly sent packet's own arm.
            self.pto_jitter_state.rearm();
        }
        var retransmitted = false;
        const scan_count = self.path0.space.sent.packets.items.len;
        var packet_index: usize = 0;
        while (packet_index < scan_count) : (packet_index += 1) {
            // retransmitCandidate appends a SentPacket and may reallocate the
            // backing list. Copy this record before the mutation rather than
            // retaining a `for` iterator into potentially invalid storage.
            const packet = self.path0.space.sent.packets.items[packet_index];
            if (!packet.lost) continue;
            const candidate = self.path0.recovery.packetNumberCandidate(packet.packet_number) orelse continue;
            if (candidate.packet_number != packet.packet_number) continue;
            try self.retransmitCandidate(candidate, .congestion_controlled);
            retransmitted = true;
        }
        return retransmitted;
    }

    pub fn timeThresholdLossDeadline(self: *const Connection, loss_delay_ns: u64) ?u64 {
        // Ordinary QUIC loss requires a later ACK. A DPLPMTUD probe has no
        // retransmittable application data, but a lone probe still needs a
        // time-threshold deadline so its search state can be retried.
        const largest = self.path0.space.sent.largestAcknowledged();
        if (largest == null and self.path0.pmtud.active_probe_packet_number == null) {
            return null;
        }
        return self.path0.space.sent.timeThresholdLossDeadlineForProbeAndPathEpoch(
            loss_delay_ns,
            largest,
            self.path0.pmtud.active_probe_packet_number,
            self.path0.pmtud.active_probe_epoch,
            self.pmtu_path_epoch,
        );
    }

    pub fn refreshLossTimeDeadline(self: *Connection) void {
        self.loss_time_deadline_ns = self.timeThresholdLossDeadline(
            self.path0.rtt_stats.lossDelay(),
        );
    }

    pub fn ptoBackoffCount(self: Connection) u8 {
        return self.path0.pto_count;
    }

    /// Whether this connection randomizes its established 1-RTT PTO.
    pub fn ptoJitterEnabled(self: Connection) bool {
        return self.pto_jitter_state.enabled();
    }

    pub fn ptoJitterEpoch(self: Connection) u64 {
        return self.pto_jitter_state.currentEpoch();
    }

    /// Peer ACK delay used by application-data PTO. Requests that may already
    /// be active at the peer widen the bound immediately; an ACK of the latest
    /// request commits its value and can safely lower the bound again.
    pub fn peerMaxAckDelayForPtoNanos(self: Connection) u64 {
        const requested_ns = std.math.mul(
            u64,
            self.unconfirmed_max_ack_delay_us orelse 0,
            std.time.ns_per_us,
        ) catch std.math.maxInt(u64);
        return @max(self.path0.rtt_stats.max_ack_delay, requested_ns);
    }

    fn basePtoNanos(self: Connection) u64 {
        return self.basePtoNanosFor(&self.path0);
    }

    /// Largest base PTO across all open paths. RFC 10069 §2.6 requires the
    /// closing and draining states to persist for at least three times this
    /// value instead of three times the single-path PTO.
    fn largestPtoNanos(self: Connection) u64 {
        var largest = self.basePtoNanos();
        for (self.extra_paths.items) |*path| {
            if (path.abandoned) continue;
            const pto = path.rtt_stats.ptoWithMaxAckDelay(
                self.peerMaxAckDelayForPtoNanos(),
            );
            if (pto > largest) largest = pto;
        }
        return largest;
    }

    fn basePtoNanosFor(
        self: Connection,
        path: *const quic.path.State,
    ) u64 {
        return path.rtt_stats.ptoWithMaxAckDelay(
            self.peerMaxAckDelayForPtoNanos(),
        );
    }

    /// Whether this connection preserves the contiguous prefix buffered when
    /// RESET_STREAM arrives for application delivery before its reset event.
    pub fn resetPartialDeliveryEnabled(self: Connection) bool {
        return self.config.enable_reset_partial_delivery;
    }

    pub fn ptoPeriod(self: Connection) u64 {
        var period = self.basePtoNanos();
        var remaining = self.path0.pto_count;
        while (remaining != 0) : (remaining -= 1) {
            period = std.math.mul(u64, period, 2) catch return quic.rtt.max_pto_ns;
            if (period >= quic.rtt.max_pto_ns) return quic.rtt.max_pto_ns;
        }
        return @min(@max(period, quic.rtt.timer_granularity_ns), quic.rtt.max_pto_ns);
    }

    /// Effective PTO recovery period for the currently armed epoch. Repeated
    /// scheduler reads cannot move an already published deadline.
    pub fn jitteredPtoPeriod(self: *const Connection) u64 {
        return self.pto_jitter_state.period(
            self.basePtoNanos(),
            self.path0.pto_count,
            quic.rtt.timer_granularity_ns,
            quic.rtt.max_pto_ns,
        );
    }

    pub fn ptoDeadline(self: *const Connection) ?u64 {
        if (self.close_info != null or self.idle_timed_out) return null;
        var deadline = if (self.path0.abandoned)
            null
        else
            self.ptoDeadlineFor(&self.path0, self.pmtu_path_epoch);
        for (self.extra_paths.items) |*path| {
            if (path.abandoned) continue;
            const candidate = self.ptoDeadlineFor(path, 0);
            if (candidate) |value| {
                deadline = if (deadline) |current|
                    @min(current, value)
                else
                    value;
            }
        }
        return deadline;
    }

    fn ptoDeadlineFor(
        self: *const Connection,
        path: *const quic.path.State,
        path_epoch: u32,
    ) ?u64 {
        const sent_time = if (path.recovery.pendingCount() != 0)
            path.space.sent.latestAckElicitingInFlightSentTimeForPathEpoch(
                path_epoch,
            )
        else
            path.space.sent.latestNonProbeAckElicitingInFlightSentTimeForPathEpoch(
                path_epoch,
            );
        const anchor = sent_time orelse {
            // Recovery owns stable payload groups until any copy is ACKed. A
            // packet can be declared lost, removing it from the in-flight PTO
            // base, while its recovery group still needs retransmission. Do not
            // leave such orphaned groups timerless; arm an immediate PTO so the
            // blocking/runtime pump can emit a fresh probe and re-establish a
            // normal in-flight deadline.
            return if (path.recovery.pendingCount() != 0) 0 else null;
        };
        const period = self.pto_jitter_state.period(
            self.basePtoNanosFor(path),
            path.pto_count,
            quic.rtt.timer_granularity_ns,
            quic.rtt.max_pto_ns,
        );
        return std.math.add(u64, anchor, period) catch
            std.math.maxInt(u64);
    }

    pub fn lossDetectionTimerDeadline(self: *const Connection) ?LossDetectionTimerDeadline {
        if (self.close_info != null or self.idle_timed_out) return null;
        var has_recoverable_data = !self.path0.abandoned and
            self.path0.recovery.pendingCount() != 0;
        var has_ack_eliciting_in_flight = !self.path0.abandoned and
            self.path0.space.sent
                .latestNonProbeAckElicitingInFlightSentTimeForPathEpoch(
                self.pmtu_path_epoch,
            ) != null;
        for (self.extra_paths.items) |*path| {
            if (path.abandoned) continue;
            has_recoverable_data = has_recoverable_data or
                path.recovery.pendingCount() != 0;
            has_ack_eliciting_in_flight = has_ack_eliciting_in_flight or
                path.space.sent.latestNonProbeAckElicitingInFlightSentTimeForPathEpoch(0) != null;
        }
        const has_active_pmtu_probe = self.path0.pmtud.active_probe_packet_number != null;
        if (!has_recoverable_data and !has_ack_eliciting_in_flight and
            !has_active_pmtu_probe) return null;

        const loss_time = self.loss_time_deadline_ns;
        // PMTU probes are intentionally absent from generic recovery, so only
        // arm PTO when there is retransmittable data. A lone probe is retired
        // by its time-threshold deadline and then re-armed by PMTU state.
        const pto_time = if (has_recoverable_data or
            has_ack_eliciting_in_flight) self.ptoDeadline() else null;
        if (loss_time) |loss_deadline| {
            if (pto_time == null or loss_deadline <= pto_time.?) {
                return .{ .kind = .loss_time, .deadline_ns = loss_deadline };
            }
        }
        if (pto_time) |pto_deadline| return .{ .kind = .pto, .deadline_ns = pto_deadline };
        return null;
    }

    pub fn serviceLossDetectionTimer(self: *Connection, now_ns: u64) Error!?LossDetectionTimerDeadline {
        const deadline = self.lossDetectionTimerDeadline() orelse return null;
        if (now_ns < deadline.deadline_ns) return null;
        switch (deadline.kind) {
            .loss_time => {
                _ = try self.retransmitTimeThresholdLoss(now_ns, self.path0.rtt_stats.lossDelay());
            },
            .pto => {
                _ = try self.retransmitPtoProbesAt(now_ns, 2);
            },
        }
        return deadline;
    }

    const PreparedPtoProbe = struct {
        candidate: quic.recovery.Candidate,
        packet_number: u64,
        packet_number_len: u8,
        payload_len: usize,
        packet_len: usize,
        request_immediate_ack: bool,
    };

    const PtoProbeBatchResult = struct {
        sent_count: usize,
        /// Every sealed probe consumes its AEAD nonce, including a socket-
        /// rejected suffix after a partial batch submission.
        protected_count: usize,
        send_error: ?net.Socket.SendError = null,
    };

    fn retransmitPtoProbeBatchesAt(self: *Connection, now_ns: ?u64, limit: usize) Error!usize {
        var sent_count: usize = 0;
        while (sent_count < limit) {
            const remaining = limit - sent_count;
            const result = try self.retransmitPtoProbeBatchAt(sent_count, remaining, now_ns);
            sent_count += result.sent_count;
            if (result.send_error) |err| {
                // A sendmmsg-style backend can emit a prefix before the next
                // datagram fails. Those probes are real PTO transmissions even
                // though the caller still needs the socket error.
                if (sent_count != 0) self.incrementPtoCount();
                return err;
            }
            if (result.sent_count == 0) break;
            if (result.sent_count < @min(remaining, max_batch_packets)) break;
        }
        if (sent_count != 0) self.incrementPtoCount();
        return sent_count;
    }

    fn retransmitPtoProbeBatchAt(self: *Connection, first_candidate_index: usize, remaining_limit: usize, sent_time_ns: ?u64) Error!PtoProbeBatchResult {
        const batch_limit = @min(remaining_limit, max_batch_packets);
        var probes: [max_batch_packets]PreparedPtoProbe = undefined;
        var total_packet_len: usize = 0;
        var count: usize = 0;
        var simulated_pacer = self.path0.pacer;
        var paced_blocked_until_ns: ?u64 = null;
        const now_ns = sent_time_ns orelse self.monotonicNowNs();
        while (count < batch_limit) : (count += 1) {
            const candidate = self.path0.recovery.ptoCandidateAt(first_candidate_index + count) orelse break;
            const packet_number = std.math.add(u64, self.path0.space.next_packet_number, count) catch return error.InvalidPacketNumber;
            if (packet_number > quic.protection.max_packet_number) return error.InvalidPacketNumber;
            var payload_len = candidate.payload.len;
            var request_immediate_ack = self.ptoProbeRequestsImmediateAck();
            if (request_immediate_ack) {
                payload_len = std.math.add(usize, payload_len, 1) catch
                    return error.InvalidPayloadLength;
            }
            var packet_number_len = quic.protection.packetNumberLenForPayload(packet_number, self.path0.space.sent.largestAcknowledged(), payload_len);
            var packet_len =
                try quic.protection.shortPacketLenForPayloadLen(
                    self.config.peer_connection_id.len,
                    packet_number,
                    packet_number_len,
                    payload_len,
                );
            if (request_immediate_ack and
                (packet_len > self.currentSendDatagramSize() or
                    packet_len > self.endpoint.limits.max_datagram_size))
            {
                // A full-sized reliable payload is more important than this
                // optional hint. Retry it unchanged when no byte remains.
                request_immediate_ack = false;
                payload_len = candidate.payload.len;
                packet_number_len = quic.protection.packetNumberLenForPayload(packet_number, self.path0.space.sent.largestAcknowledged(), payload_len);
                packet_len = try quic.protection.shortPacketLen(.{
                    .destination_connection_id = self.config.peer_connection_id,
                    .packet_number = packet_number,
                    .packet_number_len = packet_number_len,
                    .payload = candidate.payload,
                });
            }
            if (packet_len > self.currentSendDatagramSize() or
                packet_len > self.endpoint.limits.max_datagram_size)
            {
                return error.DatagramTooLarge;
            }

            if (self.antiAmplificationLimitRemaining()) |credit| {
                const reserved = std.math.add(usize, total_packet_len, packet_len) catch return error.AntiAmplificationLimited;
                if (reserved > credit) {
                    if (count != 0) break;
                    return error.AntiAmplificationLimited;
                }
            }

            if (simulated_pacer.deadlineAt(
                now_ns,
                packet_len,
                self.path0.congestion.congestion_window,
                self.path0.rtt_stats.smoothedOrInitial(),
            )) |deadline| {
                paced_blocked_until_ns = deadline;
                if (count != 0) break;
                self.pacing_blocked_until_ns = deadline;
                return error.PacingLimited;
            }
            simulated_pacer.onPacketSentAt(
                now_ns,
                packet_len,
                self.path0.congestion.congestion_window,
                self.path0.rtt_stats.smoothedOrInitial(),
            );

            probes[count] = .{
                .candidate = candidate,
                .packet_number = packet_number,
                .packet_number_len = packet_number_len,
                .payload_len = payload_len,
                .packet_len = packet_len,
                .request_immediate_ack = request_immediate_ack,
            };
            total_packet_len = std.math.add(usize, total_packet_len, packet_len) catch return error.InvalidPayloadLength;
        }
        if (count == 0) return .{
            .sent_count = 0,
            .protected_count = 0,
        };
        try self.scratch.send_packet.ensureTotalCapacity(
            self.endpoint.allocator,
            total_packet_len,
        );

        try self.reserveAntiAmplificationFor(&self.path0, total_packet_len);
        errdefer self.releaseAntiAmplificationFor(&self.path0, total_packet_len);

        var tracked_congestion: usize = 0;
        errdefer if (tracked_congestion != 0) self.path0.congestion.discard(tracked_congestion);
        var recorded_recovery_count: usize = 0;
        errdefer {
            var i: usize = 0;
            while (i < recorded_recovery_count) : (i += 1) {
                _ = self.path0.recovery.forgetPacketNumber(probes[i].packet_number);
            }
        }
        var tracked_sent_count: usize = 0;
        errdefer {
            var i: usize = 0;
            while (i < tracked_sent_count) : (i += 1) {
                _ = self.path0.space.sent.forget(probes[i].packet_number);
            }
        }

        for (probes[0..count]) |probe| {
            self.path0.congestion.onPtoProbeSent(probe.packet_len);
            tracked_congestion += probe.packet_len;
            try self.path0.recovery.recordRetransmission(probe.candidate.group_index, probe.packet_number);
            recorded_recovery_count += 1;
            try self.path0.space.sent.sentAtWithDatagramSizeAndPathEpoch(
                probe.packet_number,
                true,
                probe.packet_len,
                probe.packet_len,
                .not_ect,
                sent_time_ns,
                self.pmtu_path_epoch,
            );
            tracked_sent_count += 1;
        }

        self.scratch.send_packet.items.len = self.scratch.send_packet.capacity;
        defer self.scratch.send_packet.items.len = 0;

        var datagrams: [max_batch_packets][]const u8 = undefined;
        var packet_offset: usize = 0;
        var protected_count: usize = 0;
        errdefer if (protected_count != 0) {
            self.path0.space.next_packet_number += protected_count;
        };
        for (probes[0..count], 0..) |probe, i| {
            try self.prepareAeadForEncryption(
                probe.packet_number,
                sent_time_ns,
            );
            const packet_storage = self.scratch.send_packet
                .items[packet_offset..][0..probe.packet_len];
            const options: quic.protection.ShortPacketOptions = .{
                .destination_connection_id = self.config.peer_connection_id,
                .packet_number = probe.packet_number,
                .packet_number_len = probe.packet_number_len,
                .fixed_bit = self.nextFixedBit(),
                .spin_bit = self.nextSpinBit(),
                .key_phase = self.send_key_phase.currentKeyPhase(),
                .payload = if (probe.request_immediate_ack) blk: {
                    const payload_offset = 1 +
                        self.config.peer_connection_id.len +
                        @as(usize, probe.packet_number_len);
                    const payload = packet_storage[payload_offset..][0..probe.payload_len];
                    @memcpy(
                        payload[0..probe.candidate.payload.len],
                        probe.candidate.payload,
                    );
                    payload[payload.len - 1] =
                        @intFromEnum(quic.FrameType.immediate_ack);
                    break :blk payload;
                } else probe.candidate.payload,
            };
            const packet = if (probe.request_immediate_ack)
                try self.sealCurrentShortPacketInPlace(
                    packet_storage,
                    options,
                    0,
                )
            else
                try self.sealCurrentShortPacketInto(
                    packet_storage,
                    options,
                    0,
                );
            self.recordPacketEncrypted();
            protected_count += 1;
            datagrams[i] = packet;
            std.debug.assert(packet.len == probe.packet_len);
            packet_offset += packet.len;
        }

        const send_result = try self.send_endpoint.sendManyBytesProgress(self.config.peer, datagrams[0..count]);
        std.debug.assert(send_result.sent_count <= count);

        // All recovery and congestion entries are reserved before the socket
        // call so no allocation can fail after packets are visible on the
        // network. If only a prefix was accepted, retain exactly that prefix
        // and transactionally discard the unsent suffix. Protection has still
        // consumed every nonce, so packet-number progress follows the complete
        // sealed batch rather than only the socket-visible prefix.
        var sent_packet_len: usize = 0;
        for (probes[0..send_result.sent_count]) |probe| {
            self.noteOneRttPacketSent(
                &self.path0,
                probe.packet_number,
                probe.packet_len,
                now_ns,
                true,
            );
            sent_packet_len += probe.packet_len;
            self.path0.pacer.onPacketSentAt(
                now_ns,
                probe.packet_len,
                self.path0.congestion.congestion_window,
                self.path0.rtt_stats.smoothedOrInitial(),
            );
            self.path0.congestion.onPacketSent(probe.packet_number);
        }
        self.releaseAntiAmplificationFor(
            &self.path0,
            total_packet_len - sent_packet_len,
        );
        self.path0.congestion.discard(total_packet_len - sent_packet_len);
        for (probes[send_result.sent_count..count]) |probe| {
            _ = self.path0.recovery.forgetPacketNumber(probe.packet_number);
            _ = self.path0.space.sent.forget(probe.packet_number);
        }
        self.pacing_blocked_until_ns = paced_blocked_until_ns;
        self.path0.space.next_packet_number += protected_count;
        protected_count = 0;
        return .{
            .sent_count = send_result.sent_count,
            .protected_count = count,
            .send_error = send_result.send_error,
        };
    }

    fn retransmitCandidate(self: *Connection, candidate: quic.recovery.Candidate, mode: RetransmitMode) Error!void {
        try self.retransmitCandidateAt(candidate, mode, self.monotonicNowNs());
    }

    fn retransmitCandidateAt(self: *Connection, candidate: quic.recovery.Candidate, mode: RetransmitMode, sent_time_ns: ?u64) Error!void {
        return self.retransmitCandidateOnPath(
            candidate,
            mode,
            sent_time_ns,
            &self.path0,
            self.pmtu_path_epoch,
        );
    }

    fn retransmitCandidateOnPath(
        self: *Connection,
        candidate: quic.recovery.Candidate,
        mode: RetransmitMode,
        sent_time_ns: ?u64,
        path: *quic.path.State,
        path_epoch: u32,
    ) Error!void {
        try self.validateNextPacketNumberFor(path);
        const packet_number = path.space.next_packet_number;
        var payload = candidate.payload;
        var payload_in_packet_storage = false;
        var request_immediate_ack = mode == .pto_probe and
            self.ptoProbeRequestsImmediateAck();
        if (request_immediate_ack) {
            const augmented_len = std.math.add(
                usize,
                candidate.payload.len,
                1,
            ) catch return error.InvalidPayloadLength;
            const augmented_packet_number_len =
                quic.protection.packetNumberLenForPayload(
                    packet_number,
                    path.space.sent.largestAcknowledged(),
                    augmented_len,
                );
            const augmented_packet_len =
                try quic.protection.shortPacketLenForPayloadLen(
                    self.config.peer_connection_id.len,
                    packet_number,
                    augmented_packet_number_len,
                    augmented_len,
                );
            if (augmented_packet_len <= self.sendDatagramSizeFor(path) and
                augmented_packet_len <= self.endpoint.limits.max_datagram_size)
            {
                const payload_offset = 1 +
                    self.config.peer_connection_id.len +
                    @as(usize, augmented_packet_number_len);
                const augmented = self.scratch.send_packet.allocatedSlice()[payload_offset..][0..augmented_len];
                @memcpy(
                    augmented[0..candidate.payload.len],
                    candidate.payload,
                );
                augmented[augmented_len - 1] =
                    @intFromEnum(quic.FrameType.immediate_ack);
                payload = augmented;
                payload_in_packet_storage = true;
            } else {
                request_immediate_ack = false;
            }
        }
        const packet_number_len = quic.protection.packetNumberLenForPayload(
            packet_number,
            path.space.sent.largestAcknowledged(),
            payload.len,
        );
        const packet_len = try quic.protection.shortPacketLen(.{
            .destination_connection_id = self.config.peer_connection_id,
            .packet_number = packet_number,
            .packet_number_len = packet_number_len,
            .payload = payload,
        });
        if (packet_len > self.sendDatagramSizeFor(path) or
            packet_len > self.endpoint.limits.max_datagram_size)
        {
            return error.DatagramTooLarge;
        }
        std.debug.assert(self.scratch.send_packet.capacity >= packet_len);
        switch (mode) {
            .congestion_controlled => try path.congestion.reserve(packet_len),
            .pto_probe => path.congestion.onPtoProbeSent(packet_len),
        }
        errdefer path.congestion.discard(packet_len);

        try path.recovery.recordRetransmission(candidate.group_index, packet_number);
        errdefer _ = path.recovery.forgetPacketNumber(packet_number);
        try path.space.sent.sentAtWithDatagramSizeAndPathEpoch(
            packet_number,
            true,
            packet_len,
            packet_len,
            .not_ect,
            sent_time_ns orelse self.monotonicNowNs(),
            path_epoch,
        );
        errdefer _ = path.space.sent.forget(packet_number);
        try self.sendPayloadPacketWithPacketNumberLenAt(
            packet_number,
            payload,
            packet_number_len,
            .not_ect,
            sent_time_ns,
            true,
            true,
            false,
            payload_in_packet_storage,
            path,
            path.peer orelse self.config.peer,
        );
        path.space.next_packet_number += 1;
    }

    fn incrementPtoCount(self: *Connection) void {
        self.incrementPtoCountFor(&self.path0);
    }

    fn incrementPtoCountFor(self: *Connection, path: *quic.path.State) void {
        _ = self;
        if (path.pto_count != std.math.maxInt(u8)) path.pto_count += 1;
    }

    pub fn markPacketAcknowledged(self: *Connection, packet_number: u64) bool {
        defer self.refreshLossTimeDeadline();
        const pto_base_before = self.basePtoNanos();
        const pto_anchor_before =
            self.path0.space.sent.latestAckElicitingInFlightSentTimeForPathEpoch(
                self.pmtu_path_epoch,
            );
        const handshake_done_group =
            self.handshake_status.recoveryGroupId();
        const ack_frequency_updated = if (self
            .latest_in_flight_ack_frequency) |latest|
            self.path0.recovery.groupIdForPacketNumber(packet_number) ==
                latest.recovery_group_id
        else
            false;
        const marked_sent = self.path0.space.sent.markAcknowledged(packet_number);
        const removed_recovery = self.path0.recovery.acknowledgePacketNumber(packet_number);
        if (ack_frequency_updated) {
            const latest = self.latest_in_flight_ack_frequency.?;
            self.path0.rtt_stats.max_ack_delay = std.math.mul(
                u64,
                latest.request_max_ack_delay_us,
                std.time.ns_per_us,
            ) catch std.math.maxInt(u64);
            self.latest_in_flight_ack_frequency = null;
            self.unconfirmed_max_ack_delay_us = null;
        }
        if (handshake_done_group) |group_id| {
            self.handshake_status.onRecoveryUpdated(
                self.path0.recovery.containsGroupId(group_id),
            );
        }
        if (marked_sent) {
            if (self.pending_key_update_ack_threshold) |threshold| {
                if (packet_number >= threshold) self.pending_key_update_ack_threshold = null;
            }
        }
        if (self.path0.space.sent.latestAckElicitingInFlightSentTimeForPathEpoch(
            self.pmtu_path_epoch,
        ) !=
            pto_anchor_before or
            self.basePtoNanos() != pto_base_before)
        {
            self.pto_jitter_state.rearm();
        }
        self.reclaimRequestedLocalStreamsAfterAck();
        return marked_sent or removed_recovery;
    }

    pub fn pendingRecoveryCount(self: Connection) usize {
        return self.path0.recovery.pendingCount();
    }

    /// Whether recovery still protects application/control delivery rather
    /// than only idempotent receive-credit advertisements.
    pub fn pendingDeliveryRecovery(self: Connection) bool {
        return self.path0.recovery.hasPendingDeliveryFrames();
    }

    /// STREAM bytes/FIN or RESET delivery still protected for one send half.
    /// Unrelated streams and connection receive-credit frames are excluded.
    pub fn pendingStreamDeliveryRecovery(self: *Connection, stream_id: u64) bool {
        return self.path0.recovery.hasPendingStreamData(stream_id) or self.path0.recovery.hasPendingResetStream(stream_id);
    }

    pub fn sendAck(self: *Connection, ack_delay: u64) Error!void {
        var stack_ranges: [quic.packet_space.ReceivedPacketTracker.stack_ack_range_capacity]quic.AckRange = undefined;
        var heap_ranges: ?[]quic.AckRange = null;
        defer if (heap_ranges) |ranges| self.endpoint.allocator.free(ranges);
        const ack = try self.ackFrameForSend(ack_delay, &stack_ranges, &heap_ranges);
        const frames = [_]quic.Frame{.{ .ack = ack }};
        if (self.path0.abandoned) {
            const path_id = self.firstUsablePathId() orelse
                return error.ConnectionClosed;
            try self.sendOnPath(path_id, &frames);
        } else {
            try self.send(&frames);
        }
        self.ackDelaySent();
    }

    /// Submit the cumulative ACK once without waiting for pacing or
    /// congestion. A refused attempt leaves the ACK pending for the caller's
    /// next receive turn or the delayed-ACK timer; deadline-bounded receive
    /// paths use this so outbound pacing cannot block them indefinitely.
    pub fn trySendAck(self: *Connection, ack_delay: u64) Error!void {
        var stack_ranges: [quic.packet_space.ReceivedPacketTracker.stack_ack_range_capacity]quic.AckRange = undefined;
        var heap_ranges: ?[]quic.AckRange = null;
        defer if (heap_ranges) |ranges| self.endpoint.allocator.free(ranges);
        const ack = try self.ackFrameForSend(ack_delay, &stack_ranges, &heap_ranges);
        const frames = [_]quic.Frame{.{ .ack = ack }};
        try self.trySend(&frames);
        self.ackDelaySent();
    }

    /// Send application frames together with the cumulative ACK currently
    /// pending for received packets.
    ///
    /// Echo/RPC-style protocols naturally produce a response immediately after
    /// reading a request. Combining the ACK with that response avoids an extra
    /// protected UDP datagram and syscall while preserving the ordinary ACK
    /// range, recovery, congestion, and delayed-ACK bookkeeping. If sending
    /// fails, `ackDelaySent` is not called and the ACK remains pending.
    pub fn sendWithPendingAck(
        self: *Connection,
        frames: []const quic.Frame,
        ack_delay: u64,
    ) Error!void {
        if (frames.len == 0) return self.sendAck(ack_delay);
        var stack_ranges: [
            quic.packet_space.ReceivedPacketTracker.stack_ack_range_capacity
        ]quic.AckRange = undefined;
        var heap_ranges: ?[]quic.AckRange = null;
        defer if (heap_ranges) |ranges| self.endpoint.allocator.free(ranges);
        const ack = try self.ackFrameForSend(
            ack_delay,
            &stack_ranges,
            &heap_ranges,
        );
        var stack_frames: [pending_ack_frame_stack_capacity]quic.Frame =
            undefined;
        const combined = try appendPendingAck(
            self.endpoint.allocator,
            &stack_frames,
            frames,
            ack,
        );
        defer if (combined.ptr != stack_frames[0..].ptr) {
            self.endpoint.allocator.free(combined);
        };
        try self.send(combined);
        self.ackDelaySent();
    }

    /// One-attempt counterpart to `sendWithPendingAck` for endpoint-owned
    /// packetizers. Pacing leaves the cumulative ACK pending so the exact
    /// application frames can be retried after the next transport wake-up.
    pub fn trySendWithPendingAck(
        self: *Connection,
        frames: []const quic.Frame,
        ack_delay: u64,
    ) Error!void {
        return self.trySendWithPendingAckAt(
            frames,
            ack_delay,
            self.monotonicNowNs(),
        );
    }

    /// Timestamped one-attempt counterpart used by composed packet writers
    /// that already sampled their event-loop clock for pacing and recovery.
    pub fn trySendWithPendingAckAt(
        self: *Connection,
        frames: []const quic.Frame,
        ack_delay: u64,
        sent_time_ns: u64,
    ) Error!void {
        var stack_ranges: [
            quic.packet_space.ReceivedPacketTracker.stack_ack_range_capacity
        ]quic.AckRange = undefined;
        var heap_ranges: ?[]quic.AckRange = null;
        defer if (heap_ranges) |ranges| self.endpoint.allocator.free(ranges);
        const ack = try self.ackFrameForSend(
            ack_delay,
            &stack_ranges,
            &heap_ranges,
        );
        var stack_frames: [pending_ack_frame_stack_capacity]quic.Frame =
            undefined;
        const combined = try appendPendingAck(
            self.endpoint.allocator,
            &stack_frames,
            frames,
            ack,
        );
        defer if (combined.ptr != stack_frames[0..].ptr) {
            self.endpoint.allocator.free(combined);
        };
        try self.sendAutomaticallyAt(combined, sent_time_ns);
        self.ackDelaySent();
    }

    pub fn sendAckWithEcn(self: *Connection, ack_delay: u64, ecn_counts: quic.EcnCounts) Error!void {
        var stack_ranges: [quic.packet_space.ReceivedPacketTracker.stack_ack_range_capacity]quic.AckRange = undefined;
        var heap_ranges: ?[]quic.AckRange = null;
        defer if (heap_ranges) |ranges| self.endpoint.allocator.free(ranges);
        var ack = try self.ackFrameForSend(ack_delay, &stack_ranges, &heap_ranges);
        ack.ecn_counts = ecn_counts;
        const frames = [_]quic.Frame{.{ .ack = ack }};
        try self.send(&frames);
        self.ackDelaySent();
    }

    fn ackFrameForSend(
        self: Connection,
        ack_delay: u64,
        stack_ranges: *[quic.packet_space.ReceivedPacketTracker.stack_ack_range_capacity]quic.AckRange,
        heap_ranges: *?[]quic.AckRange,
    ) Error!quic.AckFrame {
        return self.ackFrameForSendFor(
            &self.path0,
            ack_delay,
            stack_ranges,
            heap_ranges,
        );
    }

    fn ackFrameForSendFor(
        self: Connection,
        path: *const quic.path.State,
        ack_delay: u64,
        stack_ranges: *[quic.packet_space.ReceivedPacketTracker.stack_ack_range_capacity]quic.AckRange,
        heap_ranges: *?[]quic.AckRange,
    ) Error!quic.AckFrame {
        const extra_ranges = if (path.space.received.ranges.items.len == 0)
            0
        else
            path.space.received.ranges.items.len - 1;
        if (extra_ranges <= stack_ranges.len) {
            return path.space.received.ackFrameInto(stack_ranges, ack_delay);
        }
        const allocated = try self.endpoint.allocator.alloc(quic.AckRange, extra_ranges);
        heap_ranges.* = allocated;
        return path.space.received.ackFrameInto(allocated, ack_delay);
    }

    /// Send the cumulative PATH_ACK for an RFC 10069 path above the initial
    /// path. Path 0 delegates to the ordinary ACK path.
    pub fn sendPathAck(
        self: *Connection,
        path_id: u32,
        ack_delay: u64,
    ) (Error || error{ MultipathControlPending, InvalidPathId, PathNotValidated, PathAbandoned })!void {
        if (path_id == 0) return self.sendAck(ack_delay);
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        var stack_ranges: [quic.packet_space.ReceivedPacketTracker.stack_ack_range_capacity]quic.AckRange = undefined;
        var heap_ranges: ?[]quic.AckRange = null;
        defer if (heap_ranges) |ranges| self.endpoint.allocator.free(ranges);
        const ack = try self.ackFrameForSendFor(
            path,
            ack_delay,
            &stack_ranges,
            &heap_ranges,
        );
        const frames = [_]quic.Frame{.{ .path_ack = .{
            .path_id = path_id,
            .ack = ack,
        } }};
        // RFC 10069 §3.4.3: after a path is abandoned its connection IDs are
        // retired, so a PATH_ACK for in-flight packets on that path has to
        // travel on a different open path.
        if (path.abandoned) {
            const other = self.firstOpenPathId() orelse
                return error.PathAbandoned;
            return self.sendOnPath(other, &frames);
        }
        try self.sendOnPath(path_id, &frames);
    }

    pub fn sendAckForDelayNs(self: *Connection, ack_delay_ns: u64) Error!void {
        try self.sendAck(try self.encodedLocalAckDelayNanos(ack_delay_ns));
    }

    pub fn sendAckWithEcnForDelayNs(self: *Connection, ack_delay_ns: u64, ecn_counts: quic.EcnCounts) Error!void {
        try self.sendAckWithEcn(try self.encodedLocalAckDelayNanos(ack_delay_ns), ecn_counts);
    }

    /// Immediately acknowledge a processed packet batch when required.
    ///
    /// HTTP/3's blocking packet pump uses one ACK for an entire GRO batch. ACK,
    /// PADDING, and close-only batches do not elicit another ACK, preventing an
    /// ACK loop while still releasing sender congestion credit for STREAM and
    /// flow-control packets.
    pub fn sendAckForPacketsIfNeeded(
        self: *Connection,
        packets: []const ReceivedPacket,
    ) Error!bool {
        return self.sendAckForPacketsIfNeededMode(packets, false);
    }

    /// Single-attempt counterpart to `sendAckForPacketsIfNeeded` for
    /// deadline-bounded receive paths. Pacing, congestion, or flow-control
    /// refusal leaves the ACK pending instead of blocking the caller.
    pub fn trySendAckForPacketsIfNeeded(
        self: *Connection,
        packets: []const ReceivedPacket,
    ) Error!bool {
        return self.sendAckForPacketsIfNeededMode(packets, true);
    }

    fn sendAckForPacketsIfNeededMode(
        self: *Connection,
        packets: []const ReceivedPacket,
        comptime try_only: bool,
    ) Error!bool {
        var ack_eliciting_count: u64 = 0;
        var largest_packet_number = self.path0.space.received.largestReceived();
        var reordered = false;
        for (packets) |*packet| {
            if (!frame_traits.ackEliciting(packet.frames)) continue;
            ack_eliciting_count +|= 1;
            if (largest_packet_number) |largest| {
                if (packet.packet.packet_number < largest) {
                    const gap = largest - packet.packet.packet_number;
                    if (self.ack_reordering_threshold != 0 and
                        gap >= self.ack_reordering_threshold)
                    {
                        reordered = true;
                    }
                } else {
                    largest_packet_number = packet.packet.packet_number;
                }
            } else {
                largest_packet_number = packet.packet.packet_number;
            }
        }
        if (ack_eliciting_count == 0) return false;
        return self.sendAckForObservedPacketMetadataMode(
            ack_eliciting_count,
            reordered,
            try_only,
        );
    }

    /// Apply ACK policy to one borrowed packet view.
    ///
    /// This is the allocation-free counterpart to
    /// `sendAckForPacketsIfNeeded`; it lets synchronous frame visitors retain
    /// the same delayed/immediate ACK behavior without manufacturing an owned
    /// `ReceivedPacket` solely for its packet number and frame slice.
    pub fn sendAckForPacketIfNeeded(
        self: *Connection,
        packet_number: u64,
        frames: []const quic.Frame,
    ) Error!bool {
        if (!frame_traits.ackEliciting(frames)) return false;
        const reordered = if (self.path0.space.received.largestReceived()) |largest|
            packet_number < largest and
                self.ack_reordering_threshold != 0 and
                largest - packet_number >= self.ack_reordering_threshold
        else
            false;
        return self.sendAckForObservedPacketMetadata(1, reordered);
    }

    /// Account for one ack-eliciting packet without applying the send policy.
    ///
    /// Large batch receivers use this to coalesce one ACK across several
    /// packets; `sendAckIfDue` applies the threshold/reordering decision at
    /// batch end. The delayed-ACK timer is armed on the first packet so a
    /// stalled reader still acknowledges promptly.
    pub fn noteAckElicitingPacket(self: *Connection) void {
        self.ack_eliciting_since_last_ack +|= 1;
        self.ack_eliciting_received_total +|= 1;
        self.scheduleAckDelayIfNeeded();
    }

    /// ACK threshold currently in force. Bulk decimation raises the threshold
    /// after the configured number of received ack-eliciting packets; the
    /// delayed-ACK timer and the reordering check remain independent.
    fn effectiveAckElicitingThreshold(self: Connection) u64 {
        if (!self.ack_frequency_received and
            self.ack_decimation_threshold != 0 and
            self.ack_eliciting_received_total >= self.ack_decimation_after)
        {
            return self.ack_decimation_threshold;
        }
        return self.ack_eliciting_threshold;
    }

    /// Apply the local ACK policy to packets already accounted by
    /// `noteAckElicitingPacket`. Returns whether an ACK was sent.
    pub fn sendAckIfDue(self: *Connection, reordered: bool) Error!bool {
        if (self.ack_eliciting_since_last_ack == 0) return false;
        const immediate_requested = self.immediate_ack_requested;
        if (immediate_requested) self.immediate_ack_requested = false;
        errdefer if (immediate_requested) {
            self.immediate_ack_requested = true;
        };
        if (!immediate_requested and
            self.requested_max_ack_delay != 0 and
            !reordered and
            self.ack_eliciting_since_last_ack < self.effectiveAckElicitingThreshold())
        {
            self.scheduleAckDelayIfNeeded();
            return false;
        }
        try self.sendAck(0);
        return true;
    }

    fn sendAckForObservedPacketMetadata(
        self: *Connection,
        ack_eliciting_count: u64,
        reordered: bool,
    ) Error!bool {
        return self.sendAckForObservedPacketMetadataMode(
            ack_eliciting_count,
            reordered,
            false,
        );
    }

    /// Single-attempt counterpart used by deadline-bounded receive paths.
    /// Pacing, congestion, or flow-control refusal leaves the ACK pending
    /// instead of blocking the caller.
    pub fn trySendAckForPacketIfNeeded(
        self: *Connection,
        packet_number: u64,
        frames: []const quic.Frame,
    ) Error!bool {
        if (!frame_traits.ackEliciting(frames)) return false;
        const reordered = if (self.path0.space.received.largestReceived()) |largest|
            packet_number < largest and
                self.ack_reordering_threshold != 0 and
                largest - packet_number >= self.ack_reordering_threshold
        else
            false;
        return self.sendAckForObservedPacketMetadataMode(1, reordered, true);
    }

    fn sendAckForObservedPacketMetadataMode(
        self: *Connection,
        ack_eliciting_count: u64,
        reordered: bool,
        comptime try_only: bool,
    ) Error!bool {
        std.debug.assert(ack_eliciting_count != 0);

        const immediate_requested = self.immediate_ack_requested;
        if (immediate_requested) self.immediate_ack_requested = false;
        errdefer if (immediate_requested) {
            self.immediate_ack_requested = true;
        };

        self.ack_eliciting_since_last_ack +|= ack_eliciting_count;
        errdefer self.ack_eliciting_since_last_ack -|= ack_eliciting_count;
        self.ack_eliciting_received_total +|= ack_eliciting_count;

        if (!immediate_requested and
            self.requested_max_ack_delay != 0 and
            !reordered and
            self.ack_eliciting_since_last_ack < self.effectiveAckElicitingThreshold())
        {
            self.scheduleAckDelayIfNeeded();
            return false;
        }

        if (try_only) {
            try self.trySendAck(0);
        } else {
            try self.sendAck(0);
        }
        return true;
    }

    fn scheduleAckDelayIfNeeded(self: *Connection) void {
        if (self.requested_max_ack_delay == 0 or self.ack_delay_deadline_ns != null) return;
        const base = self.monotonicNowNs();
        const delay_ns = std.math.mul(u64, self.requested_max_ack_delay, 1_000) catch std.math.maxInt(u64);
        self.ack_delay_start_ns = base;
        self.ack_delay_deadline_ns = std.math.add(u64, base, delay_ns) catch std.math.maxInt(u64);
    }

    pub fn ackDelayDeadline(self: Connection) ?u64 {
        return self.ack_delay_deadline_ns;
    }

    /// Immediately emit the cumulative ACK selected by the local delayed-ACK
    /// policy, if one is pending. Protocol shutdown paths use this before
    /// releasing the endpoint so a final peer FIN is not left unacknowledged.
    pub fn flushPendingAck(self: *Connection) Error!bool {
        if (self.ack_eliciting_since_last_ack == 0) return false;
        const now_ns = self.monotonicNowNs();
        const start = self.ack_delay_start_ns orelse now_ns;
        try self.sendAckForDelayNs(now_ns -| start);
        return true;
    }

    /// Relative-timeout counterpart to `flushPendingAckWithDeadline`. A
    /// non-positive duration returns `Timeout` without flushing the ACK.
    pub fn flushPendingAckWithTimeout(
        self: *Connection,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!bool {
        return self.flushPendingAckWithDeadline(
            (try deadline_policy.fromTimeout(self.endpoint.io, timeout)).?,
        );
    }

    /// Flush a pending cumulative ACK before an absolute awake-clock deadline.
    /// Ownership-transfer boundaries use this when the current protocol layer
    /// will stop driving receive timers after returning to its caller.
    pub fn flushPendingAckWithDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!bool {
        _ = try deadline_policy.usableAwake(self.endpoint.io, deadline);
        if (self.ack_eliciting_since_last_ack == 0) return false;
        while (true) {
            _ = self.tryFlushPendingAck() catch |err| switch (err) {
                error.PacingLimited => {
                    try self.waitForPacingAvailabilityWithDeadline(deadline);
                    continue;
                },
                else => |other| return other,
            };
            return true;
        }
    }

    /// Attempt to flush the delayed cumulative ACK without sleeping for
    /// pacing. On failure the ACK counters and deadline remain intact.
    pub fn tryFlushPendingAck(self: *Connection) Error!bool {
        if (self.ack_eliciting_since_last_ack == 0) return false;
        const now_ns = self.monotonicNowNs();
        const start = self.ack_delay_start_ns orelse now_ns;
        const delay = try self.encodedLocalAckDelayNanos(now_ns -| start);
        try self.trySendWithPendingAck(&.{}, delay);
        return true;
    }

    pub fn serviceAckDelayTimerAt(self: *Connection, now_ns: u64) Error!void {
        const deadline = self.ack_delay_deadline_ns orelse return;
        if (now_ns < deadline) return;
        const start = self.ack_delay_start_ns orelse deadline;
        try self.sendAckForDelayNs(now_ns -| start);
    }

    fn ackDelaySent(self: *Connection) void {
        self.ack_delay_start_ns = null;
        self.ack_delay_deadline_ns = null;
        self.ack_eliciting_since_last_ack = 0;
        self.immediate_ack_requested = false;
    }

    pub fn encodedLocalAckDelayNanos(self: Connection, ack_delay_ns: u64) Error!u64 {
        return quic.rtt.encodeAckDelayNanos(ack_delay_ns, self.config.local_ack_delay_exponent) catch |err| switch (err) {
            error.InvalidAckDelayExponent => error.InvalidFrame,
        };
    }

    pub fn resetStream(self: *Connection, stream_id: u64, application_error_code: u64) Error!void {
        try self.resetStreamAt(stream_id, application_error_code, null);
    }

    /// Abort a send stream while waiting for congestion and pacing progress
    /// for at most `timeout`. A timeout before socket submission leaves the
    /// stream writable so the same reset can be retried safely.
    pub fn resetStreamWithTimeout(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.resetStreamWithDeadline(
            stream_id,
            application_error_code,
            .fromNow(self.endpoint.io, .{ .raw = timeout, .clock = .awake }),
        );
    }

    /// Abort a send stream under one caller-owned absolute awake-clock
    /// deadline. While congestion-blocked, ACK/loss/PTO state continues to be
    /// serviced; pacing sleeps never outlive the same deadline.
    pub fn resetStreamWithDeadline(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (deadline.clock != .awake or
            deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0)
        {
            return error.Timeout;
        }
        while (true) {
            if (deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0) {
                return error.Timeout;
            }
            bounded_send.runVoid(self.endpoint.io, deadline, Connection.resetStreamAt, .{ self, stream_id, application_error_code, self.monotonicNowNs() }) catch |err| switch (err) {
                error.CongestionLimited => {
                    self.servicePacketServicingTimersDeadline(deadline) catch |progress_err|
                        switch (progress_err) {
                            error.CongestionLimited => continue,
                            error.PacingLimited => {
                                try self.waitForPacingAvailabilityWithDeadline(
                                    deadline,
                                );
                                continue;
                            },
                            else => |other| return other,
                        };
                    continue;
                },
                error.PacingLimited => {
                    try self.waitForPacingAvailabilityWithDeadline(deadline);
                    continue;
                },
                else => |other| return other,
            };
            return;
        }
    }

    /// Attempt one RESET_STREAM send without sleeping for pacing. The stream
    /// remains writable when the packet cannot be submitted, so an event-loop
    /// owner can retry after its next transport-progress notification.
    pub fn tryResetStream(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
    ) Error!void {
        try self.resetStreamAt(
            stream_id,
            application_error_code,
            self.monotonicNowNs(),
        );
    }

    /// Reset a stream while guaranteeing delivery through `reliable_size`.
    /// The peer must have advertised the reset_stream_at transport parameter,
    /// and the reliable prefix must already have been submitted on the stream.
    pub fn resetStreamReliably(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        reliable_size: u64,
    ) Error!void {
        try self.resetStreamReliablyAt(
            stream_id,
            application_error_code,
            reliable_size,
            null,
        );
    }

    pub fn resetStreamReliablyWithTimeout(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        reliable_size: u64,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.resetStreamReliablyWithDeadline(
            stream_id,
            application_error_code,
            reliable_size,
            .fromNow(self.endpoint.io, .{ .raw = timeout, .clock = .awake }),
        );
    }

    pub fn resetStreamReliablyWithDeadline(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        reliable_size: u64,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (deadline.clock != .awake or
            deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0)
        {
            return error.Timeout;
        }
        while (true) {
            if (deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0) {
                return error.Timeout;
            }
            bounded_send.runVoid(self.endpoint.io, deadline, Connection.resetStreamReliablyAt, .{ self, stream_id, application_error_code, reliable_size, self.monotonicNowNs() }) catch |err| switch (err) {
                error.CongestionLimited => {
                    self.servicePacketServicingTimersDeadline(deadline) catch |progress_err|
                        switch (progress_err) {
                            error.CongestionLimited => continue,
                            error.PacingLimited => {
                                try self.waitForPacingAvailabilityWithDeadline(
                                    deadline,
                                );
                                continue;
                            },
                            else => |other| return other,
                        };
                    continue;
                },
                error.PacingLimited => {
                    try self.waitForPacingAvailabilityWithDeadline(deadline);
                    continue;
                },
                else => |other| return other,
            };
            return;
        }
    }

    pub fn tryResetStreamReliably(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        reliable_size: u64,
    ) Error!void {
        try self.resetStreamReliablyAt(
            stream_id,
            application_error_code,
            reliable_size,
            self.monotonicNowNs(),
        );
    }

    fn resetStreamReliablyAt(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        reliable_size: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        if (!self.config.reliable_reset.peer) return error.InvalidFrame;
        try self.validateNextPacketNumber();
        const entry = try self.sendStreamEntry(stream_id);
        const minimum: u64 = if (entry.required_reset_prefix) |prefix| prefix.len else 0;
        const final_size = @max(entry.highest_sent_end, minimum);
        const required_size = @max(reliable_size, minimum);
        if (required_size > final_size) return error.InvalidFrame;
        try self.sendResetStreamReliablyAt(
            stream_id,
            application_error_code,
            final_size,
            required_size,
            sent_time_ns,
        );
    }

    fn resetStreamAt(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        try self.validateNextPacketNumber();
        const entry = try self.sendStreamEntry(stream_id);
        try self.sendResetStreamAt(
            stream_id,
            application_error_code,
            entry.highest_sent_end,
            sent_time_ns,
        );
    }

    /// Send STOP_SENDING and immediately return every already-received byte to
    /// connection flow control. Later STREAM/RESET data is likewise consumed
    /// without extending this abandoned stream's receive window.
    pub fn sendStopSending(self: *Connection, stream_id: u64, application_error_code: u64) Error!void {
        try self.sendStopSendingAt(stream_id, application_error_code, null);
    }

    /// Cancel a peer send direction while waiting for congestion and pacing
    /// progress for at most `timeout`. A timeout before socket submission
    /// leaves the receive direction unchanged so the operation is retryable.
    pub fn sendStopSendingWithTimeout(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.sendStopSendingWithDeadline(
            stream_id,
            application_error_code,
            .fromNow(self.endpoint.io, .{ .raw = timeout, .clock = .awake }),
        );
    }

    /// Cancel a peer send direction under one caller-owned absolute awake-clock
    /// deadline. ACK/loss/PTO progress and pacing waits share that deadline.
    pub fn sendStopSendingWithDeadline(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (deadline.clock != .awake or
            deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0)
        {
            return error.Timeout;
        }
        while (true) {
            if (deadline.durationFromNow(self.endpoint.io).raw.nanoseconds <= 0) {
                return error.Timeout;
            }
            bounded_send.runVoid(self.endpoint.io, deadline, Connection.sendStopSendingAt, .{ self, stream_id, application_error_code, self.monotonicNowNs() }) catch |err| switch (err) {
                error.CongestionLimited => {
                    self.servicePacketServicingTimersDeadline(deadline) catch |progress_err|
                        switch (progress_err) {
                            error.CongestionLimited => continue,
                            error.PacingLimited => {
                                try self.waitForPacingAvailabilityWithDeadline(
                                    deadline,
                                );
                                continue;
                            },
                            else => |other| return other,
                        };
                    continue;
                },
                error.PacingLimited => {
                    try self.waitForPacingAvailabilityWithDeadline(deadline);
                    continue;
                },
                else => |other| return other,
            };
            return;
        }
    }

    /// Attempt one STOP_SENDING send without sleeping for pacing. The receive
    /// direction is marked stopped only after the packet reaches the socket.
    pub fn trySendStopSending(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
    ) Error!void {
        try self.sendStopSendingAt(
            stream_id,
            application_error_code,
            self.monotonicNowNs(),
        );
    }

    /// Atomically submit any still-needed RESET_STREAM and STOP_SENDING for
    /// one bidirectional stream. State is committed only after the combined
    /// packet reaches the socket.
    /// An existing reset retains its error code and final size; the requested
    /// code applies to STOP_SENDING and a reset that has not been sent yet.
    pub fn cancelStream(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
    ) Error!void {
        try self.cancelStreamAt(
            stream_id,
            application_error_code,
            null,
        );
    }

    /// One-attempt counterpart to `cancelStream`. It never sleeps for pacing,
    /// so an endpoint can retry after its next transport-progress notification.
    pub fn tryCancelStream(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
    ) Error!void {
        try self.cancelStreamAt(
            stream_id,
            application_error_code,
            self.monotonicNowNs(),
        );
    }

    /// Cancel both stream halves under one absolute awake-clock deadline.
    /// Congestion waits continue servicing ACK/loss/PTO, and pacing never
    /// outlives the caller's deadline. Before socket submission, either half
    /// remains retryable and received bytes stay owned by the connection.
    pub fn cancelStreamWithDeadline(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        return stream_cancel.withDeadline(self, stream_id, application_error_code, deadline);
    }

    pub fn cancelStreamWithTimeout(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.cancelStreamWithDeadline(
            stream_id,
            application_error_code,
            .fromNow(self.endpoint.io, .{ .raw = timeout, .clock = .awake }),
        );
    }

    fn cancelStreamAt(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        try self.validateNextPacketNumber();
        const send_stream = try self.sendStreamEntry(stream_id);
        const recv_stream = try self.recvStreamFlow(stream_id);
        const minimum: u64 = if (send_stream.required_reset_prefix) |prefix| prefix.len else 0;
        const reset_info = try stream_cancel.resetInfo(
            send_stream.reset_sent,
            send_stream.highest_sent_end,
            minimum,
            application_error_code,
        );
        const needs_reset = send_stream.final_size == null and
            (send_stream.reset_sent == null or
                send_stream.reset_sent.?.reliable_size > minimum);
        const satisfies_pending_stop = send_stream.stopped != null and
            send_stream.reset_sent == null and needs_reset;
        const needs_stop = if (recv_stream.stop_sending_sent) |existing|
            existing.application_error_code != application_error_code
        else
            true;

        var frames: [3]quic.Frame = undefined;
        var count: usize = 0;
        var prefix_needed = false;
        if (needs_reset) {
            if (send_stream.required_reset_prefix) |*prefix| {
                if (!prefix.submitted and prefix.len != 0) {
                    frames[count] = .{ .stream = .{ .stream_id = stream_id, .offset = 0, .data = prefix.bytes(), .fin = false } };
                    count += 1;
                    prefix_needed = true;
                }
                frames[count] = .{ .reset_stream_at = .{
                    .stream_id = stream_id,
                    .application_error_code = reset_info.application_error_code,
                    .final_size = reset_info.final_size,
                    .reliable_size = minimum,
                } };
            } else {
                frames[count] = .{ .reset_stream = .{
                    .stream_id = stream_id,
                    .application_error_code = reset_info.application_error_code,
                    .final_size = reset_info.final_size,
                } };
            }
            count += 1;
        }
        if (needs_stop) {
            frames[count] = .{ .stop_sending = .{
                .stream_id = stream_id,
                .application_error_code = application_error_code,
            } };
            count += 1;
        }
        if (count == 0) {
            if (recv_stream.stop_sending_sent != null) {
                _ = self.discardAbandonedReceivedAt(
                    recv_stream,
                    sent_time_ns orelse self.monotonicNowNs(),
                    sent_time_ns == null,
                );
            }
            return;
        }
        if (prefix_needed)
            try self.sendWithEcnAtImpl(frames[0..count], .not_ect, sent_time_ns, false)
        else if (sent_time_ns) |now_ns|
            try self.sendTrackedFramesEcnAt(
                frames[0..count],
                .not_ect,
                now_ns,
            )
        else
            try self.sendTrackedFrames(frames[0..count]);
        if (needs_reset) {
            if (minimum == 0)
                _ = self.path0.recovery.abandonStreamData(stream_id)
            else
                _ = self.path0.recovery.abandonStreamDataAfter(stream_id, minimum);
            _ = self.path0.recovery.abandonStreamResetsAbove(stream_id, minimum);
            send_stream.reset_sent = reset_info;
            if (satisfies_pending_stop) {
                std.debug.assert(self.pending_stop_sending_resets != 0);
                self.pending_stop_sending_resets -= 1;
            }
        }
        if (needs_stop) {
            recv_stream.stop_sending_sent = .{
                .application_error_code = application_error_code,
            };
        }
        if (recv_stream.stop_sending_sent != null) {
            _ = self.discardAbandonedReceivedAt(
                recv_stream,
                sent_time_ns orelse self.monotonicNowNs(),
                sent_time_ns == null,
            );
        }
    }

    fn sendStopSendingAt(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        try self.validateNextPacketNumber();
        var recv_stream = try self.recvStreamFlow(stream_id);
        const info: StopSendingInfo = .{ .application_error_code = application_error_code };
        if (recv_stream.stop_sending_sent) |existing| {
            if (existing.application_error_code == application_error_code) {
                _ = self.discardAbandonedReceivedAt(
                    recv_stream,
                    sent_time_ns orelse self.monotonicNowNs(),
                    sent_time_ns == null,
                );
                return;
            }
        }

        const frames = [_]quic.Frame{.{ .stop_sending = .{
            .stream_id = stream_id,
            .application_error_code = application_error_code,
        } }};
        if (sent_time_ns) |now_ns|
            try self.sendTrackedFramesEcnAt(&frames, .not_ect, now_ns)
        else
            try self.sendTrackedFrames(&frames);
        recv_stream.stop_sending_sent = info;
        _ = self.discardAbandonedReceivedAt(
            recv_stream,
            sent_time_ns orelse self.monotonicNowNs(),
            sent_time_ns == null,
        );
    }

    pub fn streamResetReceived(self: Connection, stream_id: u64) ?StreamResetInfo {
        if (self.stream_recv_index.count() == 0) return null;
        const index = self.stream_recv_index.get(stream_id) orelse return null;
        if (index >= self.stream_recv_flows.items.len) return null;
        const entry = self.stream_recv_flows.items[index];
        if (entry.stream_id != stream_id) return null;
        return entry.reset;
    }

    /// Borrow the contiguous, not-yet-consumed bytes available on a stream.
    ///
    /// The slice is invalidated by the next operation that can receive or
    /// consume stream data on this connection. This is the allocation-free
    /// application read path; call `releaseReceivedCapacity` after processing
    /// a prefix so the receive buffer can compact and the peer can regain
    /// connection- and stream-level flow-control credit. After RESET_STREAM,
    /// the slice is empty by default or capped to the opt-in reset-time
    /// delivery frontier.
    pub fn availableReceivedStream(
        self: *Connection,
        stream_id: u64,
    ) ?[]const u8 {
        const entry = self.findRecvStreamEntry(stream_id) orelse return null;
        return applicationAvailableStreamBytes(
            entry,
            self.config.enable_reset_partial_delivery,
        );
    }

    /// Borrow contiguous transport bytes even after RESET_STREAM. Protocol
    /// dispatchers use this narrow view only to identify ownership from a
    /// stream prefix; application data APIs continue to honor reset delivery
    /// policy through `availableReceivedStream`. STOP abandonment keeps at
    /// most 16 leading bytes here so a later reliable reset remains attributable
    /// even after its ordinary transport storage has been consumed.
    pub fn retainedReceivedStream(
        self: *Connection,
        stream_id: u64,
    ) ?[]const u8 {
        const entry = self.findRecvStreamEntry(stream_id) orelse return null;
        if (entry.stop_sending_sent != null and entry.stopped_prefix.contiguous != 0) return entry.stopped_prefix.bytes();
        return entry.recv_state.available();
    }

    /// Snapshot one receive stream for a protocol parser that is taking over
    /// after consuming a prefix directly from the QUIC buffer. The connection
    /// retains its own copy for flow control and retransmission validation.
    pub fn cloneReceivedStreamState(
        self: *Connection,
        allocator: std.mem.Allocator,
        stream_id: u64,
    ) Error!?quic.stream_state.RecvState {
        const entry = self.findRecvStreamEntry(stream_id) orelse return null;
        return try entry.recv_state.clone(allocator);
    }

    /// Whether FIN has been received contiguously and all stream bytes have
    /// been consumed through `releaseReceivedCapacity`.
    pub fn receivedStreamComplete(
        self: *Connection,
        stream_id: u64,
    ) bool {
        const entry = self.findRecvStreamEntry(stream_id) orelse return false;
        return entry.recv_state.complete();
    }

    /// Return one peer-initiated stream slot after both halves are terminal.
    ///
    /// The receive half is terminal after its FIN has been fully consumed, or
    /// after the application observes a RESET_STREAM and explicitly calls this
    /// method. A bidirectional stream also requires a locally sent FIN or
    /// RESET_STREAM to be acknowledged. Calling before that acknowledgement
    /// records a deferred release that the receive path completes when the ACK
    /// arrives. Closed stream IDs are retained as compressed ranges so late
    /// frames can be ignored without retaining stream buffers and map entries.
    ///
    /// Returns true only when a new MAX_STREAMS frame was sent. Repeated calls
    /// are idempotent.
    pub fn releaseCompletedPeerStream(
        self: *Connection,
        stream_id: u64,
    ) Error!bool {
        const result = try self.releaseCompletedPeerStreamsAt(
            &.{stream_id},
            null,
        );
        return result.update_sent;
    }

    /// Attempt one terminal peer-stream release without sleeping for pacing.
    /// All flow limits and stream state remain unchanged if its MAX_* packet
    /// cannot be submitted.
    pub fn tryReleaseCompletedPeerStream(
        self: *Connection,
        stream_id: u64,
    ) Error!bool {
        const result = try self.releaseCompletedPeerStreamsAt(
            &.{stream_id},
            self.monotonicNowNs(),
        );
        return result.update_sent;
    }

    /// Register an application-level peer-stream retirement request.
    ///
    /// Unlike `releaseCompletedPeerStream`, this accepts a fully received FIN
    /// even when the transport buffer has not been consumed directly. Upper
    /// protocols that copied or parsed the complete message can therefore
    /// relinquish those retained bytes without an extra transport read. The
    /// request is completed after the local half and its reliable data are
    /// acknowledged. Automatic credit-send failures remain pending and retry
    /// from the aggregate connection timer.
    ///
    /// Returns false while the receive half is still incomplete.
    pub fn requestCompletedPeerStreamRelease(
        self: *Connection,
        stream_id: u64,
    ) Error!bool {
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return error.StreamStateError;
        }
        if (self.isClosedPeerStream(stream_id)) return true;
        const recv_stream = self.findRecvStreamEntry(stream_id) orelse
            return error.StreamStateError;
        if (!resetReliablePrefixReceived(recv_stream) and
            !recv_stream.recv_state.receivedComplete())
        {
            return false;
        }
        if (!recv_stream.stream_count_release_requested) {
            recv_stream.stream_count_release_requested = true;
            self.pending_peer_stream_credit_releases += 1;
        }
        const now_ns = self.monotonicNowNs();
        self.flushRequestedStreamReleasesAt(now_ns) catch |err| {
            self.scheduleStreamReleaseRetry(err, now_ns);
        };
        return true;
    }

    /// Register retirement of a locally initiated stream after its upper
    /// protocol has consumed or copied the terminal peer response. No
    /// MAX_STREAMS update is generated because the peer owns that credit.
    /// Reclamation waits for the local FIN/RESET recovery to clear, and for a
    /// bidirectional receive half to reach FIN/RESET. Calling before the peer
    /// half is terminal records the request so a later FIN/RESET completes it.
    ///
    /// Returns true only when the stream was reclaimed immediately; false
    /// means the request is retained until a missing terminal/ACK condition
    /// arrives.
    pub fn requestCompletedLocalStreamRelease(
        self: *Connection,
        stream_id: u64,
    ) Error!bool {
        if (!streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return error.StreamStateError;
        }
        if (self.isClosedLocalStream(stream_id)) return true;
        const send_stream = self.findSendStreamEntry(stream_id) orelse
            return error.StreamStateError;
        if (!send_stream.release_requested) {
            send_stream.release_requested = true;
            self.pending_local_stream_releases += 1;
        }
        const now_ns = self.monotonicNowNs();
        self.flushRequestedStreamReleasesAt(now_ns) catch |err| {
            self.scheduleStreamReleaseRetry(err, now_ns);
        };
        return self.isClosedLocalStream(stream_id);
    }

    /// Return stream-count credit for several terminal peer streams at once.
    ///
    /// At most one MAX_STREAMS frame per direction is emitted, so closing a
    /// concurrent batch costs one packet instead of one packet per stream.
    /// Duplicate IDs are ignored. Validation and packet transmission happen
    /// before local limits or release flags change, preserving retryability on
    /// invalid input, allocation failure, congestion, pacing, or socket error.
    pub fn releaseCompletedPeerStreams(
        self: *Connection,
        stream_ids: []const u64,
    ) Error!PeerStreamReleaseResult {
        return self.releaseCompletedPeerStreamsAt(stream_ids, null);
    }

    fn releaseCompletedPeerStreamsAt(
        self: *Connection,
        stream_ids: []const u64,
        sent_time_ns: ?u64,
    ) Error!PeerStreamReleaseResult {
        var bidi_released: u64 = 0;
        var uni_released: u64 = 0;
        for (stream_ids, 0..) |stream_id, index| {
            if (containsStreamId(stream_ids[0..index], stream_id)) continue;
            if (try self.peerStreamCreditState(stream_id) == .ready) {
                switch (streamDirection(stream_id)) {
                    .bidirectional => bidi_released += 1,
                    .unidirectional => uni_released += 1,
                }
            }
        }
        const released_u64 = std.math.add(
            u64,
            bidi_released,
            uni_released,
        ) catch return error.StreamStateError;
        const released = std.math.cast(usize, released_u64) orelse
            return error.StreamStateError;
        const next_bidi = advanceStreamLimit(
            self.recv_max_streams_bidi,
            bidi_released,
        );
        const next_uni = advanceStreamLimit(
            self.recv_max_streams_uni,
            uni_released,
        );
        var next_recv_flow = self.recv_flow;
        for (stream_ids, 0..) |stream_id, index| {
            if (containsStreamId(stream_ids[0..index], stream_id)) continue;
            if (try self.peerStreamCreditState(stream_id) != .ready) continue;
            const recv_stream = self.findRecvStreamEntry(stream_id).?;
            _ = next_recv_flow.consume(
                recv_stream.flow.highest_received -| recv_stream.flow.consumed,
            );
        }
        try self.prepareClosedPeerStreamInsert(
            std.math.cast(usize, bidi_released) orelse
                return error.OutOfMemory,
            std.math.cast(usize, uni_released) orelse
                return error.OutOfMemory,
        );
        var frames: [3]quic.Frame = undefined;
        var frame_count: usize = 0;
        if (next_recv_flow.limit != self.recv_flow.limit) {
            frames[frame_count] = next_recv_flow.maxDataFrame();
            frame_count += 1;
        }
        if (next_bidi != self.recv_max_streams_bidi) {
            frames[frame_count] = .{ .max_streams_bidi = .{
                .maximum_streams = next_bidi,
            } };
            frame_count += 1;
        }
        if (next_uni != self.recv_max_streams_uni) {
            frames[frame_count] = .{ .max_streams_uni = .{
                .maximum_streams = next_uni,
            } };
            frame_count += 1;
        }
        if (frame_count != 0) {
            if (sent_time_ns) |now_ns|
                try self.sendTrackedFramesEcnAt(
                    frames[0..frame_count],
                    .not_ect,
                    now_ns,
                )
            else
                try self.sendTrackedFrames(frames[0..frame_count]);
        }
        self.recv_flow = next_recv_flow;

        // No connection method may run concurrently with this mutation. The
        // second pass therefore selects exactly the preflighted streams while
        // avoiding temporary heap storage proportional to the batch size.
        for (stream_ids, 0..) |stream_id, index| {
            if (containsStreamId(stream_ids[0..index], stream_id)) continue;
            const state = try self.peerStreamCreditState(stream_id);
            switch (state) {
                .ready => {
                    const recv_stream = self.findRecvStreamEntry(stream_id).?;
                    if (recv_stream.stream_count_release_requested) {
                        self.pending_peer_stream_credit_releases -= 1;
                    }
                    self.reclaimPeerStreamAssumeCapacity(stream_id);
                },
                .waiting_for_local_terminal,
                .waiting_for_send_ack,
                => {
                    const recv_stream = self.findRecvStreamEntry(stream_id).?;
                    if (!recv_stream.stream_count_release_requested) {
                        recv_stream.stream_count_release_requested = true;
                        self.pending_peer_stream_credit_releases += 1;
                    }
                },
                .receive_not_terminal, .released => {},
            }
        }
        self.recv_max_streams_bidi = next_bidi;
        self.recv_max_streams_uni = next_uni;
        if (bidi_released != 0) {
            self.pending_streams_blocked_bidi_response = false;
        }
        if (uni_released != 0) {
            self.pending_streams_blocked_uni_response = false;
        }
        if (!self.pending_streams_blocked_bidi_response and
            !self.pending_streams_blocked_uni_response)
        {
            self.clearStreamsBlockedResponseRetry();
        }
        return .{
            .streams_released = released,
            .update_sent = frame_count != 0,
        };
    }

    const PeerStreamCreditState = enum {
        receive_not_terminal,
        waiting_for_local_terminal,
        waiting_for_send_ack,
        ready,
        released,
    };

    fn peerStreamCreditState(
        self: *Connection,
        stream_id: u64,
    ) Error!PeerStreamCreditState {
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return error.StreamStateError;
        }
        if (self.isClosedPeerStream(stream_id)) return .released;
        const recv_stream = self.findRecvStreamEntry(stream_id) orelse
            return error.StreamStateError;
        const receive_terminal = resetReliablePrefixReceived(recv_stream) or
            recv_stream.recv_state.complete() or
            (recv_stream.stream_count_release_requested and
                recv_stream.recv_state.receivedComplete());
        if (!receive_terminal) {
            return .receive_not_terminal;
        }
        if (streamDirection(stream_id) == .bidirectional) {
            const send_stream = self.findSendStreamEntry(stream_id) orelse
                return .waiting_for_local_terminal;
            if (send_stream.final_size == null and
                send_stream.reset_sent == null)
            {
                return .waiting_for_local_terminal;
            }
            const pending = self.path0.recovery.hasPendingStreamData(stream_id) or
                (send_stream.reset_sent != null and
                    self.path0.recovery.hasPendingResetStream(stream_id));
            if (pending) {
                return .waiting_for_send_ack;
            }
        }
        return .ready;
    }

    fn isClosedPeerStream(self: *const Connection, stream_id: u64) bool {
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return false;
        }
        const sequence = stream_id >> 2;
        return switch (streamDirection(stream_id)) {
            .bidirectional => self.closed_peer_bidi_streams.contains(sequence),
            .unidirectional => self.closed_peer_uni_streams.contains(sequence),
        };
    }

    fn isClosedLocalStream(self: *const Connection, stream_id: u64) bool {
        if (!streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return false;
        }
        const sequence = stream_id >> 2;
        return switch (streamDirection(stream_id)) {
            .bidirectional => self.closed_local_bidi_streams.contains(sequence),
            .unidirectional => self.closed_local_uni_streams.contains(sequence),
        };
    }

    fn isClosedStream(self: *const Connection, stream_id: u64) bool {
        return if (streamInitiatedByLocal(self.config.local_endpoint, stream_id))
            self.isClosedLocalStream(stream_id)
        else
            self.isClosedPeerStream(stream_id);
    }

    /// Whether a locally initiated stream has been fully retired and compacted.
    pub fn localStreamClosed(self: Connection, stream_id: u64) bool {
        return self.isClosedLocalStream(stream_id);
    }

    /// Classify any stream without exposing active-table layout.
    pub fn streamLifecycle(
        self: Connection,
        stream_id: u64,
    ) StreamLifecycle {
        if (self.isClosedStream(stream_id)) return .closed;
        if ((self.stream_send_index.count() != 0 and
            self.stream_send_index.contains(stream_id)) or
            (self.stream_recv_index.count() != 0 and
                self.stream_recv_index.contains(stream_id)))
        {
            return .active;
        }
        return .unknown;
    }

    /// Whether a peer-initiated stream has been fully released and compacted.
    /// Late stream-control/data frames for such an ID are ignored by transport.
    pub fn peerStreamClosed(self: Connection, stream_id: u64) bool {
        return self.isClosedPeerStream(stream_id);
    }

    /// Classify stream identity without exposing active-table layout.
    pub fn peerStreamLifecycle(
        self: Connection,
        stream_id: u64,
    ) PeerStreamLifecycle {
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return .unknown;
        }
        return switch (self.streamLifecycle(stream_id)) {
            .unknown => .unknown,
            .active => .active,
            .closed => .closed,
        };
    }

    fn prepareClosedPeerStreamInsert(
        self: *Connection,
        bidi_count: usize,
        uni_count: usize,
    ) std.mem.Allocator.Error!void {
        try self.closed_peer_bidi_streams.prepareInsert(
            self.endpoint.allocator,
            bidi_count,
        );
        try self.closed_peer_uni_streams.prepareInsert(
            self.endpoint.allocator,
            uni_count,
        );
    }

    fn prepareClosedLocalStreamInsert(
        self: *Connection,
        bidi_count: usize,
        uni_count: usize,
    ) std.mem.Allocator.Error!void {
        try self.closed_local_bidi_streams.prepareInsert(
            self.endpoint.allocator,
            bidi_count,
        );
        try self.closed_local_uni_streams.prepareInsert(
            self.endpoint.allocator,
            uni_count,
        );
    }

    fn localStreamReadyForReclaim(
        self: *Connection,
        stream_id: u64,
    ) bool {
        const send_stream = self.findSendStreamEntry(stream_id) orelse
            return false;
        if (!send_stream.release_requested or
            (send_stream.final_size == null and send_stream.reset_sent == null))
        {
            return false;
        }
        if (self.path0.recovery.hasPendingStreamData(stream_id) or
            (send_stream.reset_sent != null and
                self.path0.recovery.hasPendingResetStream(stream_id)))
        {
            return false;
        }
        if (streamDirection(stream_id) == .unidirectional) return true;
        const recv_stream = self.findRecvStreamEntry(stream_id) orelse
            return false;
        return recv_stream.reset != null or recv_stream.recv_state.receivedComplete();
    }

    fn flushRequestedLocalStreamReleasesAt(
        self: *Connection,
        now_ns: u64,
    ) Error!void {
        if (self.pending_local_stream_releases == 0) return;
        var bidi_ready: usize = 0;
        var uni_ready: usize = 0;
        for (self.stream_send_flows.items) |*send_stream| {
            const stream_id = send_stream.stream_id;
            if (!streamInitiatedByLocal(self.config.local_endpoint, stream_id) or
                !self.localStreamReadyForReclaim(stream_id))
            {
                continue;
            }
            switch (streamDirection(stream_id)) {
                .bidirectional => bidi_ready += 1,
                .unidirectional => uni_ready += 1,
            }
        }
        if (bidi_ready == 0 and uni_ready == 0) return;
        try self.prepareClosedLocalStreamInsert(bidi_ready, uni_ready);

        var next_recv_flow = self.recv_flow;
        for (self.stream_send_flows.items) |*send_stream| {
            const stream_id = send_stream.stream_id;
            if (!streamInitiatedByLocal(self.config.local_endpoint, stream_id) or
                !self.localStreamReadyForReclaim(stream_id))
            {
                continue;
            }
            if (self.findRecvStreamEntry(stream_id)) |recv_stream| {
                _ = next_recv_flow.consume(
                    recv_stream.flow.highest_received -| recv_stream.flow.consumed,
                );
            }
        }
        if (next_recv_flow.limit != self.recv_flow.limit) {
            const frames = [_]quic.Frame{next_recv_flow.maxDataFrame()};
            try self.sendTrackedFramesEcnAt(&frames, .not_ect, now_ns);
        }
        self.recv_flow = next_recv_flow;

        var index: usize = 0;
        while (index < self.stream_send_flows.items.len) {
            const stream_id = self.stream_send_flows.items[index].stream_id;
            if (!streamInitiatedByLocal(self.config.local_endpoint, stream_id) or
                !self.localStreamReadyForReclaim(stream_id))
            {
                index += 1;
                continue;
            }
            self.reclaimLocalStreamAssumeCapacity(stream_id);
            // swapRemove installed an unchecked entry at this index.
        }
    }

    fn reclaimRequestedLocalStreamsAfterAck(self: *Connection) void {
        if (self.pending_local_stream_releases == 0) return;
        const now_ns = self.monotonicNowNs();
        self.flushRequestedLocalStreamReleasesAt(now_ns) catch |err| {
            self.scheduleStreamReleaseRetry(err, now_ns);
        };
    }

    fn reclaimLocalStreamAssumeCapacity(
        self: *Connection,
        stream_id: u64,
    ) void {
        std.debug.assert(streamInitiatedByLocal(
            self.config.local_endpoint,
            stream_id,
        ));
        const sequence = stream_id >> 2;
        switch (streamDirection(stream_id)) {
            .bidirectional => self.closed_local_bidi_streams
                .insertAssumeCapacity(sequence),
            .unidirectional => self.closed_local_uni_streams
                .insertAssumeCapacity(sequence),
        }
        if (self.findRecvStreamEntry(stream_id) != null) {
            self.removeRecvStreamEntry(stream_id);
        }
        _ = self.path0.recovery.abandonClosedStreamFrames(stream_id);
        self.pending_local_stream_releases -= 1;
        self.removeSendStreamEntry(stream_id);
    }

    fn reclaimPeerStreamAssumeCapacity(
        self: *Connection,
        stream_id: u64,
    ) void {
        std.debug.assert(!streamInitiatedByLocal(
            self.config.local_endpoint,
            stream_id,
        ));
        const sequence = stream_id >> 2;
        switch (streamDirection(stream_id)) {
            .bidirectional => self.closed_peer_bidi_streams
                .insertAssumeCapacity(sequence),
            .unidirectional => self.closed_peer_uni_streams
                .insertAssumeCapacity(sequence),
        }
        _ = self.path0.recovery.abandonClosedStreamFrames(stream_id);
        self.removeRecvStreamEntry(stream_id);
        if (streamDirection(stream_id) == .bidirectional) {
            self.removeSendStreamEntry(stream_id);
        }
    }

    fn removeRecvStreamEntry(self: *Connection, stream_id: u64) void {
        const index = self.stream_recv_index.get(stream_id) orelse return;
        const last_index = self.stream_recv_flows.items.len - 1;
        const next_poll_index = if (self.stream_recv_flows.items.len == 0)
            0
        else
            self.stream_poll_cursor % self.stream_recv_flows.items.len;
        var removed = self.stream_recv_flows.swapRemove(index);
        if (removed.pending_max_stream_data) {
            std.debug.assert(self.pending_receive_stream_credits != 0);
            self.pending_receive_stream_credits -= 1;
        }
        _ = self.stream_recv_index.remove(stream_id);
        if (index != last_index) {
            const moved = self.stream_recv_flows.items[index];
            self.stream_recv_index.getPtr(moved.stream_id).?.* = index;
        }
        self.recv_stream_cache[streamLookupSlot(stream_id)] = null;
        if (self.stream_recv_flows.items.len == 0) {
            self.stream_poll_cursor = 0;
        } else if (index != last_index and next_poll_index == last_index) {
            // The stream that was next in round-robin order moved into the
            // removed slot. Follow it so a perpetually readable lower-index
            // stream cannot starve the moved entry.
            self.stream_poll_cursor = index;
        } else if (next_poll_index >= self.stream_recv_flows.items.len) {
            self.stream_poll_cursor = 0;
        } else {
            self.stream_poll_cursor = next_poll_index;
        }
        removed.deinit();
        if (!self.hasPendingReceiveCredit()) {
            self.clearReceiveCreditRetry();
        }
    }

    fn removeSendStreamEntry(self: *Connection, stream_id: u64) void {
        const index = self.stream_send_index.get(stream_id) orelse return;
        const last_index = self.stream_send_flows.items.len - 1;
        const removed = self.stream_send_flows.swapRemove(index);
        if (removed.stopped != null and removed.reset_sent == null) {
            std.debug.assert(self.pending_stop_sending_resets != 0);
            self.pending_stop_sending_resets -= 1;
            if (self.pending_stop_sending_resets == 0) {
                self.clearStopSendingResetRetry();
            }
        }
        _ = self.stream_send_index.remove(stream_id);
        if (index != last_index) {
            const moved = self.stream_send_flows.items[index];
            self.stream_send_index.getPtr(moved.stream_id).?.* = index;
        }
        self.send_stream_cache[streamLookupSlot(stream_id)] = null;
    }

    fn flushRequestedPeerStreamCreditsAt(
        self: *Connection,
        now_ns: u64,
    ) Error!void {
        if (self.pending_peer_stream_credit_releases == 0) return;
        var bidi_released: u64 = 0;
        var uni_released: u64 = 0;
        for (self.stream_recv_flows.items) |*recv_stream| {
            if (!recv_stream.stream_count_release_requested) continue;
            if (try self.peerStreamCreditState(recv_stream.stream_id) !=
                .ready) continue;
            switch (streamDirection(recv_stream.stream_id)) {
                .bidirectional => bidi_released += 1,
                .unidirectional => uni_released += 1,
            }
        }
        if (bidi_released == 0 and uni_released == 0) return;

        const next_bidi = advanceStreamLimit(
            self.recv_max_streams_bidi,
            bidi_released,
        );
        const next_uni = advanceStreamLimit(
            self.recv_max_streams_uni,
            uni_released,
        );
        var next_recv_flow = self.recv_flow;
        for (self.stream_recv_flows.items) |*recv_stream| {
            if (!recv_stream.stream_count_release_requested) continue;
            if (try self.peerStreamCreditState(recv_stream.stream_id) !=
                .ready) continue;
            _ = next_recv_flow.consume(
                recv_stream.flow.highest_received -| recv_stream.flow.consumed,
            );
        }
        try self.prepareClosedPeerStreamInsert(
            std.math.cast(usize, bidi_released) orelse
                return error.OutOfMemory,
            std.math.cast(usize, uni_released) orelse
                return error.OutOfMemory,
        );
        var frames: [3]quic.Frame = undefined;
        var frame_count: usize = 0;
        if (next_recv_flow.limit != self.recv_flow.limit) {
            frames[frame_count] = next_recv_flow.maxDataFrame();
            frame_count += 1;
        }
        if (next_bidi != self.recv_max_streams_bidi) {
            frames[frame_count] = .{ .max_streams_bidi = .{
                .maximum_streams = next_bidi,
            } };
            frame_count += 1;
        }
        if (next_uni != self.recv_max_streams_uni) {
            frames[frame_count] = .{ .max_streams_uni = .{
                .maximum_streams = next_uni,
            } };
            frame_count += 1;
        }
        if (frame_count != 0) try self.sendTrackedFramesEcnAt(
            frames[0..frame_count],
            .not_ect,
            now_ns,
        );
        self.recv_flow = next_recv_flow;

        var index: usize = 0;
        while (index < self.stream_recv_flows.items.len) {
            const recv_stream = &self.stream_recv_flows.items[index];
            if (!recv_stream.stream_count_release_requested) {
                index += 1;
                continue;
            }
            if (try self.peerStreamCreditState(recv_stream.stream_id) !=
                .ready)
            {
                index += 1;
                continue;
            }
            const stream_id = recv_stream.stream_id;
            self.pending_peer_stream_credit_releases -= 1;
            self.reclaimPeerStreamAssumeCapacity(stream_id);
            // swapRemove installed an unchecked entry at this index.
        }
        self.recv_max_streams_bidi = next_bidi;
        self.recv_max_streams_uni = next_uni;
        if (bidi_released != 0) {
            self.pending_streams_blocked_bidi_response = false;
        }
        if (uni_released != 0) {
            self.pending_streams_blocked_uni_response = false;
        }
        if (!self.pending_streams_blocked_bidi_response and
            !self.pending_streams_blocked_uni_response)
        {
            self.clearStreamsBlockedResponseRetry();
        }
    }

    fn flushRequestedStreamReleasesAt(
        self: *Connection,
        now_ns: u64,
    ) Error!void {
        if (self.close_info != null or self.idle_timed_out) {
            self.clearStreamReleaseRetry();
            return;
        }
        try self.flushRequestedPeerStreamCreditsAt(now_ns);
        try self.flushRequestedLocalStreamReleasesAt(now_ns);
        self.clearStreamReleaseRetry();
    }

    fn clearStreamReleaseRetry(self: *Connection) void {
        self.stream_release_retry_deadline_ns = null;
        self.stream_release_retry_attempts = 0;
    }

    fn scheduleStreamReleaseRetry(
        self: *Connection,
        err: Error,
        now_ns: u64,
    ) void {
        cancellation.preserveIgnored(self.endpoint.io, err);
        if ((self.pending_peer_stream_credit_releases == 0 and
            self.pending_local_stream_releases == 0) or
            self.close_info != null or self.idle_timed_out)
        {
            self.clearStreamReleaseRetry();
            return;
        }
        if (err == error.PacingLimited) {
            if (self.pacing_blocked_until_ns) |deadline| {
                if (deadline > now_ns) {
                    self.stream_release_retry_deadline_ns = deadline;
                    return;
                }
            }
        }
        const index = @min(
            @as(usize, self.stream_release_retry_attempts),
            stream_release_retry_backoff_ns.len - 1,
        );
        self.stream_release_retry_attempts +|= 1;
        self.stream_release_retry_deadline_ns = std.math.add(
            u64,
            now_ns,
            stream_release_retry_backoff_ns[index],
        ) catch std.math.maxInt(u64);
    }

    /// Advance at most one RESET_STREAM owed in response to STOP_SENDING.
    /// The stream table itself owns the pending state, while the timer keeps
    /// endpoint schedulers from depending on another inbound packet.
    fn flushPendingStopSendingResetAt(
        self: *Connection,
        now_ns: u64,
    ) Error!void {
        if (self.pending_stop_sending_resets == 0) {
            self.clearStopSendingResetRetry();
            return;
        }
        for (self.stream_send_flows.items) |*entry| {
            const stopped = entry.stopped orelse continue;
            if (entry.reset_sent != null) continue;
            try self.sendResetStreamAt(
                entry.stream_id,
                stopped.application_error_code,
                entry.highest_sent_end,
                now_ns,
            );
            break;
        }
        if (self.pending_stop_sending_resets == 0) {
            self.clearStopSendingResetRetry();
            return;
        }
        self.stop_sending_reset_retry_attempts = 0;
        self.stop_sending_reset_retry_deadline_ns = std.math.add(
            u64,
            now_ns,
            stream_release_retry_backoff_ns[0],
        ) catch std.math.maxInt(u64);
    }

    fn clearStopSendingResetRetry(self: *Connection) void {
        self.stop_sending_reset_retry_deadline_ns = null;
        self.stop_sending_reset_retry_attempts = 0;
    }

    fn scheduleStopSendingResetRetry(
        self: *Connection,
        err: Error,
        now_ns: u64,
    ) void {
        cancellation.preserveIgnored(self.endpoint.io, err);
        if (self.pending_stop_sending_resets == 0 or
            self.close_info != null or self.idle_timed_out)
        {
            self.clearStopSendingResetRetry();
            return;
        }
        if (err == error.PacingLimited) {
            if (self.pacing_blocked_until_ns) |deadline| {
                if (deadline > now_ns) {
                    self.stop_sending_reset_retry_deadline_ns = deadline;
                    return;
                }
            }
        }
        const index = @min(
            @as(usize, self.stop_sending_reset_retry_attempts),
            stream_release_retry_backoff_ns.len - 1,
        );
        self.stop_sending_reset_retry_attempts +|= 1;
        self.stop_sending_reset_retry_deadline_ns = std.math.add(
            u64,
            now_ns,
            stream_release_retry_backoff_ns[index],
        ) catch std.math.maxInt(u64);
    }

    fn flushPendingStreamsBlockedResponseAt(
        self: *Connection,
        now_ns: u64,
    ) Error!void {
        if (!self.pending_streams_blocked_bidi_response and
            !self.pending_streams_blocked_uni_response)
        {
            self.clearStreamsBlockedResponseRetry();
            return;
        }
        var frames: [2]quic.Frame = undefined;
        var count: usize = 0;
        if (self.pending_streams_blocked_bidi_response) {
            frames[count] = .{ .max_streams_bidi = .{
                .maximum_streams = self.recv_max_streams_bidi,
            } };
            count += 1;
        }
        if (self.pending_streams_blocked_uni_response) {
            frames[count] = .{ .max_streams_uni = .{
                .maximum_streams = self.recv_max_streams_uni,
            } };
            count += 1;
        }
        try self.sendTrackedFramesEcnAt(
            frames[0..count],
            .not_ect,
            now_ns,
        );
        self.pending_streams_blocked_bidi_response = false;
        self.pending_streams_blocked_uni_response = false;
        self.clearStreamsBlockedResponseRetry();
    }

    fn clearStreamsBlockedResponseRetry(self: *Connection) void {
        self.streams_blocked_response_retry_deadline_ns = null;
        self.streams_blocked_response_retry_attempts = 0;
    }

    fn scheduleStreamsBlockedResponseRetry(
        self: *Connection,
        err: Error,
        now_ns: u64,
    ) void {
        cancellation.preserveIgnored(self.endpoint.io, err);
        if ((!self.pending_streams_blocked_bidi_response and
            !self.pending_streams_blocked_uni_response) or
            self.close_info != null or self.idle_timed_out)
        {
            self.clearStreamsBlockedResponseRetry();
            return;
        }
        if (err == error.PacingLimited) {
            if (self.pacing_blocked_until_ns) |deadline| {
                if (deadline > now_ns) {
                    self.streams_blocked_response_retry_deadline_ns = deadline;
                    return;
                }
            }
        }
        const index = @min(
            @as(usize, self.streams_blocked_response_retry_attempts),
            stream_release_retry_backoff_ns.len - 1,
        );
        self.streams_blocked_response_retry_attempts +|= 1;
        self.streams_blocked_response_retry_deadline_ns = std.math.add(
            u64,
            now_ns,
            stream_release_retry_backoff_ns[index],
        ) catch std.math.maxInt(u64);
    }

    fn hasPendingReceiveCredit(self: Connection) bool {
        return self.pending_max_data or
            self.pending_receive_stream_credits != 0;
    }

    fn clearReceiveCreditRetry(self: *Connection) void {
        self.receive_credit_retry_deadline_ns = null;
        self.receive_credit_retry_attempts = 0;
    }

    fn scheduleReceiveCreditRetry(
        self: *Connection,
        err: Error,
        now_ns: u64,
    ) void {
        cancellation.preserveIgnored(self.endpoint.io, err);
        if (!self.hasPendingReceiveCredit() or
            self.close_info != null or self.idle_timed_out)
        {
            self.clearReceiveCreditRetry();
            return;
        }
        if (err == error.PacingLimited) {
            if (self.pacing_blocked_until_ns) |deadline| {
                if (deadline > now_ns) {
                    self.receive_credit_retry_deadline_ns = deadline;
                    return;
                }
            }
        }
        const index = @min(
            @as(usize, self.receive_credit_retry_attempts),
            stream_release_retry_backoff_ns.len - 1,
        );
        self.receive_credit_retry_attempts +|= 1;
        self.receive_credit_retry_deadline_ns = std.math.add(
            u64,
            now_ns,
            stream_release_retry_backoff_ns[index],
        ) catch std.math.maxInt(u64);
    }

    fn flushPendingReceiveCreditAt(
        self: *Connection,
        now_ns: u64,
    ) Error!void {
        if (!self.hasPendingReceiveCredit()) {
            self.clearReceiveCreditRetry();
            return;
        }
        if (self.close_info != null or self.idle_timed_out) {
            self.clearReceiveCreditRetry();
            return;
        }

        var frames: [receive_credit_frame_stack_capacity]quic.Frame = undefined;
        var count: usize = 0;
        const includes_handshake_done =
            self.handshake_status.needsHandshakeDone();
        var payload_len: usize = @intFromBool(includes_handshake_done);
        const includes_max_data = self.pending_max_data;
        if (includes_max_data) {
            frames[count] = self.recv_flow.maxDataFrame();
            payload_len = std.math.add(
                usize,
                payload_len,
                try frames[count].wireLen(),
            ) catch return error.InvalidFrameLength;
            count += 1;
        }
        var selected_stream_ids: [receive_credit_frame_stack_capacity]u64 = undefined;
        var selected_stream_count: usize = 0;
        var scan_after = self.last_receive_credit_stream_id;
        if (self.stream_recv_flows.items.len != 0 and
            self.pending_receive_stream_credits != 0)
        {
            const max_frame_count = frames.len -
                @intFromBool(includes_handshake_done);
            while (count < max_frame_count and
                selected_stream_count < self.pending_receive_stream_credits)
            {
                var next_id: ?u64 = null;
                var wrapped_id: ?u64 = null;
                for (self.stream_recv_flows.items) |*entry| {
                    if (!entry.pending_max_stream_data or
                        containsStreamId(
                            selected_stream_ids[0..selected_stream_count],
                            entry.stream_id,
                        )) continue;
                    if (wrapped_id == null or entry.stream_id < wrapped_id.?) {
                        wrapped_id = entry.stream_id;
                    }
                    if (scan_after) |last| {
                        if (entry.stream_id <= last) continue;
                    }
                    if (next_id == null or entry.stream_id < next_id.?) {
                        next_id = entry.stream_id;
                    }
                }
                const id = next_id orelse wrapped_id orelse break;
                const entry = self.findRecvStreamEntry(id) orelse unreachable;
                const candidate = entry.flow.maxStreamDataFrame(id);
                const next_payload_len = std.math.add(
                    usize,
                    payload_len,
                    try candidate.wireLen(),
                ) catch return error.InvalidFrameLength;
                const packet_number_len =
                    quic.protection.packetNumberLenForPayload(
                        self.path0.space.next_packet_number,
                        self.path0.space.sent.largestAcknowledged(),
                        next_payload_len,
                    );
                const packet_len = try quic.protection
                    .shortPacketLenForPayloadLen(
                    self.config.peer_connection_id.len,
                    self.path0.space.next_packet_number,
                    packet_number_len,
                    next_payload_len,
                );
                if (packet_len > self.currentSendDatagramSize()) {
                    if (selected_stream_count == 0 and !includes_max_data) {
                        return error.DatagramTooLarge;
                    }
                    break;
                }
                frames[count] = candidate;
                count += 1;
                payload_len = next_payload_len;
                selected_stream_ids[selected_stream_count] = id;
                selected_stream_count += 1;
                scan_after = id;
            }
        }
        std.debug.assert(count != 0);
        try self.sendTrackedFramesEcnAt(
            frames[0..count],
            .not_ect,
            now_ns,
        );
        if (includes_max_data) self.pending_max_data = false;
        for (selected_stream_ids[0..selected_stream_count]) |id| {
            const entry = self.findRecvStreamEntry(id) orelse unreachable;
            std.debug.assert(entry.pending_max_stream_data);
            entry.pending_max_stream_data = false;
            std.debug.assert(self.pending_receive_stream_credits != 0);
            self.pending_receive_stream_credits -= 1;
            self.last_receive_credit_stream_id = id;
        }
        if (self.hasPendingReceiveCredit()) {
            self.receive_credit_retry_attempts = 0;
            self.receive_credit_retry_deadline_ns = std.math.add(
                u64,
                now_ns,
                stream_release_retry_backoff_ns[0],
            ) catch std.math.maxInt(u64);
        } else {
            self.clearReceiveCreditRetry();
        }
    }

    /// Copy known receive-stream IDs into caller storage without allocation.
    ///
    /// The returned prefix is a point-in-time view of stream identity only;
    /// use `availableReceivedStream` and `recvStreamStats` for current data and
    /// lifecycle state. Protocol adapters use this to discover streams whose
    /// first packet was consumed while pumping ACK/flow-control progress.
    pub fn receivedStreamIdsInto(
        self: *const Connection,
        out: []u62,
    ) []u62 {
        return self.receivedStreamIdsFromInto(0, out);
    }

    /// Continue `receivedStreamIdsInto` from a physical stream-table offset.
    /// Returning fewer IDs than `out.len` means the current snapshot is fully
    /// scanned. The offset is deliberately opaque and only valid until another
    /// operation can append or reclaim a stream. New pagination code should use
    /// `receivedStreamIdsAfterInto`, whose ID cursor survives table mutation.
    pub fn receivedStreamIdsFromInto(
        self: *const Connection,
        start: usize,
        out: []u62,
    ) []u62 {
        if (start >= self.stream_recv_flows.items.len) return out[0..0];
        const remaining = self.stream_recv_flows.items.len - start;
        const count = @min(out.len, remaining);
        for (
            out[0..count],
            self.stream_recv_flows.items[start..][0..count],
        ) |
            *stream_id,
            entry,
        | {
            stream_id.* = @intCast(entry.stream_id);
        }
        return out[0..count];
    }

    /// Copy the lowest active receive-stream IDs strictly greater than
    /// `after`, in ascending order, without allocating. Unlike the legacy
    /// physical-offset cursor above, this continuation remains valid when a
    /// completed stream is removed with swap-remove between pages.
    pub fn receivedStreamIdsAfterInto(
        self: *const Connection,
        after: ?u62,
        out: []u62,
    ) []u62 {
        if (out.len == 0) return out[0..0];
        var count: usize = 0;
        for (self.stream_recv_flows.items) |entry| {
            const stream_id: u62 = @intCast(entry.stream_id);
            if (after) |previous| if (stream_id <= previous) continue;
            // Receive streams are normally appended in increasing ID order.
            // Reclamation can swap a later entry into the middle, so only the
            // ordered tail may bypass insertion; a full page still scans on
            // for smaller out-of-order IDs that must displace its current tail.
            if (count == 0 or stream_id > out[count - 1]) {
                if (count == out.len) continue;
                out[count] = stream_id;
                count += 1;
                continue;
            }
            var insert_at: usize = 0;
            while (insert_at < count and out[insert_at] < stream_id) {
                insert_at += 1;
            }
            if (insert_at == out.len) continue;
            if (count < out.len) count += 1;
            var move = count - 1;
            while (move > insert_at) : (move -= 1) {
                out[move] = out[move - 1];
            }
            out[insert_at] = stream_id;
        }
        return out[0..count];
    }

    /// Poll one receive stream with round-robin fairness.
    ///
    /// This method never reads the endpoint socket. It copies at most
    /// `out.len` contiguous bytes, returns their flow-control credit before
    /// success, reports FIN with the final data prefix (or one zero-byte
    /// event), and reports RESET_STREAM exactly once. Endpoint dispatchers can
    /// therefore process a packet and drain stream events without introducing
    /// a second UDP owner.
    pub fn pollStream(self: *Connection, out: []u8) Error!?StreamRead {
        if (out.len == 0) return error.BufferTooShort;
        const stream_count = self.stream_recv_flows.items.len;
        if (stream_count == 0) return null;
        const start = self.stream_poll_cursor % stream_count;
        for (0..stream_count) |step| {
            const index = (start + step) % stream_count;
            const entry = &self.stream_recv_flows.items[index];
            if (try self.pollStreamEntry(entry, out)) |event| {
                self.stream_poll_cursor = (index + 1) % stream_count;
                return event;
            }
        }
        return null;
    }

    /// Poll one known stream without allowing a busy sibling to consume the
    /// caller's scheduling turn. Unknown streams and streams with no newly
    /// reportable data or terminal state return null.
    pub fn pollStreamId(
        self: *Connection,
        stream_id: u62,
        out: []u8,
    ) Error!?StreamRead {
        if (out.len == 0) return error.BufferTooShort;
        const entry = self.findRecvStreamEntry(stream_id) orelse return null;
        return self.pollStreamEntry(entry, out);
    }

    pub fn receiveStream(self: *Connection, out: []u8) Error!StreamRead {
        while (true) {
            if (try self.pollStream(out)) |event| return event;
            try self.servicePacketServicingTimers();
        }
    }

    pub fn receiveStreamWithTimeout(
        self: *Connection,
        out: []u8,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!StreamRead {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.receiveStreamWithDeadline(
            out,
            .fromNow(
                self.endpoint.io,
                .{ .raw = timeout, .clock = .awake },
            ),
        );
    }

    pub fn receiveStreamWithDeadline(
        self: *Connection,
        out: []u8,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!StreamRead {
        _ = try deadline_policy.usableAwake(self.endpoint.io, deadline);
        while (true) {
            if (try self.pollStream(out)) |event| return event;
            try self.servicePacketServicingTimersDeadline(deadline);
        }
    }

    pub fn receiveStreamId(
        self: *Connection,
        stream_id: u62,
        out: []u8,
    ) Error!StreamRead {
        try self.validateStreamReceiveTarget(stream_id, out);
        while (true) {
            if (try self.pollStreamId(stream_id, out)) |event| return event;
            try self.servicePacketServicingTimers();
        }
    }

    pub fn receiveStreamIdWithTimeout(
        self: *Connection,
        stream_id: u62,
        out: []u8,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!StreamRead {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.receiveStreamIdWithDeadline(
            stream_id,
            out,
            .fromNow(
                self.endpoint.io,
                .{ .raw = timeout, .clock = .awake },
            ),
        );
    }

    pub fn receiveStreamIdWithDeadline(
        self: *Connection,
        stream_id: u62,
        out: []u8,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!StreamRead {
        _ = try deadline_policy.usableAwake(self.endpoint.io, deadline);
        try self.validateStreamReceiveTarget(stream_id, out);
        while (true) {
            if (try self.pollStreamId(stream_id, out)) |event| return event;
            try self.servicePacketServicingTimersDeadline(deadline);
        }
    }

    fn validateStreamReceiveTarget(self: *const Connection, stream_id: u62, out: []const u8) Error!void {
        if (out.len == 0) return error.BufferTooShort;
        if (!streamHasReceiveSide(self.config.local_endpoint, stream_id)) return error.StreamStateError;
    }

    fn pollStreamEntry(
        self: *Connection,
        entry: *StreamRecvFlowEntry,
        out: []u8,
    ) Error!?StreamRead {
        const available = applicationAvailableStreamBytes(
            entry,
            self.config.enable_reset_partial_delivery,
        );
        if (entry.reset) |reset| reset: {
            if ((self.config.enable_reset_partial_delivery or
                reset.reliable_size != 0) and
                !entry.reset_reported and
                entry.reset_delivery_end.? > entry.recv_state.read_offset)
            {
                break :reset;
            }
            if (entry.reset_reported) return null;
            entry.reset_reported = true;
            return .{ .reset = .{
                .stream_id = @intCast(entry.stream_id),
                .application_error_code = reset.application_error_code,
                .final_size = reset.final_size,
            } };
        }
        if (entry.fin_reported) return null;
        if (available.len != 0) {
            const count = @min(out.len, available.len);
            @memcpy(out[0..count], available[0..count]);
            const fin = entry.reset == null and
                entry.recv_state.final_size != null and
                entry.recv_state.read_offset + count ==
                    entry.recv_state.final_size.?;
            try self.releaseReceivedCapacity(entry.stream_id, count);
            if (fin) entry.fin_reported = true;
            return .{ .data = .{
                .stream_id = @intCast(entry.stream_id),
                .bytes = count,
                .fin = fin,
            } };
        }
        if (entry.recv_state.complete()) {
            entry.fin_reported = true;
            return .{ .data = .{
                .stream_id = @intCast(entry.stream_id),
                .bytes = 0,
                .fin = true,
            } };
        }
        return null;
    }

    /// Copy the currently application-readable receive bytes for diagnostics
    /// and handshake-integrated early-data consumers. Reset partial-delivery
    /// boundaries match `availableReceivedStream`; retained late transport
    /// evidence remains visible only through stream statistics. The returned
    /// slice is owned by the caller; consuming flow-control credit remains
    /// explicit.
    pub fn copyReceivedStream(
        self: Connection,
        allocator: std.mem.Allocator,
        stream_id: u64,
    ) Error!?[]u8 {
        if (self.stream_recv_index.count() == 0) return null;
        const index = self.stream_recv_index.get(stream_id) orelse return null;
        if (index >= self.stream_recv_flows.items.len) return null;
        const entry = self.stream_recv_flows.items[index];
        if (entry.stream_id != stream_id) return null;
        return try allocator.dupe(
            u8,
            applicationAvailableStreamBytes(
                &entry,
                self.config.enable_reset_partial_delivery,
            ),
        );
    }

    pub fn streamStopped(self: Connection, stream_id: u64) ?StopSendingInfo {
        if (self.stream_send_index.count() == 0) return null;
        const index = self.stream_send_index.get(stream_id) orelse return null;
        if (index >= self.stream_send_flows.items.len) return null;
        const entry = self.stream_send_flows.items[index];
        if (entry.stream_id != stream_id) return null;
        return entry.stopped;
    }

    pub fn queuePathChallenge(self: *Connection, data: [8]u8) Error!void {
        _ = try self.path_validation.queueChallengeForPath(
            data,
            self.pmtu_path_epoch,
        );
    }

    pub fn peerActiveMigrationDisabled(self: Connection) bool {
        return self.config.peer_disable_active_migration;
    }

    pub fn localActiveMigrationDisabled(self: Connection) bool {
        return self.config.local_disable_active_migration;
    }

    pub fn peerPreferredAddress(self: Connection) ?quic.PreferredAddress {
        return self.config.peer_preferred_address;
    }

    pub fn preferredAddressIp4(preferred: quic.PreferredAddress) ?net.IpAddress {
        if (preferred.ipv4_port == 0 or allZero(u8, &preferred.ipv4_address)) return null;
        return .{ .ip4 = .{
            .bytes = preferred.ipv4_address,
            .port = preferred.ipv4_port,
        } };
    }

    pub fn preferredAddressIp6(preferred: quic.PreferredAddress) ?net.IpAddress {
        if (preferred.ipv6_port == 0 or allZero(u8, &preferred.ipv6_address)) return null;
        return .{ .ip6 = .{
            .bytes = preferred.ipv6_address,
            .port = preferred.ipv6_port,
        } };
    }

    pub fn beginPeerPreferredAddressMigration(self: *Connection, challenge: [8]u8, family: PreferredAddressFamily) Error!void {
        return self.beginPeerPreferredAddressMigrationFrom(
            self.send_endpoint,
            challenge,
            family,
        );
    }

    /// Begin preferred-address validation from a caller-owned local endpoint.
    /// This enables cross-family migration while preserving the original
    /// endpoint for delayed packets and failure rollback. A dispatcher/event
    /// loop must continue routing both sockets into this connection.
    pub fn beginPeerPreferredAddressMigrationFrom(
        self: *Connection,
        local_endpoint: *quic.runtime.Endpoint,
        challenge: [8]u8,
        family: PreferredAddressFamily,
    ) Error!void {
        if (self.config.local_endpoint != .client) {
            return error.InvalidTransportParameter;
        }
        const preferred = self.config.peer_preferred_address orelse return error.InvalidTransportParameter;
        const new_peer = switch (family) {
            .ipv4 => preferredAddressIp4(preferred) orelse return error.InvalidTransportParameter,
            .ipv6 => preferredAddressIp6(preferred) orelse return error.InvalidTransportParameter,
        };
        if (local_endpoint.io.userdata != self.endpoint.io.userdata or
            local_endpoint.io.vtable != self.endpoint.io.vtable or
            local_endpoint.limits.max_datagram_size !=
                self.endpoint.limits.max_datagram_size)
        {
            return error.InvalidTransportParameter;
        }
        const matching_family = local_endpoint.usesSocks5Udp() or
            switch (new_peer) {
                .ip4 => local_endpoint.address() == .ip4,
                .ip6 => local_endpoint.address() == .ip6,
            };
        if (!matching_family) return error.InvalidTransportParameter;
        var peer_connection_ids = self.peer_connection_ids;
        try peer_connection_ids.markInUse(1);
        // RFC 9000 permits a client to use the server's preferred_address even
        // when disable_active_migration was advertised. That parameter only
        // prohibits other client-chosen addresses.
        try self.beginPeerMigrationInternal(new_peer, challenge, false);
        self.preferred_endpoint = if (local_endpoint == self.endpoint)
            null
        else
            local_endpoint;
        self.send_endpoint = local_endpoint;
        self.peer_preferred_address_migration_active = true;
        self.peer_connection_ids = peer_connection_ids;
        self.setPeerConnectionId(
            self.peer_connection_ids.activeConnectionId(
                preferred.connection_id,
            ).?,
        );
    }

    /// Cancel an in-progress preferred-address validation and restore the
    /// complete last validated path. High-level adapters use this when the
    /// initial PATH_CHALLENGE fails before a retryable transport deadline was
    /// armed. The operation is idempotent after validation or rollback.
    pub fn abortPeerPreferredAddressMigration(self: *Connection) void {
        if (!self.peer_preferred_address_migration_active) return;
        self.restoreLastValidatedPeerPath();
    }

    pub fn beginPeerMigration(self: *Connection, new_peer: net.IpAddress, challenge: [8]u8) Error!void {
        try self.beginPeerMigrationInternal(new_peer, challenge, true);
        self.peer_preferred_address_migration_active = false;
    }

    fn beginPeerMigrationInternal(
        self: *Connection,
        new_peer: net.IpAddress,
        challenge: [8]u8,
        enforce_peer_disable: bool,
    ) Error!void {
        if (enforce_peer_disable and self.config.peer_disable_active_migration) {
            return error.ActiveMigrationDisabled;
        }
        self.rememberCurrentValidatedPeerPath();
        // Queueing the validation challenge can allocate. Perform that
        // fallible work before committing any path state so an allocation
        // failure leaves the old peer, PMTU, congestion, and pacing state
        // intact.
        if (!try self.path_validation.queueChallengeForPath(
            challenge,
            nextPathEpoch(self.pmtu_path_epoch),
        )) return error.DuplicatePathChallenge;
        self.config.peer = new_peer;
        self.peer_address_validated = false;
        self.path_validation_retry_deadline_ns = null;
        const candidate = self.takeCandidatePathBudget(new_peer);
        self.peer_address_bytes_received = if (candidate) |budget|
            budget.bytes_received
        else
            0;
        self.peer_address_bytes_sent = if (candidate) |budget|
            budget.bytes_sent
        else
            0;
        self.resetRecoveryForPath(false);
        if (candidate) |state| {
            self.spin_bit_value = state.spin_bit_value;
            self.spin_largest_received_packet_number =
                state.spin_largest_received_packet_number;
        }
        self.path_validation.abandonPendingChallengesExceptPathEpoch(
            self.pmtu_path_epoch,
        );
    }

    pub fn sendPendingPathChallenge(self: *Connection) Error!void {
        try self.sendPendingPathChallengeAt(null, null);
    }

    pub fn sendPendingPathChallengeAt(self: *Connection, now_ns: ?u64, timeout_ns: ?u64) Error!void {
        try self.validateNextPacketNumber();
        var frames: [1]quic.Frame = undefined;
        if (try self.path_validation.prepareChallengeFrames(&frames) == 0) {
            return error.NoPendingPathChallenge;
        }
        var padded: [2]quic.Frame = undefined;
        const send_frames = try self.padPathValidationFrames(
            &frames,
            &padded,
        );
        const send_result = if (now_ns) |timestamp|
            self.sendAutomaticallyAt(send_frames, timestamp)
        else
            self.send(send_frames);
        send_result catch |err| {
            self.notePathValidationSendBlocked(err, now_ns);
            return err;
        };
        self.path_validation_retry_deadline_ns = null;
        self.path_validation.commitChallengeFrames(
            1,
            now_ns,
            timeout_ns,
            self.pmtu_path_epoch,
        );
    }

    pub fn sendPendingPathChallengesAt(self: *Connection, now_ns: ?u64, timeout_ns: ?u64) Error!usize {
        try self.validateNextPacketNumber();
        var frames: [8]quic.Frame = undefined;
        const count = try self.path_validation.prepareChallengeFrames(&frames);
        if (count == 0) return 0;
        var padded: [9]quic.Frame = undefined;
        const send_frames = try self.padPathValidationFrames(
            frames[0..count],
            &padded,
        );
        const send_result = if (now_ns) |timestamp|
            self.sendAutomaticallyAt(send_frames, timestamp)
        else
            self.send(send_frames);
        send_result catch |err| {
            self.notePathValidationSendBlocked(err, now_ns);
            return err;
        };
        self.path_validation_retry_deadline_ns = null;
        self.path_validation.commitChallengeFrames(
            count,
            now_ns,
            timeout_ns,
            self.pmtu_path_epoch,
        );
        return count;
    }

    pub fn pathValidationDeadline(self: *const Connection) ?u64 {
        var earliest = self.path_validation.earliestChallengeDeadline();
        for (self.extra_paths.items) |*path| {
            if (path.abandoned or path.validated) continue;
            const deadline = path.challenge_deadline_ns orelse continue;
            if (earliest == null or deadline < earliest.?) earliest = deadline;
        }
        return earliest;
    }

    fn notePathValidationSendBlocked(
        self: *Connection,
        err: anyerror,
        now_ns: ?u64,
    ) void {
        if (err != error.AntiAmplificationLimited and
            err != error.CongestionLimited and
            err != error.PacingLimited) return;
        const now = now_ns orelse return;
        if (err == error.PacingLimited) {
            if (self.pacing_blocked_until_ns) |deadline| {
                if (deadline > now) {
                    self.path_validation_retry_deadline_ns = deadline;
                    return;
                }
            }
        }
        self.path_validation_retry_deadline_ns = std.math.add(
            u64,
            now,
            timer_blocked_receive_backoff_ns,
        ) catch std.math.maxInt(u64);
    }

    pub fn updatePathResponseTimerAfterSend(
        self: *Connection,
        sent_time_ns: ?u64,
    ) void {
        if (self.path_validation.pendingResponseCount() == 0) {
            self.path_response_retry_deadline_ns = null;
            self.path_response_retry_attempts = 0;
            return;
        }
        const now_ns = sent_time_ns orelse self.monotonicNowNs();
        self.path_response_retry_attempts = 0;
        self.path_response_retry_deadline_ns = std.math.add(
            u64,
            now_ns,
            timer_blocked_receive_backoff_ns,
        ) catch std.math.maxInt(u64);
    }

    fn schedulePathResponseRetry(
        self: *Connection,
        err: Error,
        now_ns: u64,
    ) void {
        if (self.path_validation.pendingResponseCount() == 0 or
            self.close_info != null or self.idle_timed_out)
        {
            self.path_response_retry_deadline_ns = null;
            self.path_response_retry_attempts = 0;
            return;
        }
        if (err == error.PacingLimited) {
            if (self.pacing_blocked_until_ns) |deadline| {
                if (deadline > now_ns) {
                    self.path_response_retry_deadline_ns = deadline;
                    return;
                }
            }
        }
        const index = @min(
            @as(usize, self.path_response_retry_attempts),
            stream_release_retry_backoff_ns.len - 1,
        );
        self.path_response_retry_attempts +|= 1;
        self.path_response_retry_deadline_ns = std.math.add(
            u64,
            now_ns,
            stream_release_retry_backoff_ns[index],
        ) catch std.math.maxInt(u64);
    }

    /// Number of path challenges queued or awaiting a response. This exposes
    /// whether a selected path is being validated without leaking the internal
    /// challenge payloads or queue representation.
    pub fn pendingPathValidationCount(self: Connection) usize {
        return self.path_validation.pendingChallengeCount() +
            self.path_validation.outstandingChallengeCount();
    }

    pub fn checkPathValidationTimeouts(self: *Connection, now_ns: u64) Error!usize {
        const result = try self.path_validation.checkTimeoutsForPathEpoch(
            now_ns,
            self.pmtu_path_epoch,
        );
        if (result.failed_current_path and
            !self.peer_address_validated and
            !self.path_validation.hasChallengeForPathEpoch(
                self.pmtu_path_epoch,
            ))
        {
            self.restoreLastValidatedPeerPath();
        }
        var expired = result.expired;
        for (self.extra_paths.items) |*path| {
            if (path.abandoned or path.validated) continue;
            const deadline = path.challenge_deadline_ns orelse continue;
            if (now_ns < deadline) continue;
            expired += 1;
            if (path.challenge_transmissions <
                quic.path_validation.default_max_challenge_transmissions)
            {
                // RFC 9000 §8.2.4: retry with a fresh challenge value on PTO.
                self.sendPathChallengeOnPathAt(path, now_ns) catch |err| switch (err) {
                    error.PacingLimited,
                    error.MultipathControlPending,
                    error.PathNotValidated,
                    error.PathAbandoned,
                    => {
                        // The attempt was not consumed; retry after a PTO.
                        const pto_ns = self.basePtoNanosFor(path);
                        path.challenge_deadline_ns = std.math.add(
                            u64,
                            now_ns,
                            pto_ns,
                        ) catch std.math.maxInt(u64);
                    },
                    else => return @errorCast(err),
                };
                continue;
            }
            // RFC 10069 §3.1: a failed validation consumes the path ID, so
            // the endpoint MUST explicitly close the path.
            path.challenge = null;
            path.challenge_deadline_ns = null;
            path.challenge_transmissions = 0;
            self.abandonPath(
                path.space.path_id,
                path_unstable_or_poor_error_code,
            ) catch |err| switch (err) {
                error.InvalidPathId => {
                    // No open path remains to carry PATH_ABANDON.
                    try self.closeTransportAt(
                        @intFromEnum(quic.TransportErrorCode.no_viable_path),
                        @intFromEnum(quic.FrameType.path_abandon),
                        "no viable path after validation failure",
                        nsToMs(now_ns),
                        null,
                    );
                },
                else => return err,
            };
        }
        return expired;
    }

    fn restoreLastValidatedPeerPath(self: *Connection) void {
        const restored = self.last_validated_peer_path;
        self.peer_preferred_address_migration_active = false;
        self.config.peer = restored.peer;
        self.send_endpoint = restored.endpoint;
        if (self.config.local_endpoint == .client) {
            self.preferred_endpoint = if (restored.endpoint == self.endpoint)
                null
            else
                restored.endpoint;
        }
        if (self.peer_connection_ids.selectForPath(
            restored.connectionId(),
        )) |connection_id| {
            self.setPeerConnectionId(connection_id);
        }
        self.peer_address_validated = true;
        self.peer_address_bytes_received = 0;
        self.peer_address_bytes_sent = 0;
        self.path_validation_retry_deadline_ns = null;
        self.resetRecoveryForPath(false);
        self.spin_bit_value = restored.spin_bit_value;
        self.spin_largest_received_packet_number =
            restored.spin_largest_received_packet_number;
        self.path_validation.abandonAllChallenges();
    }

    pub fn failedPathValidationCount(self: Connection) usize {
        return self.path_validation.failedChallengeCount();
    }

    pub fn sendPendingPathResponse(self: *Connection) Error!void {
        try self.sendPendingPathResponseAt(null);
    }

    fn sendPendingPathResponseAt(
        self: *Connection,
        sent_time_ns: ?u64,
    ) Error!void {
        try self.validateNextPacketNumber();
        var frame_storage: [1]quic.Frame = undefined;
        if (self.path_validation.peekResponseFrames(&frame_storage) == 0) {
            return error.NoPendingPathResponse;
        }
        const frame = frame_storage[0];
        const frames = [_]quic.Frame{frame};
        const target = self.peekPathResponseTarget() orelse PathResponseTarget{};
        try self.sendPathValidationToPeerAt(
            target.peer orelse self.config.peer,
            target.endpoint orelse self.send_endpoint,
            &frames,
            sent_time_ns,
        );
        self.path_validation.discardResponses(1);
        self.discardPathResponseTargets(1);
        self.updatePathResponseTimerAfterSend(sent_time_ns);
    }

    pub fn sendPendingPathResponses(self: *Connection) Error!usize {
        try self.validateNextPacketNumber();
        var frames: [8]quic.Frame = undefined;
        const count = self.path_validation.peekResponseFrames(&frames);
        if (count == 0) return 0;
        if (!self.pathResponseTargetsAllDefault(count)) {
            var sent: usize = 0;
            while (sent < count) : (sent += 1) {
                try self.sendPendingPathResponse();
            }
            return sent;
        }
        var padded: [9]quic.Frame = undefined;
        const send_frames = try self.padPathValidationFrames(
            frames[0..count],
            &padded,
        );
        try self.send(send_frames);
        self.path_validation.discardResponses(count);
        self.discardPathResponseTargets(count);
        self.updatePathResponseTimerAfterSend(null);
        return count;
    }

    fn sendPathValidationToPeerAt(
        self: *Connection,
        peer: net.IpAddress,
        endpoint: *quic.runtime.Endpoint,
        frames: []const quic.Frame,
        sent_time_ns: ?u64,
    ) Error!void {
        if (peer.eql(&self.config.peer) and endpoint == self.send_endpoint) {
            var padded: [9]quic.Frame = undefined;
            const send_frames = try self.padPathValidationFrames(
                frames,
                &padded,
            );
            return if (sent_time_ns) |now_ns|
                self.sendAutomaticallyAt(send_frames, now_ns)
            else
                self.send(send_frames);
        }
        if (peer.eql(&self.last_validated_peer_path.peer)) {
            const previous_peer = self.config.peer;
            const previous_endpoint = self.send_endpoint;
            var previous_peer_connection_id: [
                quic.connection_id.max_connection_id_len
            ]u8 = undefined;
            const previous_peer_connection_id_len =
                self.config.peer_connection_id.len;
            @memcpy(
                previous_peer_connection_id[0..previous_peer_connection_id_len],
                self.config.peer_connection_id,
            );
            const previous_spin_bit_value = self.spin_bit_value;
            const previous_spin_largest_received_packet_number =
                self.spin_largest_received_packet_number;
            const previous_validated = self.peer_address_validated;
            const previous_received = self.peer_address_bytes_received;
            const previous_sent = self.peer_address_bytes_sent;
            self.config.peer = peer;
            self.send_endpoint = endpoint;
            if (self.peer_connection_ids.activeConnectionId(
                self.last_validated_peer_path.connectionId(),
            )) |connection_id| {
                self.setPeerConnectionId(connection_id);
            }
            self.peer_address_validated = true;
            self.peer_address_bytes_received = 0;
            self.peer_address_bytes_sent = 0;
            self.spin_bit_value =
                self.last_validated_peer_path.spin_bit_value;
            self.spin_largest_received_packet_number =
                self.last_validated_peer_path
                    .spin_largest_received_packet_number;
            defer {
                self.config.peer = previous_peer;
                self.send_endpoint = previous_endpoint;
                self.setPeerConnectionId(
                    previous_peer_connection_id[0..previous_peer_connection_id_len],
                );
                self.spin_bit_value = previous_spin_bit_value;
                self.spin_largest_received_packet_number =
                    previous_spin_largest_received_packet_number;
                self.peer_address_validated = previous_validated;
                self.peer_address_bytes_received = previous_received;
                self.peer_address_bytes_sent = previous_sent;
            }
            var padded: [9]quic.Frame = undefined;
            const send_frames = try self.padPathValidationFrames(
                frames,
                &padded,
            );
            return if (sent_time_ns) |now_ns|
                self.sendAutomaticallyAt(send_frames, now_ns)
            else
                self.send(send_frames);
        }
        if (self.config.local_endpoint != .server) {
            const previous_peer = self.config.peer;
            const previous_endpoint = self.send_endpoint;
            const previous_spin_bit_value = self.spin_bit_value;
            const previous_spin_largest_received_packet_number =
                self.spin_largest_received_packet_number;
            self.config.peer = peer;
            self.send_endpoint = endpoint;
            self.resetSpinBit();
            defer {
                self.config.peer = previous_peer;
                self.send_endpoint = previous_endpoint;
                self.spin_bit_value = previous_spin_bit_value;
                self.spin_largest_received_packet_number =
                    previous_spin_largest_received_packet_number;
            }
            var padded: [9]quic.Frame = undefined;
            const send_frames = try self.padPathValidationFrames(
                frames,
                &padded,
            );
            return if (sent_time_ns) |now_ns|
                self.sendAutomaticallyAt(send_frames, now_ns)
            else
                self.send(send_frames);
        }
        const index = self.findCandidatePathBudget(peer) orelse
            return error.AntiAmplificationLimited;
        const previous_peer = self.config.peer;
        const previous_endpoint = self.send_endpoint;
        const previous_spin_bit_value = self.spin_bit_value;
        const previous_spin_largest_received_packet_number =
            self.spin_largest_received_packet_number;
        const previous_validated = self.peer_address_validated;
        const previous_received = self.peer_address_bytes_received;
        const previous_sent = self.peer_address_bytes_sent;
        self.config.peer = peer;
        self.send_endpoint = endpoint;
        self.peer_address_validated = false;
        self.peer_address_bytes_received =
            self.candidate_path_budgets[index].?.bytes_received;
        self.peer_address_bytes_sent =
            self.candidate_path_budgets[index].?.bytes_sent;
        self.spin_bit_value =
            self.candidate_path_budgets[index].?.spin_bit_value;
        self.spin_largest_received_packet_number =
            self.candidate_path_budgets[index].?
                .spin_largest_received_packet_number;
        defer {
            self.candidate_path_budgets[index].?.bytes_received =
                self.peer_address_bytes_received;
            self.candidate_path_budgets[index].?.bytes_sent =
                self.peer_address_bytes_sent;
            self.candidate_path_budgets[index].?.spin_bit_value =
                self.spin_bit_value;
            self.candidate_path_budgets[index].?
                .spin_largest_received_packet_number =
                self.spin_largest_received_packet_number;
            self.config.peer = previous_peer;
            self.send_endpoint = previous_endpoint;
            self.spin_bit_value = previous_spin_bit_value;
            self.spin_largest_received_packet_number =
                previous_spin_largest_received_packet_number;
            self.peer_address_validated = previous_validated;
            self.peer_address_bytes_received = previous_received;
            self.peer_address_bytes_sent = previous_sent;
        }
        var padded: [9]quic.Frame = undefined;
        const send_frames = try self.padPathValidationFrames(frames, &padded);
        if (sent_time_ns) |now_ns|
            try self.sendAutomaticallyAt(send_frames, now_ns)
        else
            try self.send(send_frames);
    }

    fn padPathValidationFrames(
        self: *Connection,
        frames: []const quic.Frame,
        storage: []quic.Frame,
    ) Error![]const quic.Frame {
        return self.padPathValidationFramesOnPath(
            &self.path0,
            frames,
            storage,
        );
    }

    fn padPathValidationFramesOnPath(
        self: *Connection,
        path: *const quic.path.State,
        frames: []const quic.Frame,
        storage: []quic.Frame,
    ) Error![]const quic.Frame {
        if (self.sendDatagramSizeFor(path) < quic.pmtu.min_udp_payload_size) {
            return error.DatagramTooLarge;
        }
        if (storage.len < frames.len + 1) return error.BufferTooShort;
        var payload_len: usize = 0;
        for (frames) |frame| {
            payload_len = std.math.add(
                usize,
                payload_len,
                try frame.wireLen(),
            ) catch return error.InvalidFrameLength;
        }
        if (path.space.path_id == 0 and
            self.handshake_status.needsHandshakeDone() and
            !frame_traits.containsHandshakeDone(frames))
        {
            payload_len = std.math.add(usize, payload_len, 1) catch
                return error.InvalidFrameLength;
        }
        const packet_number_len = quic.protection.packetNumberLen(
            path.space.next_packet_number,
            path.space.sent.largestAcknowledged(),
        );
        const overhead = try quic.protection.shortPacketLenForPayloadLen(
            self.pathDestinationCid(path).len,
            path.space.next_packet_number,
            packet_number_len,
            0,
        );
        if (overhead + payload_len >= quic.pmtu.min_udp_payload_size) {
            return frames;
        }
        @memcpy(storage[0..frames.len], frames);
        storage[frames.len] = .{ .padding = .{
            .len = quic.pmtu.min_udp_payload_size - overhead - payload_len,
        } };
        return storage[0 .. frames.len + 1];
    }

    fn peekPathResponseTarget(self: Connection) ?PathResponseTarget {
        if (self.pathResponseTargetCount() == 0) return null;
        return self.path_response_targets.items[self.path_response_target_head];
    }

    fn pathResponseTargetsAllDefault(self: Connection, count: usize) bool {
        if (self.pathResponseTargetCount() < count) return false;
        for (self.path_response_targets.items[self.path_response_target_head..][0..count]) |target| {
            if (target.peer) |peer| {
                if (!peer.eql(&self.config.peer)) return false;
            }
            if (target.endpoint) |endpoint| {
                if (endpoint != self.send_endpoint) return false;
            }
        }
        return true;
    }

    pub fn pathResponseTargetCount(self: Connection) usize {
        return self.path_response_targets.items.len - self.path_response_target_head;
    }

    pub fn discardPathResponseTargets(self: *Connection, count: usize) void {
        if (count == 0 or self.pathResponseTargetCount() == 0) return;
        if (count >= self.pathResponseTargetCount()) {
            self.path_response_targets.clearRetainingCapacity();
            self.path_response_target_head = 0;
            return;
        }
        self.path_response_target_head += count;
        self.compactPathResponseTargetsIfSparse();
    }

    fn compactPathResponseTargetsIfSparse(self: *Connection) void {
        if (self.path_response_target_head == 0) return;
        if (self.path_response_target_head == self.path_response_targets.items.len or
            self.path_response_target_head >= self.path_response_targets.items.len / 2)
        {
            self.compactPathResponseTargets();
        }
    }

    fn compactPathResponseTargets(self: *Connection) void {
        if (self.path_response_target_head == 0) return;
        const remaining = self.pathResponseTargetCount();
        if (remaining != 0) {
            @memmove(
                self.path_response_targets.items[0..remaining],
                self.path_response_targets.items[self.path_response_target_head..],
            );
        }
        self.path_response_targets.items.len = remaining;
        self.path_response_target_head = 0;
    }

    pub fn closeTransport(self: *Connection, error_code: u64, frame_type: u64, reason_phrase: []const u8) Error!void {
        try self.closeTransportAt(error_code, frame_type, reason_phrase, null, null);
    }

    pub fn closeTransportAt(
        self: *Connection,
        error_code: u64,
        frame_type: u64,
        reason_phrase: []const u8,
        now_ms: ?u64,
        pto_ms: ?u64,
    ) Error!void {
        try self.closeLocally(.{
            .application = false,
            .error_code = error_code,
            .frame_type = frame_type,
            .reason_phrase = reason_phrase,
            .now_ms = now_ms,
            .pto_ms = pto_ms,
        });
    }

    pub fn resendClose(self: *Connection) Error!void {
        const close_info = self.close_info orelse return error.ConnectionClosed;
        if (close_info.state != .closing) return error.ConnectionClosed;
        const frame = try self.closeFrameForSend(close_info);
        try self.sendCloseFrame(frame);
    }

    pub fn closeApplication(self: *Connection, error_code: u64, reason_phrase: []const u8) Error!void {
        try self.closeApplicationAt(error_code, reason_phrase, null, null);
    }

    pub fn closeApplicationAt(self: *Connection, error_code: u64, reason_phrase: []const u8, now_ms: ?u64, pto_ms: ?u64) Error!void {
        try self.closeLocally(.{
            .application = true,
            .error_code = error_code,
            .reason_phrase = reason_phrase,
            .now_ms = now_ms,
            .pto_ms = pto_ms,
        });
    }

    /// Retire a connection locally without attempting another socket write.
    /// Protocol adapters use this after a multi-packet logical write exposed a
    /// prefix and then exhausted its caller-owned deadline. Retrying would
    /// corrupt stream offsets, while sending CONNECTION_CLOSE here could itself
    /// wait beyond that deadline. Allocation failure still leaves the
    /// connection terminal through the idle-timeout sentinel.
    pub fn failClosedApplication(
        self: *Connection,
        error_code: u64,
        reason_phrase: []const u8,
    ) void {
        if (self.close_info != null or self.idle_timed_out) return;
        self.setCloseInfo(.{
            .application = true,
            .error_code = error_code,
            .reason_phrase = reason_phrase,
            .state = .closing,
        }) catch {
            self.idle_timed_out = true;
            return;
        };
        self.close_info.?.state = .closed;
        self.close_info.?.response_deadline_ns = null;
    }

    pub fn closed(self: Connection) bool {
        if (self.idle_timed_out) return true;
        return self.close_info != null and self.close_info.?.state == .closed;
    }

    pub fn closing(self: Connection) bool {
        return self.close_info != null and self.close_info.?.state == .closing;
    }

    pub fn draining(self: Connection) bool {
        return self.close_info != null and self.close_info.?.state == .draining;
    }

    pub fn closeExpiryDeadlineMillis(self: *const Connection) ?u64 {
        return if (self.close_info) |close_info| close_info.expires_ms else null;
    }

    pub fn closeResponseDeadline(self: *const Connection) ?u64 {
        const close_info = self.close_info orelse return null;
        if (close_info.state != .closing) return null;
        return close_info.response_deadline_ns;
    }

    /// Return the first peer CONNECTION_CLOSE observed by this connection.
    ///
    /// Local close state is replaced with the peer's diagnostics when the peer
    /// replies while we are closing. This keeps the snapshot unambiguous and
    /// is safe because a draining endpoint can no longer retransmit its local
    /// close frame.
    pub fn peerCloseInfo(self: *const Connection) ?PeerCloseInfo {
        const close_info = self.close_info orelse return null;
        if (!self.peer_close_frame_received) return null;
        if (close_info.application) {
            return .{ .application = .{
                .error_code = close_info.error_code,
                .reason_phrase = close_info.reason_phrase,
            } };
        }
        return .{ .transport = .{
            .error_code = close_info.error_code,
            .frame_type = close_info.frame_type,
            .reason_phrase = close_info.reason_phrase,
        } };
    }

    pub fn checkCloseExpired(self: *Connection, now_ms: u64) bool {
        if (self.close_info) |*close_info| {
            const deadline = close_info.expires_ms orelse return false;
            if (now_ms < deadline) return false;
            close_info.state = .closed;
            close_info.response_deadline_ns = null;
            return true;
        }
        return false;
    }

    pub fn decodedPeerAckDelayNanos(self: Connection, ack: quic.AckFrame) Error!u64 {
        return quic.rtt.decodeAckDelayNanos(ack.ack_delay, self.config.peer_ack_delay_exponent) catch |err| switch (err) {
            error.InvalidAckDelayExponent => error.InvalidFrame,
            error.AckDelayOverflow => error.InvalidFrame,
        };
    }

    pub fn ackRttSample(self: Connection, ack: quic.AckFrame, now_ns: u64) Error!?quic.packet_space.SentPacketTracker.RttSample {
        return try self.path0.space.sent.ackRttSampleForPathEpoch(
            ack,
            now_ns,
            self.config.peer_ack_delay_exponent,
            self.pmtu_path_epoch,
        );
    }

    pub fn updateRttFromAck(self: *Connection, ack: quic.AckFrame, now_ns: u64) Error!bool {
        const updated = try self.updateRttFromAckWithoutLossRefresh(
            ack,
            now_ns,
        );
        if (updated) self.refreshLossTimeDeadline();
        return updated;
    }

    fn updateRttFromAckWithoutLossRefresh(
        self: *Connection,
        ack: quic.AckFrame,
        now_ns: u64,
    ) Error!bool {
        const sample = try self.ackRttSample(ack, now_ns) orelse return false;
        self.applyRttSample(sample);
        return true;
    }

    fn applyRttSample(
        self: *Connection,
        sample: quic.packet_space.SentPacketTracker.RttSample,
    ) void {
        self.path0.rtt_stats.updateAt(
            sample.latest_rtt_ns,
            sample.ack_delay_ns,
            self.handshake_status.isConfirmed(),
            sample.sent_time_ns,
        );
        self.path0.congestion.onRttSample(sample.largest_acknowledged, sample.latest_rtt_ns);
    }

    /// Minimal RFC 10069 PATH_ACK processing for paths above the initial path.
    ///
    /// Acknowledges the target path's sent packets, takes an RTT sample,
    /// releases congestion credit and drains that path's recovery queue.
    /// Per-path loss detection, PMTU and ECN validation remain future work;
    /// path 0 keeps the full ACK pipeline above.
    fn applyPathAck(
        self: *Connection,
        path_ack: quic.PathAckFrame,
        now_ns: ?u64,
    ) Error!void {
        const path_id = std.math.cast(u32, path_ack.path_id) orelse
            return error.InvalidFrame;
        const target = self.pathState(path_id) orelse
            return error.InvalidFrame;
        // RFC 10069 §3.4.3: PATH_ACK frames for an abandoned path are
        // silently ignored, including their packet-number validation.
        if (target.abandoned) return;
        try target.space.sent.validateAckCoversSentPackets(path_ack.ack);
        const rtt_sample = if (now_ns) |now|
            try target.space.sent.ackRttSampleForPathEpoch(
                path_ack.ack,
                now,
                self.config.peer_ack_delay_exponent,
                null,
            )
        else
            null;
        const acked = target.space.sent.applyAckDetailed(path_ack.ack) catch |err| switch (err) {
            // RFC 9000 §13.4.2.1: a lower ECN count than the newly acknowledged
            // ECT packets means marks were bleached. That is an ECN validation
            // failure, not a protocol violation: apply the plain ACK and stop
            // marking this path, mirroring the initial-path fallback.
            error.InvalidAckFrame => blk: {
                var plain_ack = path_ack.ack;
                plain_ack.ecn_counts = null;
                const plain = target.space.sent.applyAckDetailed(plain_ack) catch |plain_err| return plain_err;
                target.ecn_path.onValidationFailure();
                break :blk plain;
            },
            else => return err,
        };
        if (rtt_sample) |sample| {
            target.rtt_stats.updateAt(
                sample.latest_rtt_ns,
                sample.ack_delay_ns,
                self.handshake_status.isConfirmed(),
                sample.sent_time_ns,
            );
            target.congestion.onRttSample(
                sample.largest_acknowledged,
                sample.latest_rtt_ns,
            );
        }
        // RFC 9000 §13.4.2 ECN validation is per path. A PATH_ACK that carries
        // usable ECN counters validates the path; a plain PATH_ACK for ECT
        // packets disables further marking on it.
        if (path_ack.ack.ecn_counts != null and
            (acked.current_path_ect0_packets != 0 or
                acked.current_path_ect1_packets != 0))
        {
            target.ecn_path.onValidatedAck();
        } else if (path_ack.ack.ecn_counts == null and
            (acked.ect0_packets != 0 or acked.ect1_packets != 0))
        {
            target.ecn_path.onValidationFailure();
        }
        if (acked.ecn_ce_delta > 0 and
            (acked.current_path_ect0_packets != 0 or
                acked.current_path_ect1_packets != 0) and
            acked.current_path_ect0_packets == acked.ect0_packets and
            acked.current_path_ect1_packets == acked.ect1_packets)
        {
            target.congestion.onExplicitCongestion(
                now_ns orelse self.monotonicNowNs(),
            );
        }
        target.congestion.onAckedWithContextAndUtilization(
            acked.current_path_bytes,
            acked.current_path_largest_sent_time_ns,
            now_ns orelse self.monotonicNowNs(),
            target.rtt_stats.smoothedOrInitial(),
            target.congestion.isCongestionWindowUtilized(),
        );
        target.congestion.endAck();
        // RFC 9002 packet-threshold loss detection is per path. PMTU probe
        // bookkeeping stays on the initial path; extra paths have no probes.
        const lost = target.space.sent.detectPacketThresholdLossForProbeAndPathEpoch(
            path_ack.ack.largest_acknowledged,
            quic.packet_space.default_packet_threshold,
            self.path0.pmtud.active_probe_packet_number,
            self.path0.pmtud.active_probe_epoch,
            null,
        );
        if (lost.bytes > 0 or lost.probe_bytes > 0) {
            self.recordPacketsLost(lost.packets);
            self.observeLostPackets(now_ns, "packet_threshold");
            target.congestion.onLostAt(
                lost.current_path_bytes,
                lost.current_path_largest_nonprobe_sent_time_ns,
                now_ns orelse self.monotonicNowNs(),
            );
            target.congestion.discard(lost.current_path_probe_bytes);
        }
        _ = try target.recovery.applyAck(path_ack.ack);
        if (acked.current_path_ack_eliciting_packets > 0) {
            target.pto_count = 0;
        }
    }

    pub fn persistentCongestionPeriod(self: Connection) ?quic.packet_space.SentPacketTracker.PersistentCongestionPeriod {
        const largest = self.path0.space.sent.largestAcknowledged() orelse return null;
        const period = self.path0.space.sent.persistentCongestionPeriodForPathEpoch(
            self.path0.rtt_stats.first_rtt_sample_sent_time_ns,
            largest,
            self.last_persistent_congestion_packet_number,
            self.pmtu_path_epoch,
        ) orelse return null;
        if (period.durationNs() <= self.path0.rtt_stats
            .persistentCongestionThresholdWithMaxAckDelay(
            self.peerMaxAckDelayForPtoNanos(),
        )) return null;
        return period;
    }

    /// Effective idle timeout in milliseconds after applying RFC 9000 §10.1.
    ///
    /// The transport parameters select the smaller non-zero advertised value,
    /// but that value is only a preference: endpoints MUST raise it to at least
    /// three times the current base PTO. Established application-data PTO
    /// includes the peer's max_ack_delay but excludes exponential backoff,
    /// matching tquic and s2n-quic's negotiated idle-timer calculation.
    pub fn effectiveIdleTimeoutMillis(self: *const Connection) ?u64 {
        const local = self.config.local_max_idle_timeout_ms;
        const peer = self.config.peer_max_idle_timeout_ms;
        if (local == 0 and peer == 0) return null;
        const negotiated = if (local == 0)
            peer
        else if (peer == 0)
            local
        else
            @min(local, peer);
        const minimum_ns = std.math.mul(
            u64,
            self.basePtoNanos(),
            3,
        ) catch std.math.maxInt(u64);
        const minimum_ms = std.math.divCeil(
            u64,
            minimum_ns,
            std.time.ns_per_ms,
        ) catch std.math.maxInt(u64);
        return @max(negotiated, minimum_ms);
    }

    pub fn markActivity(self: *Connection, now_ms: u64) void {
        if (self.idle_timed_out) return;
        self.last_activity_ms = now_ms;
    }

    pub fn markPeerActivity(self: *Connection, now_ms: u64) void {
        if (self.idle_timed_out) return;
        self.last_activity_ms = now_ms;
        self.last_peer_activity_ms = now_ms;
        self.sent_ack_eliciting_since_peer_activity = false;
        self.keep_alive_ping_sent = false;
    }

    fn markAckElicitingActivity(self: *Connection, now_ms: u64) void {
        if (self.idle_timed_out or self.sent_ack_eliciting_since_peer_activity) return;
        self.last_activity_ms = now_ms;
        self.sent_ack_eliciting_since_peer_activity = true;
    }

    pub fn idleTimeoutDeadlineMillis(self: *const Connection) ?u64 {
        const timeout = self.effectiveIdleTimeoutMillis() orelse return null;
        const last_activity = self.last_activity_ms orelse return null;
        return std.math.add(u64, last_activity, timeout) catch std.math.maxInt(u64);
    }

    pub fn checkIdleTimeout(self: *Connection, now_ms: u64) bool {
        const deadline = self.idleTimeoutDeadlineMillis() orelse return false;
        if (now_ms < deadline) return false;
        self.idle_timed_out = true;
        return true;
    }

    pub fn sendNewConnectionId(self: *Connection, connection_id: []const u8, stateless_reset_token: [16]u8) Error!void {
        try self.validateLocalStatelessResetToken(
            connection_id,
            stateless_reset_token,
        );
        try self.validateLocalConnectionIdIssueLimit(0);
        try self.validateNextPacketNumber();
        const pool_before = self.local_connection_ids;
        errdefer self.local_connection_ids = pool_before;
        const frame = try self.local_connection_ids.issue(connection_id, stateless_reset_token);
        const frames = [_]quic.Frame{frame};
        try self.send(&frames);
    }

    pub fn sendNewConnectionIdRetiringPriorTo(
        self: *Connection,
        connection_id: []const u8,
        stateless_reset_token: [16]u8,
        retire_prior_to: u64,
    ) Error!void {
        try self.validateLocalStatelessResetToken(
            connection_id,
            stateless_reset_token,
        );
        try self.validateLocalConnectionIdIssueLimit(retire_prior_to);
        try self.validateNextPacketNumber();
        const pool_before = self.local_connection_ids;
        errdefer self.local_connection_ids = pool_before;
        const frame = try self.local_connection_ids.issueWithRetirePriorTo(connection_id, stateless_reset_token, retire_prior_to);
        const frames = [_]quic.Frame{frame};
        try self.send(&frames);
    }

    fn validateLocalStatelessResetToken(
        self: *const Connection,
        connection_id: []const u8,
        token: [quic.stateless_reset.token_len]u8,
    ) Error!void {
        const key = self.config.local_stateless_reset_key orelse return;
        const expected = quic.stateless_reset.tokenForConnectionId(
            key,
            connection_id,
        );
        if (!std.mem.eql(u8, &token, &expected)) {
            return error.InvalidResetToken;
        }
    }

    pub fn sendNewConnectionIdWithDerivedToken(self: *Connection, connection_id: []const u8) Error!void {
        const key = self.config.local_stateless_reset_key orelse return error.InvalidConnectionId;
        try self.validateLocalConnectionIdIssueLimit(0);
        try self.validateNextPacketNumber();
        const pool_before = self.local_connection_ids;
        errdefer self.local_connection_ids = pool_before;
        const frame = try self.local_connection_ids.issueWithStaticKey(connection_id, key);
        const frames = [_]quic.Frame{frame};
        try self.send(&frames);
    }

    pub fn trySendNewConnectionIdWithDerivedToken(
        self: *Connection,
        connection_id: []const u8,
    ) Error!void {
        try self.trySendNewConnectionIdsWithDerivedTokens(&.{connection_id});
    }

    /// Derive, register, and advertise several local CIDs in one protected
    /// packet. Pool mutation is all-or-nothing with the UDP send.
    pub fn trySendNewConnectionIdsWithDerivedTokens(
        self: *Connection,
        connection_ids: []const []const u8,
    ) Error!void {
        if (connection_ids.len == 0) return error.MissingFrame;
        if (connection_ids.len > quic.connection_id.max_pool_size) {
            return error.ActiveConnectionIdLimit;
        }
        const key = self.config.local_stateless_reset_key orelse
            return error.InvalidConnectionId;
        try self.validateNextPacketNumber();
        const pool_before = self.local_connection_ids;
        errdefer self.local_connection_ids = pool_before;
        var frames: [quic.connection_id.max_pool_size]quic.Frame = undefined;
        for (connection_ids, 0..) |connection_id, index| {
            try self.validateLocalConnectionIdIssueLimit(0);
            frames[index] = try self.local_connection_ids.issueWithStaticKey(
                connection_id,
                key,
            );
        }
        try self.trySend(frames[0..connection_ids.len]);
    }

    pub fn sendNewConnectionIdWithDerivedTokenRetiringPriorTo(
        self: *Connection,
        connection_id: []const u8,
        retire_prior_to: u64,
    ) Error!void {
        const key = self.config.local_stateless_reset_key orelse return error.InvalidConnectionId;
        try self.validateLocalConnectionIdIssueLimit(retire_prior_to);
        try self.validateNextPacketNumber();
        const pool_before = self.local_connection_ids;
        errdefer self.local_connection_ids = pool_before;
        const frame = try self.local_connection_ids
            .issueWithStaticKeyRetirePriorTo(
            connection_id,
            key,
            retire_prior_to,
        );
        const frames = [_]quic.Frame{frame};
        try self.send(&frames);
    }

    pub fn sendNewConnectionIdQuicLb(
        self: *Connection,
        config: quic.quic_lb.Config,
        server_id: []const u8,
        nonce: []const u8,
        first_octet_random_bits: u5,
    ) Error!void {
        try self.sendNewConnectionIdQuicLbAt(
            config,
            server_id,
            nonce,
            first_octet_random_bits,
            0,
            null,
        );
    }

    pub fn sendNewConnectionIdQuicLbAt(
        self: *Connection,
        config: quic.quic_lb.Config,
        server_id: []const u8,
        nonce: []const u8,
        first_octet_random_bits: u5,
        retire_prior_to: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        return self.sendNewConnectionIdQuicLbRetiringPriorTo(
            config,
            server_id,
            nonce,
            first_octet_random_bits,
            retire_prior_to,
            sent_time_ns,
        );
    }

    fn sendNewConnectionIdQuicLbRetiringPriorTo(
        self: *Connection,
        config: quic.quic_lb.Config,
        server_id: []const u8,
        nonce: []const u8,
        first_octet_random_bits: u5,
        retire_prior_to: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        const reset_key = self.config.local_stateless_reset_key orelse
            return error.InvalidConnectionId;
        try self.validateLocalConnectionIdIssueLimit(retire_prior_to);
        try self.validateNextPacketNumber();

        // LocalPool is fixed-size state, so a value snapshot cheaply makes CID
        // issuance transactional with the packet send. A failed UDP write must
        // not consume an active-CID slot for an ID the peer never received.
        const pool_before = self.local_connection_ids;
        errdefer self.local_connection_ids = pool_before;
        const frame = try self.local_connection_ids.issueQuicLbRetirePriorTo(
            config,
            server_id,
            nonce,
            first_octet_random_bits,
            reset_key,
            retire_prior_to,
        );
        const frames = [_]quic.Frame{frame};
        if (sent_time_ns) |timestamp| {
            try self.sendAt(&frames, timestamp);
        } else {
            try self.send(&frames);
        }
    }

    fn validateLocalConnectionIdIssueLimit(self: Connection, retire_prior_to: u64) Error!void {
        // Retire Prior To lets a replacement NEW_CONNECTION_ID atomically ask
        // the peer to drop lower-numbered local CIDs.  Count only IDs that
        // remain active after that instruction, matching RFC 9000's active ID
        // limit semantics and mature stacks such as quicz.
        const effective = self.local_connection_ids
            .effectiveRetirePriorTo(retire_prior_to);
        if (self.local_connection_ids.countAfterRetirePriorTo(effective) >= self.config.peer_active_connection_id_limit) {
            return error.ActiveConnectionIdLimit;
        }
    }

    fn validateNextPacketNumber(self: Connection) Error!void {
        return self.validateNextPacketNumberFor(&self.path0);
    }

    fn validateNextPacketNumberFor(
        self: Connection,
        path: *const quic.path.State,
    ) Error!void {
        _ = self;
        // QUIC packet numbers are limited to the varint range even though short
        // headers carry only a truncated encoding.  Check before any helper
        // allocates stream/CID/path-validation state so exhaustion is
        // transactional, matching mature stacks such as quicz.
        if (path.space.next_packet_number > quic.protection.max_packet_number) return error.InvalidPacketNumber;
    }

    pub fn sendHandshakeDone(self: *Connection) Error!void {
        if (self.config.local_endpoint != .server) return error.InvalidFrame;
        if (!self.handshake_status.isComplete()) {
            self.markTlsHandshakeComplete();
        }
        try self.sendPendingHandshakeDone();
    }

    fn sendPendingHandshakeDone(self: *Connection) Error!void {
        if (self.config.local_endpoint != .server) return error.InvalidFrame;
        if (!self.handshake_status.needsHandshakeDone()) return;
        const frames = [_]quic.Frame{.{ .handshake_done = {} }};
        try self.sendWithEcnLoop(&frames, .not_ect);
    }

    pub fn sendNewToken(self: *Connection, token: []const u8) Error!void {
        if (self.config.local_endpoint != .server) return error.InvalidFrame;
        if (token.len == 0) return error.InvalidFrame;
        const frames = [_]quic.Frame{.{ .new_token = .{ .token = token } }};
        try self.send(&frames);
    }

    pub fn sendAddressValidationToken(
        self: *Connection,
        secret: quic.address_validation_token.Secret,
        issued_ns: i64,
        lifetime_ns: u64,
        peer_address: []const u8,
        nonce: quic.address_validation_token.Nonce,
    ) Error!void {
        if (self.config.local_endpoint != .server) return error.InvalidFrame;
        const token = quic.address_validation_token.encode(self.endpoint.allocator, secret, .{
            .kind = .new_token,
            .issued_ns = issued_ns,
            .lifetime_ns = lifetime_ns,
            .peer_address = peer_address,
            .nonce = nonce,
        }) catch return error.InvalidFrame;
        defer self.endpoint.allocator.free(token);
        try self.sendNewToken(token);
    }

    pub fn switchToNextPeerConnectionId(self: *Connection) Error!bool {
        const entry = (try self.peer_connection_ids.rotateToUnused(
            self.config.peer_connection_id,
        )) orelse return false;
        self.setPeerConnectionId(entry.slice());
        self.resetSpinValueForConnectionId();
        self.rememberCurrentValidatedPeerPath();
        return true;
    }

    pub fn pendingRetireConnectionIdCount(self: Connection) usize {
        return self.peer_connection_ids.pendingRetireCount();
    }

    pub fn sendPendingRetireConnectionIds(self: *Connection) Error!usize {
        var sent: usize = 0;
        while (self.peer_connection_ids.peekRetireFrame()) |frame| {
            try self.send(&[_]quic.Frame{frame});
            self.peer_connection_ids.discardRetireFrame();
            sent += 1;
        }
        return sent;
    }

    pub fn detectStatelessReset(self: Connection, datagram: []const u8) ?u64 {
        return self.peer_connection_ids.detectStatelessReset(datagram);
    }

    pub fn processStatelessResetDatagram(self: *Connection, datagram: []const u8, now_ms: ?u64, pto_ms: ?u64) ?u64 {
        if (self.closed()) return null;
        const sequence_number = self.detectStatelessReset(datagram) orelse return null;
        self.enterStatelessResetDraining(now_ms, pto_ms) catch return null;
        return sequence_number;
    }

    pub fn latestNewToken(self: Connection) ?[]const u8 {
        if (self.stored_new_tokens.items.len == 0) return null;
        return self.stored_new_tokens.items[self.stored_new_tokens.items.len - 1];
    }

    pub fn handshakeConfirmed(self: *const Connection) bool {
        return self.handshake_status.isConfirmed();
    }

    pub fn handshakeComplete(self: Connection) bool {
        return self.handshake_status.isComplete();
    }

    pub fn handshakeDonePending(self: Connection) bool {
        return self.handshake_status.needsHandshakeDone();
    }

    pub fn handshakeDoneAwaitingAck(self: Connection) bool {
        return self.handshake_status.awaitingHandshakeDoneAck();
    }

    pub fn lowestOneRttPacketNumber(self: Connection) ?u64 {
        return self.lowest_one_rtt_packet_number;
    }

    /// Transition a manually keyed connection to the same state installed by
    /// the integrated TLS handshake. This never writes to the socket.
    pub fn markTlsHandshakeComplete(self: *Connection) void {
        self.handshake_status.onTlsComplete(switch (self.config.local_endpoint) {
            .client => .client,
            .server => .server,
        });
    }

    pub fn localOneRttKeyPhase(self: Connection) bool {
        return self.send_key_phase.currentKeyPhase();
    }

    pub fn peerOneRttKeyPhase(self: Connection) bool {
        return self.receive_key_phase.currentKeyPhase();
    }

    pub fn localOneRttKeyUpdateCount(self: Connection) u64 {
        return self.send_key_phase.keyUpdateCount();
    }

    pub fn peerOneRttKeyUpdateCount(self: Connection) u64 {
        return self.receive_key_phase.keyUpdateCount();
    }

    pub fn pendingOneRttKeyUpdateAckThreshold(self: Connection) ?u64 {
        return self.pending_key_update_ack_threshold;
    }

    pub fn localOneRttRetainsKeyGeneration(self: Connection, generation: u64) bool {
        return self.send_key_phase.retainsKeyGeneration(generation);
    }

    pub fn peerOneRttRetainsKeyGeneration(self: Connection, generation: u64) bool {
        return self.receive_key_phase.retainsKeyGeneration(generation);
    }

    pub fn initiateKeyUpdate(self: *Connection) Error!void {
        if (self.close_info != null) return error.ConnectionClosed;
        if (self.pending_key_update_ack_threshold != null) return error.InvalidPacket;
        self.advanceSendKeyPhase(self.path0.space.next_packet_number, null);
    }

    pub fn encryptedPacketsWithCurrentKeys(self: Connection) u64 {
        return self.send_key_generation_encrypted_packets;
    }

    pub fn authenticationFailureCount(self: Connection) u64 {
        return self.receive_authentication_failures;
    }

    pub fn schedulePreviousOneRttKeyDiscard(self: *Connection, deadline_nanos: i64) void {
        self.send_key_phase.schedulePreviousDiscard(deadline_nanos);
        self.receive_key_phase.schedulePreviousDiscard(deadline_nanos);
    }

    pub fn oneRttKeyDiscardDeadline(self: *const Connection) ?i64 {
        var deadline: ?i64 = self.send_key_phase.previousDiscardDeadline();
        if (self.receive_key_phase.previousDiscardDeadline()) |peer_deadline| {
            if (deadline == null or peer_deadline < deadline.?) deadline = peer_deadline;
        }
        return deadline;
    }

    pub fn discardExpiredOneRttKeys(self: *Connection, now_nanos: i64) bool {
        const send_generation = self.send_key_phase.previousKeyGeneration();
        const receive_generation = self.receive_key_phase.previousKeyGeneration();
        var discarded = self.send_key_phase.discardExpiredPrevious(now_nanos);
        if (discarded) {
            self.observeKeyDiscarded(
                now_nanos,
                oneRttKeyType(self.config.local_endpoint),
                send_generation,
            );
        }
        if (self.receive_key_phase.discardExpiredPrevious(now_nanos)) {
            discarded = true;
            self.observeKeyDiscarded(
                now_nanos,
                peerOneRttKeyType(self.config.local_endpoint),
                receive_generation,
            );
        }
        return discarded;
    }

    pub fn receivePacket(self: *Connection) Error!ReceivedPacket {
        return self.receivePacketAt(self.monotonicNowNs());
    }

    /// Retain the application-data suffix of a coalesced handshake datagram.
    ///
    /// QUIC short headers carry no packet length, so this slice must be the last
    /// packet in its UDP datagram. It is intentionally consumed through the
    /// normal receive pipeline later, allowing HTTP/3 to observe its STREAM
    /// frames while transport state is updated exactly once.
    pub fn preloadReceivedDatagram(
        self: *Connection,
        from: net.IpAddress,
        bytes: []const u8,
        ecn: quic.packet_space.EcnCodepoint,
    ) Error!void {
        if (bytes.len == 0 or self.pending_received_datagram != null) {
            return error.InvalidPacket;
        }
        self.pending_received_datagram = .{
            .from = from,
            .bytes = try self.endpoint.allocator.dupe(u8, bytes),
            .ecn = ecn,
        };
        if (self.pending_datagram_observer) |observer| {
            observer.notify(observer.context, observer.connection_handle);
        }
    }

    pub fn canBindPendingDatagramObserver(
        self: Connection,
        context: *anyopaque,
        connection_handle: usize,
        notify: *const fn (*anyopaque, usize) void,
    ) bool {
        const observer = self.pending_datagram_observer orelse return true;
        return observer.context == context and
            observer.connection_handle == connection_handle and
            observer.notify == notify;
    }

    pub fn bindPendingDatagramObserver(
        self: *Connection,
        context: *anyopaque,
        connection_handle: usize,
        notify: *const fn (*anyopaque, usize) void,
    ) PendingDatagramObserverError!void {
        if (!self.canBindPendingDatagramObserver(
            context,
            connection_handle,
            notify,
        )) return error.PendingDatagramObserverBound;
        if (self.pending_datagram_observer != null) return;
        self.pending_datagram_observer = .{
            .context = context,
            .connection_handle = connection_handle,
            .notify = notify,
        };
        if (self.pending_received_datagram != null) {
            notify(context, connection_handle);
        }
    }

    pub fn unbindPendingDatagramObserver(
        self: *Connection,
        context: *anyopaque,
        connection_handle: usize,
    ) bool {
        const observer = self.pending_datagram_observer orelse return false;
        if (observer.context != context or
            observer.connection_handle != connection_handle) return false;
        self.pending_datagram_observer = null;
        return true;
    }

    fn takePendingReceivedDatagram(
        self: *Connection,
    ) ?quic.runtime.OwnedBytes {
        const pending = self.pending_received_datagram orelse return null;
        self.pending_received_datagram = null;
        return pending;
    }

    /// Decode one application packet retained behind the peer's Handshake
    /// flight without performing a socket read. Endpoint dispatchers call this
    /// immediately after promoting a completed server handshake.
    pub fn receivePendingPacket(
        self: *Connection,
    ) Error!?ReceivedPacket {
        if (self.pending_received_datagram == null) return null;
        return try self.receivePendingPacketAt(self.monotonicNowNs());
    }

    fn receivePendingPacketAt(
        self: *Connection,
        now_ns: ?u64,
    ) Error!?ReceivedPacket {
        var pending = self.takePendingReceivedDatagram() orelse return null;
        defer pending.deinit(
            (pending.received_on orelse self.endpoint).allocator,
        );
        return try self.processReceivedBytesOrDropPeerAddressOnEndpointAt(
            pending.from,
            pending.bytes,
            pending.ecn,
            now_ns,
            pending.received_on,
        );
    }

    fn receivePendingPacketBatchAt(
        self: *Connection,
        now_ns: ?u64,
    ) Error!?ReceivedPacketBatch {
        var packet = (self.receivePendingPacketAt(now_ns) catch |err| switch (err) {
            error.DuplicatePacket => return null,
            else => |other| return other,
        }) orelse return null;
        errdefer packet.deinit(self.endpoint.allocator);
        const packets = try self.endpoint.allocator.alloc(ReceivedPacket, 1);
        packets[0] = packet;
        return .{ .allocator = self.endpoint.allocator, .packets = packets };
    }

    /// Receive one packet while continuing to service QUIC timers.
    ///
    /// Blocking HTTP/3 helpers use this when they are waiting for ACK,
    /// MAX_STREAM_DATA, or response progress.  A plain blocking socket read can
    /// deadlock if the next action is local timer work (ACK-delay expiry, PTO
    /// retransmission, loss detection, keep-alive, or idle timeout) rather than
    /// an already queued datagram.  This helper arms the socket receive with
    /// the next transport deadline, services the timer on timeout, and then
    /// resumes waiting.
    pub fn receivePacketServicingTimers(self: *Connection) Error!ReceivedPacket {
        return self.receivePacketServicingTimersUntil(null) catch |err|
            switch (err) {
                error.Timeout, error.ConcurrencyUnavailable => unreachable,
                else => |other| return @errorCast(other),
            };
    }

    /// Receive one packet while servicing QUIC timers, bounded by an
    /// application deadline that transport timers cannot extend.
    pub fn receivePacketServicingTimersTimeout(
        self: *Connection,
        timeout: std.Io.Timeout,
    ) (Error || quic.runtime.ReceiveTimeoutError)!ReceivedPacket {
        const caller_deadline = callerDeadlineFromTimeout(
            self.endpoint.io,
            timeout,
        );
        return self.receivePacketServicingTimersUntil(
            caller_deadline,
        );
    }

    pub fn receivePacketServicingTimersDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!ReceivedPacket {
        return self.receivePacketServicingTimersUntil(
            try deadline_policy.usableAwake(self.endpoint.io, deadline),
        );
    }

    fn receivePacketServicingTimersUntil(
        self: *Connection,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!ReceivedPacket {
        const now_ns = self.monotonicNowNs();
        const pending_packet = self.receivePendingPacketAt(now_ns) catch |err| blk: {
            if (runtime.isDiscardedShortPacketError(err)) break :blk null;
            return err;
        };
        if (pending_packet) |packet| return packet;
        if (callerDeadlineExpired(caller_deadline, now_ns)) {
            return error.Timeout;
        }
        while (true) {
            var datagram = try self.receiveBytesServicingTimersUntil(
                caller_deadline,
            );
            defer datagram.deinit(
                (datagram.received_on orelse self.endpoint).allocator,
            );
            // Once 1-RTT keys are installed, retransmitted Initial/Handshake
            // datagrams belong to discarded packet-number spaces. RFC 9001
            // requires silently discarding them; feeding their long header to
            // the short-header decoder incorrectly turns ordinary handshake
            // loss recovery into an application receive failure.
            if (isDiscardedLongHeaderPacket(datagram.bytes)) continue;
            var packet = (self.processReceivedBytesOrDropPeerAddressOnEndpointAt(
                datagram.from,
                datagram.bytes,
                datagram.ecn,
                self.monotonicNowNs(),
                datagram.received_on,
            ) catch |err| {
                if (runtime.isDiscardedShortPacketError(err)) continue;
                return err;
            }) orelse continue;
            errdefer packet.deinit(self.endpoint.allocator);
            _ = try self.retransmitPacketThresholdLosses(max_batch_packets);
            return packet;
        }
    }

    /// Wait for raw packet storage while keeping all connection timers live.
    ///
    /// Both owning receives and borrowed visitors use this single scheduler so
    /// PTO, delayed ACK, pacing, keep-alive, and idle-timeout behavior cannot
    /// drift when an upper-layer protocol changes its packet ownership model.
    fn receiveBytesServicingTimers(
        self: *Connection,
    ) Error!quic.runtime.OwnedBytes {
        return self.receiveBytesServicingTimersUntil(null) catch |err|
            switch (err) {
                error.Timeout, error.ConcurrencyUnavailable => unreachable,
                else => |other| return @errorCast(other),
            };
    }

    fn receiveBytesServicingTimersUntil(
        self: *Connection,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!quic.runtime.OwnedBytes {
        while (true) {
            if (self.close_info != null or self.idle_timed_out) {
                return error.ConnectionClosed;
            }
            const now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(caller_deadline, now_ns)) {
                return error.Timeout;
            }
            const timer = self.nextTimerDeadline();
            if (timer) |scheduled| if (now_ns >= scheduled.deadline_ns) {
                if (try self.serviceNextTimerForBlockingReceive(
                    now_ns,
                    caller_deadline,
                )) {
                    continue;
                }
                if (try self.receiveBytesAfterBlockedTimer(
                    now_ns,
                    caller_deadline,
                )) |datagram| {
                    return datagram;
                }
                continue;
            };
            const receive_timeout = earliestConnectionReceiveTimeout(
                timer,
                caller_deadline,
            );
            return self.receiveBytesFromActiveEndpoints(
                receive_timeout,
            ) catch |err| switch (err) {
                error.Timeout => {
                    const timeout_ns = self.monotonicNowNs();
                    if (callerDeadlineExpired(
                        caller_deadline,
                        timeout_ns,
                    )) return error.Timeout;
                    if (!try self.serviceNextTimerForBlockingReceive(
                        timeout_ns,
                        caller_deadline,
                    )) {
                        if (try self.receiveBytesAfterBlockedTimer(
                            timeout_ns,
                            caller_deadline,
                        )) |datagram| {
                            return datagram;
                        }
                    }
                    continue;
                },
                // Some std.Io backends cannot provide a timed network wait.
                // A plain receive still preserves transport correctness; only
                // the unavailable backend's timer wake-up precision is lost.
                error.ConcurrencyUnavailable => return err,
                else => |other| return @errorCast(other),
            };
        }
    }

    fn serviceNextTimerForBlockingReceive(
        self: *Connection,
        now_ns: u64,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!bool {
        _ = self.serviceNextTimerAt(now_ns) catch |err| switch (err) {
            error.CongestionLimited => return false,
            error.AntiAmplificationLimited => return false,
            error.PacingLimited => {
                if (caller_deadline) |deadline| {
                    try self.waitForPacingAvailabilityWithDeadline(deadline);
                } else {
                    try self.waitForPacing(now_ns);
                }
                return true;
            },
            else => |other| return other,
        };
        return true;
    }

    fn receiveBytesAfterBlockedTimer(
        self: *Connection,
        now_ns: u64,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!?quic.runtime.OwnedBytes {
        const deadline_ns = std.math.add(
            u64,
            now_ns,
            timer_blocked_receive_backoff_ns,
        ) catch std.math.maxInt(u64);
        const timeout = earliestConnectionReceiveTimeout(
            .{ .kind = .loss_time, .deadline_ns = deadline_ns },
            caller_deadline,
        );
        const datagram = self.receiveBytesFromActiveEndpoints(
            timeout,
        ) catch |err| switch (err) {
            error.Timeout => {
                if (callerDeadlineExpired(
                    caller_deadline,
                    self.monotonicNowNs(),
                )) return error.Timeout;
                return null;
            },
            error.ConcurrencyUnavailable => {
                return error.ConcurrencyUnavailable;
            },
            else => |other| return @errorCast(other),
        };
        return @as(?quic.runtime.OwnedBytes, datagram);
    }

    fn receiveBytesFromActiveEndpoints(
        self: *Connection,
        timeout: std.Io.Timeout,
    ) (Error || quic.runtime.ReceiveTimeoutError)!quic.runtime.OwnedBytes {
        if (self.takePendingReceivedDatagram()) |pending| return pending;
        if (!self.peer_preferred_address_migration_active or
            self.last_validated_peer_path.endpoint == self.send_endpoint)
        {
            return self.send_endpoint.receiveBytesTimeout(timeout);
        }
        return owned_receive_race.receive(
            &self.pending_received_datagram,
            self.endpoint.io,
            self.last_validated_peer_path.endpoint,
            self.send_endpoint,
            timeout,
        );
    }

    pub fn receivePacketOrDropAfterClose(self: *Connection) Error!?ReceivedPacket {
        return self.receivePacketOrDropAfterCloseAt(self.monotonicNowNs());
    }

    pub fn receivePacketOrDropAfterCloseAt(self: *Connection, now_ns: ?u64) Error!?ReceivedPacket {
        if (self.close_info != null or self.idle_timed_out) return null;
        return try self.receivePacketAt(now_ns);
    }

    pub fn receivePacketAt(self: *Connection, now_ns: ?u64) Error!ReceivedPacket {
        if (self.close_info != null or self.idle_timed_out) return error.ConnectionClosed;
        if (try self.receivePendingPacketAt(now_ns)) |packet| return packet;
        while (true) {
            var datagram = try self.endpoint.receiveBytes();
            defer datagram.deinit(self.endpoint.allocator);
            if (isDiscardedLongHeaderPacket(datagram.bytes)) continue;
            return (try self.processReceivedBytesOrDropPeerAddressAt(
                datagram.from,
                datagram.bytes,
                datagram.ecn,
                now_ns,
            )) orelse continue;
        }
    }

    /// Receive one 1-RTT packet with a caller-supplied socket timeout.
    ///
    /// This is the non-blocking/event-loop counterpart to `receivePacket`.
    /// Callers that drive their own scheduling can poll for ACKs or peer
    /// DATAGRAM/STREAM progress without relying on the timer-servicing
    /// blocking helper. The timeout covers only the UDP receive; authenticated
    /// packets still pass through the normal path validation, packet-number,
    /// recovery, flow-control, and frame-routing pipeline.
    pub fn receivePacketTimeout(
        self: *Connection,
        timeout: std.Io.Timeout,
    ) (Error || quic.runtime.ReceiveTimeoutError)!ReceivedPacket {
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        if (try self.receivePendingPacketAt(self.monotonicNowNs())) |packet|
            return packet;
        const deadline = timeout.toDeadline(self.endpoint.io);
        while (true) {
            var datagram = try self.endpoint.receiveBytesTimeout(deadline);
            defer datagram.deinit(self.endpoint.allocator);
            if (isDiscardedLongHeaderPacket(datagram.bytes)) continue;
            return (try self.processReceivedBytesOrDropPeerAddressAt(
                datagram.from,
                datagram.bytes,
                datagram.ecn,
                self.monotonicNowNs(),
            )) orelse continue;
        }
    }

    /// Import authenticated 0-RTT frames into the shared application-data
    /// packet-number space after the TLS handshake commits early-data
    /// acceptance. The caller retains ownership of frame payloads.
    pub fn applyEarlyDataFrames(
        self: *Connection,
        packet_number: u64,
        frames: []const quic.Frame,
    ) Error!void {
        for (frames) |frame| {
            try quic.validateFrameForPacketType(frame, .zero_rtt);
        }
        try self.applyReceivedFrames(
            packet_number,
            frames,
            null,
            .not_ect,
        );
        for (frames) |frame| switch (frame) {
            .stream => |stream| if (stream.data.len != 0 or stream.fin) {
                if (self.findRecvStreamEntry(stream.stream_id)) |entry| {
                    entry.received_early_data = true;
                }
            },
            else => {},
        };
    }

    /// Import a successfully transmitted 0-RTT packet into the shared
    /// application-data send state. This preserves packet-number, flow-control,
    /// stream-offset, ACK validation, and loss-recovery continuity when the
    /// connection later installs 1-RTT keys.
    pub fn importSentEarlyData(
        self: *Connection,
        packet_number: u64,
        frames: []const quic.Frame,
    ) Error!void {
        return self.importSentEarlyDataCopies(packet_number, 1, frames);
    }

    fn earlyDataPacketNumber(
        first_packet_number: u64,
        sent_packet_numbers: ?[]const u64,
        index: usize,
    ) u64 {
        if (sent_packet_numbers) |numbers| return numbers[index];
        return first_packet_number + index;
    }

    /// Import a contiguous set of socket-sent 0-RTT copies. This compatibility
    /// entry point has no protected-but-unsent holes.
    pub fn importSentEarlyDataCopies(
        self: *Connection,
        first_packet_number: u64,
        packet_count: u64,
        frames: []const quic.Frame,
    ) Error!void {
        return self.importSentEarlyDataPacketNumbers(
            first_packet_number,
            packet_count,
            null,
            null,
            frames,
        );
    }

    /// Import socket-sent 0-RTT copies while retiring the complete protected
    /// packet-number interval. The optional number slice must be a strictly
    /// increasing subset of that interval. Null denotes the full interval.
    pub fn importSentEarlyDataPacketNumbers(
        self: *Connection,
        first_packet_number: u64,
        protected_count: u64,
        sent_packet_numbers: ?[]const u64,
        sent_datagram_size: ?usize,
        frames: []const quic.Frame,
    ) Error!void {
        if (protected_count == 0) return error.InvalidPacketNumber;
        const last_packet_number = std.math.add(
            u64,
            first_packet_number,
            protected_count - 1,
        ) catch return error.InvalidPacketNumber;
        if (last_packet_number > quic.protection.max_packet_number or
            first_packet_number != self.path0.space.next_packet_number)
        {
            return error.InvalidPacketNumber;
        }
        const sent_count = if (sent_packet_numbers) |numbers|
            numbers.len
        else
            std.math.cast(usize, protected_count) orelse
                return error.InvalidPacketNumber;
        if (sent_count == 0 or
            @as(u64, @intCast(sent_count)) > protected_count)
        {
            return error.InvalidPacketNumber;
        }
        if (sent_packet_numbers) |numbers| {
            var previous: ?u64 = null;
            for (numbers) |packet_number| {
                if (packet_number < first_packet_number or
                    packet_number > last_packet_number or
                    (previous != null and packet_number <= previous.?))
                {
                    return error.InvalidPacketNumber;
                }
                previous = packet_number;
            }
        }
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(self.endpoint.allocator);
        var validation_stack: [16]SendStreamPreflightEntry = undefined;
        var validation: std.ArrayList(SendStreamPreflightEntry) =
            .initBuffer(&validation_stack);
        var validation_allocated = false;
        defer if (validation_allocated) {
            validation.deinit(self.endpoint.allocator);
        };
        if (frames.len == 0) return error.MissingFrame;
        for (frames) |frame| {
            try quic.validateFrameForPacketType(frame, .zero_rtt);
            if (frame != .stream) continue;
            _ = try self.validateStreamFrameForBatchSendAt(
                frame.stream,
                null,
                &validation,
                &validation_allocated,
            );
        }
        // Finish all frame validation and payload allocation before creating
        // any send-stream state. A later conflicting FIN or OOM therefore
        // cannot leave a partially materialized 0-RTT stream set.
        for (frames) |frame| {
            try frame.write(&payload, self.endpoint.allocator);
        }
        for (frames) |frame| {
            if (frame != .stream) continue;
            _ = try self.sendStreamEntry(frame.stream.stream_id);
        }
        var reserved_streams: std.ArrayList(ReservedStreamCredit) = .empty;
        defer reserved_streams.deinit(self.endpoint.allocator);
        const stream_bytes = try self.collectOutboundStreamCreditIncrements(
            frames,
            &.{},
            &reserved_streams,
        );

        try self.send_flow.reserve(stream_bytes);
        var connection_reserved = true;
        errdefer {
            if (connection_reserved) self.send_flow.used -|= stream_bytes;
        }

        var reserved_stream_count: usize = 0;
        errdefer for (reserved_streams.items[0..reserved_stream_count]) |reserved| {
            const entry = self.findSendStreamEntry(reserved.stream_id) orelse
                continue;
            entry.flow.used -|= reserved.bytes;
        };
        for (reserved_streams.items) |reserved| {
            const entry = self.findSendStreamEntry(
                reserved.stream_id,
            ) orelse unreachable;
            try entry.flow.reserve(reserved.bytes);
            reserved_stream_count += 1;
        }

        const analyzed = try frame_traits.analyze(frames);
        const is_ack_eliciting = analyzed.ack_eliciting;
        var recovery_payload: std.ArrayList(u8) = .empty;
        defer recovery_payload.deinit(self.endpoint.allocator);
        for (frames) |frame| {
            if (frame_traits.classify(frame).retransmittable) {
                try frame.write(&recovery_payload, self.endpoint.allocator);
            }
        }
        if (recovery_payload.items.len == 0 and is_ack_eliciting) {
            // Imported 0-RTT has no retained send timestamp, so it cannot use
            // the ordinary pure-DATAGRAM PTO fallback. Associate a synthetic
            // PING with the original packet number; ACK retires it normally
            // and PTO never replays the unreliable application payload.
            try (quic.Frame{ .ping = {} }).write(
                &recovery_payload,
                self.endpoint.allocator,
            );
        }
        const is_in_flight = analyzed.in_flight;
        if (recovery_payload.items.len != 0) {
            _ = try self.path0.recovery.trackSent(
                earlyDataPacketNumber(
                    first_packet_number,
                    sent_packet_numbers,
                    0,
                ),
                recovery_payload.items,
            );
        }
        var tracked_recovery_packets: usize = @intFromBool(
            recovery_payload.items.len != 0,
        );
        errdefer while (tracked_recovery_packets != 0) {
            tracked_recovery_packets -= 1;
            _ = self.path0.recovery.forgetPacketNumber(
                earlyDataPacketNumber(
                    first_packet_number,
                    sent_packet_numbers,
                    tracked_recovery_packets,
                ),
            );
        };
        if (recovery_payload.items.len != 0) {
            const candidate = self.path0.recovery.packetNumberCandidate(
                earlyDataPacketNumber(
                    first_packet_number,
                    sent_packet_numbers,
                    0,
                ),
            ) orelse unreachable;
            var copy_index: usize = 1;
            while (copy_index < sent_count) : (copy_index += 1) {
                try self.path0.recovery.recordRetransmission(
                    candidate.group_index,
                    earlyDataPacketNumber(
                        first_packet_number,
                        sent_packet_numbers,
                        copy_index,
                    ),
                );
                tracked_recovery_packets += 1;
            }
        }
        var tracked_sent_packets: usize = 0;
        errdefer while (tracked_sent_packets != 0) {
            tracked_sent_packets -= 1;
            _ = self.path0.space.sent.forget(
                earlyDataPacketNumber(
                    first_packet_number,
                    sent_packet_numbers,
                    tracked_sent_packets,
                ),
            );
        };
        // Exact 0-RTT transmission times are not retained by the synchronous
        // handshake. Anchor every imported copy at handoff time: this is
        // conservative for loss detection and, unlike a null timestamp, keeps
        // unacknowledged sibling copies on a finite recovery timer after any
        // one copy retires the shared payload group.
        const imported_sent_time_ns = self.monotonicNowNs();
        var in_flight_bytes: usize = 0;
        var packet_index: usize = 0;
        while (packet_index < sent_count) : (packet_index += 1) {
            const packet_number = earlyDataPacketNumber(
                first_packet_number,
                sent_packet_numbers,
                packet_index,
            );
            const packet_number_len = quic.protection.packetNumberLenForPayload(
                packet_number,
                self.path0.space.sent.largestAcknowledged(),
                payload.items.len,
            );
            const packet_len = try quic.protection.shortPacketLen(.{
                .destination_connection_id = self.config.peer_connection_id,
                .packet_number = packet_number,
                .packet_number_len = packet_number_len,
                .fixed_bit = true,
                .spin_bit = false,
                .key_phase = self.send_key_phase.currentKeyPhase(),
                .payload = payload.items,
            });
            const datagram_size = sent_datagram_size orelse packet_len;
            try self.path0.space.sent.sentInFlightAtWithDatagramSizeAndPathEpoch(
                packet_number,
                is_ack_eliciting,
                is_in_flight,
                packet_len,
                datagram_size,
                .not_ect,
                imported_sent_time_ns,
                self.pmtu_path_epoch,
            );
            if (is_in_flight) {
                in_flight_bytes = std.math.add(
                    usize,
                    in_flight_bytes,
                    packet_len,
                ) catch return error.CongestionLimited;
            }
            tracked_sent_packets += 1;
        }
        if (is_in_flight) {
            // These datagrams have already reached the socket during the
            // handshake. Account the complete flight even when PTO copies
            // exceed the newly initialized congestion window.
            self.path0.congestion.onPtoProbeSent(in_flight_bytes);
            errdefer self.path0.congestion.discard(in_flight_bytes);
        }

        self.noteSentStreams(frames);
        self.path0.space.next_packet_number = last_packet_number + 1;
        connection_reserved = false;
        reserved_stream_count = 0;
        reserved_streams.clearRetainingCapacity();
        tracked_recovery_packets = 0;
        tracked_sent_packets = 0;
    }

    /// Advance the shared application-data packet-number space past protected
    /// 0-RTT copies that were rejected by the server. Their stream and recovery
    /// state is deliberately not imported, including socket-rejected copies.
    pub fn discardSentEarlyDataCopies(
        self: *Connection,
        first_packet_number: u64,
        packet_count: u64,
    ) Error!void {
        if (packet_count == 0 or
            first_packet_number != self.path0.space.next_packet_number)
        {
            return error.InvalidPacketNumber;
        }
        const last_packet_number = std.math.add(
            u64,
            first_packet_number,
            packet_count - 1,
        ) catch return error.InvalidPacketNumber;
        if (last_packet_number > quic.protection.max_packet_number) {
            return error.InvalidPacketNumber;
        }
        self.path0.space.next_packet_number = last_packet_number + 1;
    }

    /// Receive and process every fresh 1-RTT packet represented by one kernel
    /// datagram, silently discarding duplicate packet numbers. With UDP_GRO
    /// enabled this amortizes recvmsg and allocation overhead across the whole
    /// coalesced segment batch.
    pub fn receivePacketBatch(self: *Connection) Error!ReceivedPacketBatch {
        return self.receivePacketBatchAt(self.monotonicNowNs());
    }

    pub fn receivePacketBatchAt(self: *Connection, now_ns: ?u64) Error!ReceivedPacketBatch {
        if (self.close_info != null or self.idle_timed_out) return error.ConnectionClosed;
        if (try self.receivePendingPacketBatchAt(now_ns)) |batch| return batch;
        while (true) {
            var datagrams = try self.endpoint.receiveBytesBatch();
            defer datagrams.deinit(self.endpoint.allocator);
            var view: quic.runtime.ReceivedBytesBatchView = .{
                .from = datagrams.from,
                .received_on = datagrams.received_on,
                .storage = datagrams.storage,
                .segment_size = datagrams.segment_size,
                .segment_count = datagrams.segment_count,
                .ecn = datagrams.ecn,
            };
            if (try self.processReceivedDatagramBatchAt(
                &view,
                now_ns,
            )) |batch| return batch;
        }
    }

    fn processReceivedDatagramBatchAt(
        self: *Connection,
        datagrams: *quic.runtime.ReceivedBytesBatchView,
        now_ns: ?u64,
    ) Error!?ReceivedPacketBatch {
        if (self.shouldDiscardPeerAddressBeforeAuthentication(datagrams.from)) {
            return null;
        }
        const packets = try self.endpoint.allocator.alloc(ReceivedPacket, datagrams.segment_count);
        var completed: usize = 0;
        errdefer {
            for (packets[0..completed]) |*packet| packet.deinit(self.endpoint.allocator);
            self.endpoint.allocator.free(packets);
        }
        for (0..datagrams.segment_count) |index| {
            const bytes = datagrams.datagramAt(index) orelse
                return error.InvalidPacket;
            if (isDiscardedLongHeaderPacket(bytes)) continue;
            packets[completed] = self.processReceivedBytesAt(
                datagrams.from,
                bytes,
                datagrams.ecn,
                now_ns,
            ) catch |err| switch (err) {
                // A coalesced receive batch may contain retransmitted packet
                // numbers alongside fresh packets. Keep the fresh prefix and
                // silently discard duplicates as required by QUIC.
                error.DuplicatePacket => continue,
                else => |other| return other,
            };
            completed += 1;
        }
        if (completed == 0) {
            self.endpoint.allocator.free(packets);
            return null;
        }
        const retained = if (completed == packets.len)
            packets
        else
            try self.endpoint.allocator.realloc(packets, completed);
        return .{ .allocator = self.endpoint.allocator, .packets = retained };
    }

    /// Receive one owning GRO batch while continuing to service QUIC timers.
    ///
    /// This is the batch counterpart to `receivePacketServicingTimers`. The
    /// timed socket operation preserves one coalesced kernel datagram instead
    /// of splitting its suffix into the single-packet FIFO, so HTTP/3 can keep
    /// GRO amortization without allowing a blocking read to suppress PTO,
    /// delayed ACK, flow-control, or idle-timeout work.
    pub fn receivePacketBatchServicingTimers(
        self: *Connection,
    ) Error!ReceivedPacketBatch {
        return self.receivePacketBatchServicingTimersUntil(null) catch |err|
            switch (err) {
                error.Timeout, error.ConcurrencyUnavailable => unreachable,
                else => |other| return @errorCast(other),
            };
    }

    pub fn receivePacketBatchServicingTimersTimeout(
        self: *Connection,
        timeout: std.Io.Timeout,
    ) (Error || quic.runtime.ReceiveTimeoutError)!ReceivedPacketBatch {
        return self.receivePacketBatchServicingTimersUntil(
            callerDeadlineFromTimeout(self.endpoint.io, timeout),
        );
    }

    pub fn receivePacketBatchServicingTimersDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!ReceivedPacketBatch {
        return self.receivePacketBatchServicingTimersUntil(
            try deadline_policy.usableAwake(self.endpoint.io, deadline),
        );
    }

    fn receivePacketBatchServicingTimersUntil(
        self: *Connection,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!ReceivedPacketBatch {
        const first_now_ns = self.monotonicNowNs();
        if (try self.receivePendingPacketBatchAt(first_now_ns)) |batch|
            return batch;
        if (callerDeadlineExpired(caller_deadline, first_now_ns)) {
            return error.Timeout;
        }
        while (true) {
            var datagrams = try self.receiveDatagramBatchServicingTimersUntil(
                caller_deadline,
                null,
            );
            defer datagrams.deinit(self.endpoint.allocator);
            var view = datagrams.view();
            var batch = (try self.processReceivedDatagramBatchAt(
                &view,
                self.monotonicNowNs(),
            )) orelse continue;
            errdefer batch.deinit();
            _ = try self.retransmitPacketThresholdLosses(max_batch_packets);
            return batch;
        }
    }

    fn receiveDatagramBatchServicingTimersUntil(
        self: *Connection,
        caller_deadline: ?std.Io.Clock.Timestamp,
        storage: ?[]u8,
    ) (Error || quic.runtime.ReceiveTimeoutError)!ReceivedDatagramBatch {
        while (true) {
            if (self.close_info != null or self.idle_timed_out) {
                return error.ConnectionClosed;
            }
            const timer = self.nextTimerDeadline();
            if (timer == null and caller_deadline == null) {
                return self.receiveDatagramBatch(storage);
            }
            const now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(caller_deadline, now_ns)) {
                return error.Timeout;
            }
            if (timer) |scheduled| if (now_ns >= scheduled.deadline_ns) {
                if (try self.serviceNextTimerForBlockingReceive(
                    now_ns,
                    caller_deadline,
                )) {
                    continue;
                }
                if (try self.receiveDatagramBatchAfterBlockedTimer(
                    now_ns,
                    caller_deadline,
                    storage,
                )) |batch| {
                    return batch;
                }
                continue;
            };
            return self.receiveDatagramBatchTimeout(
                storage,
                earliestConnectionReceiveTimeout(timer, caller_deadline),
            ) catch |err| switch (err) {
                error.Timeout => {
                    const timeout_ns = self.monotonicNowNs();
                    if (callerDeadlineExpired(
                        caller_deadline,
                        timeout_ns,
                    )) return error.Timeout;
                    if (!try self.serviceNextTimerForBlockingReceive(
                        timeout_ns,
                        caller_deadline,
                    )) {
                        if (try self.receiveDatagramBatchAfterBlockedTimer(
                            timeout_ns,
                            caller_deadline,
                            storage,
                        )) |batch| {
                            return batch;
                        }
                    }
                    continue;
                },
                error.ConcurrencyUnavailable => {
                    if (caller_deadline != null) {
                        return error.ConcurrencyUnavailable;
                    }
                    return self.receiveDatagramBatch(storage);
                },
                else => |other| return @errorCast(other),
            };
        }
    }

    fn receiveDatagramBatchAfterBlockedTimer(
        self: *Connection,
        now_ns: u64,
        caller_deadline: ?std.Io.Clock.Timestamp,
        storage: ?[]u8,
    ) (Error || quic.runtime.ReceiveTimeoutError)!?ReceivedDatagramBatch {
        const deadline_ns = std.math.add(
            u64,
            now_ns,
            timer_blocked_receive_backoff_ns,
        ) catch std.math.maxInt(u64);
        const timeout = earliestConnectionReceiveTimeout(
            .{ .kind = .loss_time, .deadline_ns = deadline_ns },
            caller_deadline,
        );
        const datagrams = self.receiveDatagramBatchTimeout(
            storage,
            timeout,
        ) catch |err| switch (err) {
            error.Timeout => {
                if (callerDeadlineExpired(
                    caller_deadline,
                    self.monotonicNowNs(),
                )) return error.Timeout;
                return null;
            },
            error.ConcurrencyUnavailable => {
                if (caller_deadline != null) {
                    return error.ConcurrencyUnavailable;
                }
                return try self.receiveDatagramBatch(storage);
            },
            else => |other| return @errorCast(other),
        };
        return datagrams;
    }

    fn receiveDatagramBatch(
        self: *Connection,
        storage: ?[]u8,
    ) Error!ReceivedDatagramBatch {
        return if (storage) |out|
            .{ .borrowed = try self.endpoint.receiveBytesBatchInto(out) }
        else
            .{ .owned = try self.endpoint.receiveBytesBatch() };
    }

    fn receiveDatagramBatchTimeout(
        self: *Connection,
        storage: ?[]u8,
        timeout: std.Io.Timeout,
    ) (Error || quic.runtime.ReceiveTimeoutError)!ReceivedDatagramBatch {
        return if (storage) |out|
            .{ .borrowed = try self.endpoint.receiveBytesBatchIntoTimeout(
                out,
                timeout,
            ) }
        else
            .{ .owned = try self.endpoint.receiveBytesBatchTimeout(timeout) };
    }

    /// Process a kernel/GRO batch and release each decoded packet immediately.
    ///
    /// Event loops that consume connection state rather than retaining packet
    /// diagnostics should prefer this path: it preserves strict wire-order
    /// application while bounding live decrypt/frame allocations to one packet.
    pub fn servicePacketBatch(self: *Connection) Error!usize {
        return self.servicePacketBatchAt(self.monotonicNowNs());
    }

    /// Receive and apply one kernel/GRO batch while continuing to service QUIC
    /// timers. The common key phase is decrypted and parsed in receive storage,
    /// and one cumulative ACK decision covers the complete batch.
    pub fn servicePacketBatchServicingTimers(
        self: *Connection,
    ) Error!usize {
        return self.servicePacketBatchServicingTimersUntil(null) catch |err|
            switch (err) {
                error.Timeout, error.ConcurrencyUnavailable => unreachable,
                else => |other| return @errorCast(other),
            };
    }

    pub fn servicePacketBatchServicingTimersTimeout(
        self: *Connection,
        timeout: std.Io.Timeout,
    ) (Error || quic.runtime.ReceiveTimeoutError)!usize {
        return self.servicePacketBatchServicingTimersUntil(
            callerDeadlineFromTimeout(self.endpoint.io, timeout),
        );
    }

    pub fn servicePacketBatchServicingTimersDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!usize {
        return self.servicePacketBatchServicingTimersUntil(
            try deadline_policy.usableAwake(self.endpoint.io, deadline),
        );
    }

    fn servicePacketBatchServicingTimersUntil(
        self: *Connection,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!usize {
        const first_now_ns = self.monotonicNowNs();
        if (self.takePendingReceivedDatagram()) |pending_value| {
            var pending = pending_value;
            defer pending.deinit(self.endpoint.allocator);
            var packet = (self.processReceivedBytesOrDropPeerAddressAt(
                pending.from,
                pending.bytes,
                pending.ecn,
                first_now_ns,
            ) catch |err| switch (err) {
                error.DuplicatePacket => return 0,
                else => |other| return other,
            }) orelse return 0;
            defer packet.deinit(self.endpoint.allocator);
            _ = try self.retransmitPacketThresholdLosses(max_batch_packets);
            _ = self.sendAckForPacketIfNeeded(
                packet.packet.packet_number,
                packet.frames,
            ) catch {};
            return 1;
        }
        if (callerDeadlineExpired(caller_deadline, first_now_ns)) {
            return error.Timeout;
        }
        if (self.datagram_receive_target != null) {
            return self.serviceApplicationDatagramReceiveBatchUntil(
                caller_deadline,
            );
        }
        const receive_storage = try self.stateOnlyBatchReceiveStorage();
        while (true) {
            var datagrams = try self.receiveDatagramBatchServicingTimersUntil(
                caller_deadline,
                receive_storage,
            );
            defer datagrams.deinit(self.endpoint.allocator);
            var view = datagrams.view();
            var ack: BatchAckObservation = .{
                .largest_packet_number = self.path0.space.received.largestReceived(),
                .reordering_threshold = self.ack_reordering_threshold,
            };
            const completed = try self.processReceivedDatagramBatchVisitingAt(
                &view,
                self.monotonicNowNs(),
                &ack,
                BatchAckObservation.observe,
            );
            if (completed == 0) continue;
            _ = try self.retransmitPacketThresholdLosses(max_batch_packets);
            if (ack.ack_eliciting_count != 0) {
                _ = self.sendAckForObservedPacketMetadata(
                    ack.ack_eliciting_count,
                    ack.reordered,
                ) catch {};
            }
            return completed;
        }
    }

    fn serviceApplicationDatagramReceiveBatchUntil(
        self: *Connection,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!usize {
        if (self.endpoint.groReceiveEnabled()) {
            const receive_storage = try self.stateOnlyBatchReceiveStorage();
            while (true) {
                var datagrams = try self.receiveDatagramBatchServicingTimersUntil(
                    caller_deadline,
                    receive_storage,
                );
                defer datagrams.deinit(self.endpoint.allocator);
                var view = datagrams.view();
                const completed = try self
                    .processApplicationDatagramBatchView(&view);
                if (completed != 0) return completed;
            }
        }
        while (true) {
            const target = self.datagram_receive_target orelse
                return error.Unexpected;
            if (target.visitor_consumes) {
                return error.ConcurrencyUnavailable;
            }
            const remaining = target.outputs.len - target.delivered_count;
            if (remaining == 0) return 0;
            const batch_len = @min(
                remaining,
                quic.runtime.max_receive_batch_messages,
            );
            const required = std.math.mul(
                usize,
                self.endpoint.limits.max_datagram_size,
                batch_len,
            ) catch return error.BufferTooShort;
            try self.scratch.receive_packet.ensureTotalCapacity(
                self.endpoint.allocator,
                required,
            );
            var received: [quic.runtime.max_receive_batch_messages]quic.runtime.ReceivedBytesView = undefined;
            const count = try self.receiveDatagramsIntoServicingTimersUntil(
                self.scratch.receive_packet.allocatedSlice()[0..required],
                received[0..batch_len],
                caller_deadline,
            );
            var ack: BatchAckObservation = .{
                .largest_packet_number = self.path0.space.received.largestReceived(),
                .reordering_threshold = self.ack_reordering_threshold,
            };
            var completed: usize = 0;
            // Every datagram below came from one recvmmsg call. Use one
            // processing timestamp for the batch, matching the GRO path and
            // avoiding a clock read for every independently returned packet.
            const received_at_ns = self.monotonicNowNs();
            for (received[0..count]) |datagram| {
                var batch: quic.runtime.ReceivedBytesBatchView = .{
                    .from = datagram.from,
                    .received_on = datagram.received_on,
                    .storage = datagram.bytes,
                    .segment_size = datagram.bytes.len,
                    .segment_count = 1,
                    .ecn = datagram.ecn,
                };
                completed += try self.processReceivedDatagramBatchVisitingAt(
                    &batch,
                    received_at_ns,
                    &ack,
                    BatchAckObservation.observe,
                );
            }
            if (completed == 0) continue;
            _ = try self.retransmitPacketThresholdLosses(max_batch_packets);
            if (ack.ack_eliciting_count != 0) {
                _ = self.sendAckForObservedPacketMetadata(
                    ack.ack_eliciting_count,
                    ack.reordered,
                ) catch {};
            }
            return completed;
        }
    }

    fn processApplicationDatagramBatchView(
        self: *Connection,
        datagrams: *quic.runtime.ReceivedBytesBatchView,
    ) Error!usize {
        var ack: BatchAckObservation = .{
            .largest_packet_number = self.path0.space.received.largestReceived(),
            .reordering_threshold = self.ack_reordering_threshold,
        };
        const completed = try self.processReceivedDatagramBatchVisitingAt(
            datagrams,
            self.monotonicNowNs(),
            &ack,
            BatchAckObservation.observe,
        );
        if (completed == 0) return 0;
        _ = try self.retransmitPacketThresholdLosses(max_batch_packets);
        if (ack.ack_eliciting_count != 0) {
            _ = self.sendAckForObservedPacketMetadata(
                ack.ack_eliciting_count,
                ack.reordered,
            ) catch {};
        }
        return completed;
    }

    /// Receive one ordinary UDP datagram and apply it without returning owned
    /// packet/frame diagnostics.
    ///
    /// Event loops that only consume connection state should prefer this to
    /// `receivePacket`: the current-key phase decrypts in endpoint receive
    /// storage and reuses the connection frame array. Key updates retain the
    /// owning fallback because a failed in-place AEAD trial destroys input.
    pub fn servicePacket(self: *Connection) Error!void {
        return self.servicePacketAt(self.monotonicNowNs());
    }

    pub fn servicePacketAt(
        self: *Connection,
        now_ns: ?u64,
    ) Error!void {
        return self.visitPacketAt(now_ns, {}, discardPacketView);
    }

    /// Receive the next fresh packet, apply its transport frames, and
    /// synchronously expose borrowed frames to an application protocol before
    /// receive storage is released. Duplicate packet numbers are silently
    /// discarded while waiting because they cannot create application events.
    ///
    /// The overwhelmingly common current-key path decrypts in place and reuses
    /// connection scratch. Key-phase transitions use the owning decoder so
    /// failed next/previous-key trials can safely retry intact ciphertext.
    pub fn visitPacket(
        self: *Connection,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!void {
        return self.visitPacketAt(self.monotonicNowNs(), context, visitor);
    }

    pub fn visitPacketAt(
        self: *Connection,
        now_ns: ?u64,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!void {
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        if (self.takePendingReceivedDatagram()) |pending_value| {
            var pending = pending_value;
            defer pending.deinit(self.endpoint.allocator);
            if (!self.shouldDiscardPeerAddressBeforeAuthentication(pending.from)) {
                const processed = self.processReceivedBytesVisitingAt(
                    pending.from,
                    pending.bytes,
                    pending.ecn,
                    now_ns,
                    context,
                    visitor,
                ) catch |err| blk: {
                    if (runtime.isDiscardedShortPacketError(err)) break :blk false;
                    return err;
                };
                if (processed) return;
            }
        }
        while (true) {
            const datagram = try self.receiveBytesIntoConnectionStorage(
                self.scratch.receive_packet.allocatedSlice(),
            );
            if (isDiscardedLongHeaderPacket(datagram.bytes)) continue;
            if (self.shouldDiscardPeerAddressBeforeAuthentication(datagram.from)) continue;
            if (self.processReceivedBytesVisitingAt(
                datagram.from,
                datagram.bytes,
                datagram.ecn,
                now_ns,
                context,
                visitor,
            ) catch |err| {
                if (runtime.isDiscardedShortPacketError(err)) continue;
                return err;
            }) return;
        }
    }

    /// Apply one caller-buffer datagram and expose its authenticated packet
    /// synchronously. A false result means the datagram belonged to a retired
    /// packet-number space or was rejected by peer-address policy. This lets
    /// upper-layer cursors retain a socket receive batch while preserving the
    /// existing one-packet application scheduling boundary.
    pub fn visitReceivedDatagramAt(
        self: *Connection,
        datagram: quic.runtime.ReceivedBytesView,
        now_ns: ?u64,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!bool {
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        if (isDiscardedLongHeaderPacket(datagram.bytes) or
            self.shouldDiscardPeerAddressBeforeAuthentication(datagram.from))
        {
            return false;
        }
        return self.processReceivedBytesVisitingWithDestinationIdAt(
            datagram.from,
            datagram.bytes,
            self.config.local_connection_id.len,
            datagram.ecn,
            now_ns,
            datagram.received_on,
            context,
            visitor,
        );
    }

    pub fn visitReceivedDatagram(
        self: *Connection,
        datagram: quic.runtime.ReceivedBytesView,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!bool {
        return self.visitReceivedDatagramAt(
            datagram,
            self.monotonicNowNs(),
            context,
            visitor,
        );
    }

    /// Timer-aware borrowed receive used by blocking HTTP/3 and WebTransport
    /// pumps. ACK-driven retransmission is repaired before the visitor runs,
    /// matching `receivePacketServicingTimers`; the caller remains responsible
    /// for ACK policy because it may need to defer a failed cumulative ACK.
    pub fn visitPacketServicingTimers(
        self: *Connection,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!void {
        return self.visitPacketServicingTimersUntil(
            null,
            context,
            visitor,
        ) catch |err| switch (err) {
            error.Timeout, error.ConcurrencyUnavailable => unreachable,
            else => |other| return @errorCast(other),
        };
    }

    /// Borrowed visitor variant bounded by a caller timeout while continuing
    /// to service all earlier transport deadlines.
    pub fn visitPacketServicingTimersTimeout(
        self: *Connection,
        timeout: std.Io.Timeout,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || quic.runtime.ReceiveTimeoutError ||
        callbackErrorSet(visitor))!void {
        const caller_deadline = callerDeadlineFromTimeout(
            self.endpoint.io,
            timeout,
        );
        return self.visitPacketServicingTimersUntil(
            caller_deadline,
            context,
            visitor,
        );
    }

    pub fn visitPacketServicingTimersDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || quic.runtime.ReceiveTimeoutError ||
        callbackErrorSet(visitor))!void {
        return self.visitPacketServicingTimersUntil(
            try deadline_policy.usableAwake(self.endpoint.io, deadline),
            context,
            visitor,
        );
    }

    /// Fill caller storage with one or more independent UDP datagrams while
    /// preserving the same transport/caller deadline arbitration as the
    /// single-packet receive path. The datagrams remain encrypted and no QUIC
    /// state is changed until the caller passes each view to
    /// `visitReceivedDatagramAt`.
    pub fn receiveDatagramsIntoServicingTimers(
        self: *Connection,
        storage: []u8,
        output: []quic.runtime.ReceivedBytesView,
    ) Error!usize {
        return self.receiveDatagramsIntoServicingTimersUntil(
            storage,
            output,
            null,
        ) catch |err| switch (err) {
            error.Timeout, error.ConcurrencyUnavailable => unreachable,
            else => |other| return @errorCast(other),
        };
    }

    pub fn receiveDatagramsIntoServicingTimersDeadline(
        self: *Connection,
        storage: []u8,
        output: []quic.runtime.ReceivedBytesView,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!usize {
        return self.receiveDatagramsIntoServicingTimersUntil(
            storage,
            output,
            try deadline_policy.usableAwake(self.endpoint.io, deadline),
        );
    }

    fn receiveDatagramsIntoServicingTimersUntil(
        self: *Connection,
        storage: []u8,
        output: []quic.runtime.ReceivedBytesView,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!usize {
        if (self.endpoint.groReceiveEnabled()) {
            return error.CallerBufferReceiveWithGro;
        }
        if (output.len == 0 or
            output.len > quic.runtime.max_receive_batch_messages)
        {
            return error.BufferTooShort;
        }
        const receive_capacity = self.endpoint.receiveIntoCapacity();
        const required = std.math.mul(
            usize,
            receive_capacity,
            output.len,
        ) catch return error.BufferTooShort;
        if (storage.len < required) return error.BufferTooShort;

        const first_now_ns = self.monotonicNowNs();
        if (self.pending_received_datagram) |pending| {
            if (pending.bytes.len > self.endpoint.limits.max_datagram_size) {
                return error.BufferTooShort;
            }
            var owned = self.takePendingReceivedDatagram().?;
            defer owned.deinit(
                (owned.received_on orelse self.endpoint).allocator,
            );
            @memcpy(storage[0..owned.bytes.len], owned.bytes);
            output[0] = .{
                .from = owned.from,
                .received_on = owned.received_on,
                .bytes = storage[0..owned.bytes.len],
                .ecn = owned.ecn,
            };
            return 1;
        }
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        if (self.peer_preferred_address_migration_active and
            self.last_validated_peer_path.endpoint != self.send_endpoint)
        {
            output[0] = try self.receiveBytesIntoServicingTimersUntil(
                caller_deadline,
            );
            return 1;
        }
        if (callerDeadlineExpired(caller_deadline, first_now_ns)) {
            return error.Timeout;
        }

        while (true) {
            if (self.close_info != null or self.idle_timed_out) {
                return error.ConnectionClosed;
            }
            const now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(caller_deadline, now_ns)) {
                return error.Timeout;
            }
            const timer = self.nextTimerDeadline();
            if (timer) |scheduled| if (now_ns >= scheduled.deadline_ns) {
                if (try self.serviceNextTimerForBlockingReceive(
                    now_ns,
                    caller_deadline,
                )) continue;
                const datagram = (try self.receiveBytesIntoAfterBlockedTimer(
                    storage[0..receive_capacity],
                    now_ns,
                    caller_deadline,
                )) orelse continue;
                output[0] = datagram;
                return 1;
            };
            const receive_timeout = earliestConnectionReceiveTimeout(
                timer,
                caller_deadline,
            );
            return self.endpoint.receiveManyBytesIntoTimeout(
                storage,
                output,
                receive_timeout,
            ) catch |err| switch (err) {
                error.Timeout => {
                    const timeout_ns = self.monotonicNowNs();
                    if (callerDeadlineExpired(
                        caller_deadline,
                        timeout_ns,
                    )) return error.Timeout;
                    if (!try self.serviceNextTimerForBlockingReceive(
                        timeout_ns,
                        caller_deadline,
                    )) {
                        const datagram = (try self
                            .receiveBytesIntoAfterBlockedTimer(
                            storage[0..receive_capacity],
                            timeout_ns,
                            caller_deadline,
                        )) orelse continue;
                        output[0] = datagram;
                        return 1;
                    }
                    continue;
                },
                error.ConcurrencyUnavailable => {
                    if (caller_deadline != null) {
                        return error.ConcurrencyUnavailable;
                    }
                    output[0] = try self.endpoint.receiveBytesInto(
                        storage[0..receive_capacity],
                    );
                    return 1;
                },
                else => |other| return @errorCast(other),
            };
        }
    }

    fn visitDatagramBatchIntoServicingTimersUntil(
        self: *Connection,
        storage: []u8,
        datagrams: []quic.runtime.ReceivedBytesView,
        caller_deadline: ?std.Io.Clock.Timestamp,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || quic.runtime.ReceiveTimeoutError ||
        callbackErrorSet(visitor))!usize {
        if (!self.datagramReceiveEnabled()) {
            return error.DatagramsNotEnabled;
        }
        if (self.datagram_receive_target != null) {
            return error.ConcurrencyUnavailable;
        }

        const Context = @TypeOf(context);
        const AdapterContext = struct {
            ack: *BatchAckObservation,
            context: Context,
        };
        const Adapter = struct {
            fn visit(
                adapter: *AdapterContext,
                packet: ReceivedPacketView,
            ) callbackErrorSet(visitor)!void {
                try adapter.ack.observe(packet);
                for (packet.frames) |frame| {
                    if (frame == .datagram) {
                        try visitor(adapter.context, frame.datagram.data);
                    }
                }
            }
        };
        var ignored_outputs: [0][]u8 = .{};
        var target: datagram_receive.Target = .{
            .outputs = &ignored_outputs,
            .visitor_consumes = true,
        };
        self.datagram_receive_target = &target;
        defer self.datagram_receive_target = null;

        while (true) {
            const raw_count = try self.receiveDatagramsIntoServicingTimersUntil(
                storage,
                datagrams,
                caller_deadline,
            );
            var ack: BatchAckObservation = .{
                .largest_packet_number = self.path0.space.received.largestReceived(),
                .reordering_threshold = self.ack_reordering_threshold,
            };
            var adapter: AdapterContext = .{
                .ack = &ack,
                .context = context,
            };
            var completed: usize = 0;
            const received_at_ns = self.monotonicNowNs();
            for (datagrams[0..raw_count]) |datagram| {
                var batch: quic.runtime.ReceivedBytesBatchView = .{
                    .from = datagram.from,
                    .received_on = datagram.received_on,
                    .storage = datagram.bytes,
                    .segment_size = datagram.bytes.len,
                    .segment_count = 1,
                    .ecn = datagram.ecn,
                };
                completed += try self.processReceivedDatagramBatchVisitingAt(
                    &batch,
                    received_at_ns,
                    &adapter,
                    Adapter.visit,
                );
            }
            if (completed == 0) continue;
            _ = try self.retransmitPacketThresholdLosses(max_batch_packets);
            if (ack.ack_eliciting_count != 0) {
                _ = self.sendAckForObservedPacketMetadata(
                    ack.ack_eliciting_count,
                    ack.reordered,
                ) catch {};
            }
            if (target.delivered_count != 0) {
                return target.delivered_count;
            }
        }
    }

    fn visitPacketServicingTimersUntil(
        self: *Connection,
        caller_deadline: ?std.Io.Clock.Timestamp,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || quic.runtime.ReceiveTimeoutError ||
        callbackErrorSet(visitor))!void {
        var now_ns = self.monotonicNowNs();
        if (self.takePendingReceivedDatagram()) |pending_value| {
            var pending = pending_value;
            defer pending.deinit(self.endpoint.allocator);
            if (!self.shouldDiscardPeerAddressBeforeAuthentication(pending.from)) {
                const processed = self.processReceivedBytesVisitingAt(
                    pending.from,
                    pending.bytes,
                    pending.ecn,
                    now_ns,
                    context,
                    visitor,
                ) catch |err| blk: {
                    if (runtime.isDiscardedShortPacketError(err)) break :blk false;
                    return err;
                };
                if (processed) return;
            }
        }

        const Context = @TypeOf(context);
        const VisitorError = callbackErrorSet(visitor);
        const AdapterContext = struct {
            connection: *Connection,
            context: Context,
        };
        const Adapter = struct {
            fn visit(
                adapter: *AdapterContext,
                packet: ReceivedPacketView,
            ) (Error || VisitorError)!void {
                _ = try adapter.connection.retransmitPacketThresholdLosses(
                    max_batch_packets,
                );
                try visitor(adapter.context, packet);
            }
        };
        var adapter: AdapterContext = .{
            .connection = self,
            .context = context,
        };
        while (true) {
            now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(caller_deadline, now_ns)) {
                return error.Timeout;
            }
            const datagram = try self.receiveBytesIntoServicingTimersUntil(
                caller_deadline,
            );
            if (self.processReceivedBytesVisitingAt(
                datagram.from,
                datagram.bytes,
                datagram.ecn,
                self.monotonicNowNs(),
                &adapter,
                Adapter.visit,
            ) catch |err| {
                if (runtime.isDiscardedShortPacketError(err)) continue;
                return err;
            }) return;
        }
    }

    /// State-only timer-aware receive for stream adapters that consume data
    /// from connection receive state rather than inspecting packet frames.
    pub fn servicePacketServicingTimers(self: *Connection) Error!void {
        return self.visitPacketServicingTimers(self, acknowledgePacketView);
    }

    pub fn servicePacketServicingTimersTimeout(
        self: *Connection,
        timeout: std.Io.Timeout,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        return self.visitPacketServicingTimersTimeout(
            timeout,
            self,
            acknowledgePacketView,
        );
    }

    pub fn servicePacketServicingTimersDeadline(
        self: *Connection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        return self.visitPacketServicingTimersDeadline(
            deadline,
            self,
            acknowledgePacketView,
        );
    }

    fn receiveBytesIntoServicingTimers(
        self: *Connection,
    ) Error!quic.runtime.ReceivedBytesView {
        return self.receiveBytesIntoServicingTimersUntil(null) catch |err|
            switch (err) {
                error.Timeout, error.ConcurrencyUnavailable => unreachable,
                else => |other| return @errorCast(other),
            };
    }

    /// Receive one UDP datagram into connection-owned scratch while preserving
    /// any suffix segments produced by UDP GRO. Endpoint caller-buffer APIs
    /// intentionally reject GRO because they cannot retain those suffixes;
    /// the owning endpoint path already splits and queues them safely.
    fn receiveBytesIntoConnectionStorage(
        self: *Connection,
        storage: []u8,
    ) Error!quic.runtime.ReceivedBytesView {
        if (!self.endpoint.groReceiveEnabled()) {
            return self.endpoint.receiveBytesInto(storage);
        }
        var datagram = try self.endpoint.receiveBytes();
        defer datagram.deinit(self.endpoint.allocator);
        return copyOwnedBytesIntoStorage(datagram, storage);
    }

    fn receiveBytesIntoConnectionStorageTimeout(
        self: *Connection,
        storage: []u8,
        timeout: std.Io.Timeout,
    ) quic.runtime.ReceiveTimeoutError!quic.runtime.ReceivedBytesView {
        if (!self.endpoint.groReceiveEnabled()) {
            return self.endpoint.receiveBytesIntoTimeout(storage, timeout);
        }
        var datagram = try self.endpoint.receiveBytesTimeout(timeout);
        defer datagram.deinit(self.endpoint.allocator);
        return copyOwnedBytesIntoStorage(datagram, storage);
    }

    fn copyOwnedBytesIntoStorage(
        datagram: quic.runtime.OwnedBytes,
        storage: []u8,
    ) error{BufferTooShort}!quic.runtime.ReceivedBytesView {
        if (datagram.bytes.len > storage.len) return error.BufferTooShort;
        @memcpy(storage[0..datagram.bytes.len], datagram.bytes);
        return .{
            .from = datagram.from,
            .received_on = datagram.received_on,
            .bytes = storage[0..datagram.bytes.len],
            .ecn = datagram.ecn,
        };
    }

    fn receiveBytesIntoServicingTimersUntil(
        self: *Connection,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!quic.runtime.ReceivedBytesView {
        const storage = self.scratch.receive_packet.allocatedSlice();
        while (true) {
            if (self.close_info != null or self.idle_timed_out) {
                return error.ConnectionClosed;
            }
            const now_ns = self.monotonicNowNs();
            if (callerDeadlineExpired(caller_deadline, now_ns)) {
                return error.Timeout;
            }
            const timer = self.nextTimerDeadline();
            if (timer) |scheduled| if (now_ns >= scheduled.deadline_ns) {
                if (try self.serviceNextTimerForBlockingReceive(
                    now_ns,
                    caller_deadline,
                )) {
                    continue;
                }
                if (try self.receiveBytesIntoAfterBlockedTimer(
                    storage,
                    now_ns,
                    caller_deadline,
                )) |datagram| {
                    if (isDiscardedLongHeaderPacket(datagram.bytes)) {
                        continue;
                    }
                    if (self.shouldDiscardPeerAddressBeforeAuthentication(datagram.from)) {
                        continue;
                    }
                    return datagram;
                }
                continue;
            };
            const receive_timeout = earliestConnectionReceiveTimeout(
                timer,
                caller_deadline,
            );
            const datagram = if (receive_timeout == .none)
                try self.receiveBytesIntoConnectionStorage(storage)
            else
                self.receiveBytesIntoConnectionStorageTimeout(
                    storage,
                    receive_timeout,
                ) catch |err| switch (err) {
                    error.Timeout => {
                        const timeout_ns = self.monotonicNowNs();
                        if (callerDeadlineExpired(
                            caller_deadline,
                            timeout_ns,
                        )) return error.Timeout;
                        if (!try self.serviceNextTimerForBlockingReceive(
                            timeout_ns,
                            caller_deadline,
                        )) {
                            if (try self.receiveBytesIntoAfterBlockedTimer(
                                storage,
                                timeout_ns,
                                caller_deadline,
                            )) |datagram| {
                                if (isDiscardedLongHeaderPacket(datagram.bytes)) {
                                    continue;
                                }
                                if (self.shouldDiscardPeerAddressBeforeAuthentication(datagram.from)) {
                                    continue;
                                }
                                return datagram;
                            }
                        }
                        continue;
                    },
                    error.ConcurrencyUnavailable => {
                        if (caller_deadline != null) {
                            return error.ConcurrencyUnavailable;
                        }
                        const fallback = try self.receiveBytesIntoConnectionStorage(
                            storage,
                        );
                        if (isDiscardedLongHeaderPacket(fallback.bytes) or
                            self.shouldDiscardPeerAddressBeforeAuthentication(
                                fallback.from,
                            ))
                        {
                            continue;
                        }
                        return fallback;
                    },
                    else => |other| return @errorCast(other),
                };
            if (isDiscardedLongHeaderPacket(datagram.bytes)) continue;
            if (self.shouldDiscardPeerAddressBeforeAuthentication(datagram.from)) continue;
            return datagram;
        }
    }

    fn receiveBytesIntoAfterBlockedTimer(
        self: *Connection,
        storage: []u8,
        now_ns: u64,
        caller_deadline: ?std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!?quic.runtime.ReceivedBytesView {
        const deadline_ns = std.math.add(
            u64,
            now_ns,
            timer_blocked_receive_backoff_ns,
        ) catch std.math.maxInt(u64);
        const timeout = earliestConnectionReceiveTimeout(
            .{ .kind = .loss_time, .deadline_ns = deadline_ns },
            caller_deadline,
        );
        const datagram = self.receiveBytesIntoConnectionStorageTimeout(
            storage,
            timeout,
        ) catch |err| switch (err) {
            error.Timeout => {
                if (callerDeadlineExpired(
                    caller_deadline,
                    self.monotonicNowNs(),
                )) return error.Timeout;
                return null;
            },
            error.ConcurrencyUnavailable => {
                if (caller_deadline != null) {
                    return error.ConcurrencyUnavailable;
                }
                return try self.receiveBytesIntoConnectionStorage(storage);
            },
            else => |other| return @errorCast(other),
        };
        return @as(?quic.runtime.ReceivedBytesView, datagram);
    }

    fn processReceivedBytesVisitingAt(
        self: *Connection,
        from: net.IpAddress,
        bytes: []u8,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!bool {
        return self.processReceivedBytesVisitingWithDestinationIdAt(
            from,
            bytes,
            self.localDestinationConnectionIdLength(bytes),
            ecn,
            now_ns,
            self.endpoint,
            context,
            visitor,
        );
    }

    /// Receive one extra-path datagram for a visitor callback. The general
    /// receive path applies frames with the path's keys and packet numbers,
    /// answers with PATH_ACK and drains that path's packet-threshold losses;
    /// the callback only observes the result.
    fn processExtraPathDatagramVisitingAt(
        self: *Connection,
        path: *quic.path.State,
        from: net.IpAddress,
        bytes: []u8,
        destination_connection_id_len: usize,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
        received_on: ?*quic.runtime.Endpoint,
        context: anytype,
        comptime visitor: anytype,
    ) (Error ||
        error{ MultipathControlPending, PathNotValidated, PathAbandoned, InvalidPathId } ||
        callbackErrorSet(visitor))!bool {
        var packet = self.processReceivedBytesWithDestinationIdAt(
            from,
            bytes,
            destination_connection_id_len,
            ecn,
            now_ns,
            received_on,
            path,
        ) catch |err| {
            if (err == error.DuplicatePacket) return false;
            if (runtime.isDiscardedShortPacketError(err)) return false;
            return err;
        };
        defer packet.deinit(self.endpoint.allocator);
        if (!path.abandoned and frame_traits.ackEliciting(packet.frames)) {
            self.sendPathAck(path.space.path_id, 0) catch |err| switch (err) {
                error.PacingLimited,
                error.MultipathControlPending,
                error.PathNotValidated,
                error.PathAbandoned,
                => {},
                else => return err,
            };
        }
        _ = self.retransmitPathPacketThresholdLosses(
            path.space.path_id,
            max_batch_packets,
        ) catch |err| switch (err) {
            error.PacingLimited, error.CongestionLimited => {},
            else => return err,
        };
        try visitor(context, .{
            .from = packet.from,
            .packet_number = packet.packet.packet_number,
            .frames = packet.frames,
            .peer_initiated_key_update = packet.peer_initiated_key_update,
            .path_id = path.space.path_id,
        });
        return true;
    }

    fn processReceivedBytesVisitingWithDestinationIdAt(
        self: *Connection,
        from: net.IpAddress,
        bytes: []u8,
        destination_connection_id_len: usize,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
        received_on: ?*quic.runtime.Endpoint,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!bool {
        const path = self.receivePathForPacket(
            bytes,
            destination_connection_id_len,
        );
        if (path.space.path_id != 0) {
            return self.processExtraPathDatagramVisitingAt(
                path,
                from,
                bytes,
                destination_connection_id_len,
                ecn,
                now_ns,
                received_on,
                context,
                visitor,
            ) catch |err| switch (err) {
                error.MultipathControlPending,
                error.PathNotValidated,
                error.PathAbandoned,
                error.InvalidPathId,
                => false,
                else => |other| return @errorCast(other),
            };
        }
        const reset_candidate = quic.stateless_reset.tokenCandidate(bytes);
        const current = self.openCurrentShortPacketInPlaceForKeyPhase(
            self.receive_key_phase.currentKeyPhase(),
            bytes,
            destination_connection_id_len,
            self.path0.space.expected_packet_number,
            self.config.accept_zero_fixed_bit,
        ) catch |err| {
            const handled = self.handlePacketProtectionErrorAt(
                err,
                reset_candidate,
                now_ns,
            );
            if (runtime.isDiscardedShortPacketError(handled)) return false;
            return handled;
        };
        switch (current) {
            .opened => |packet| {
                // Duplicate packet numbers are ordinary QUIC network input.
                // Visitor APIs wait for new application progress, so discard
                // them before applying frame effects or invoking the caller.
                if (!try self.prevalidateReceivedPacketNumber(
                    packet.packet_number,
                )) {
                    return false;
                }
                try self.processOpenedBytesInPlaceVisitingAt(
                    from,
                    bytes,
                    ecn,
                    now_ns,
                    packet,
                    received_on,
                    context,
                    visitor,
                );
                return true;
            },
            .key_phase_mismatch => {},
        }
        var packet = self.processReceivedBytesWithDestinationIdAt(
            from,
            bytes,
            destination_connection_id_len,
            ecn,
            now_ns,
            received_on,
            path,
        ) catch |err| {
            // Raised by receive packet-number preflight before frame effects.
            if (err == error.DuplicatePacket) return false;
            if (runtime.isDiscardedShortPacketError(err)) return false;
            return err;
        };
        defer packet.deinit(self.endpoint.allocator);
        try visitor(context, .{
            .from = packet.from,
            .packet_number = packet.packet.packet_number,
            .frames = packet.frames,
            .peer_initiated_key_update = packet.peer_initiated_key_update,
            .path_id = path.space.path_id,
        });
        return true;
    }

    fn openCurrentShortPacketInPlaceForKeyPhase(
        self: *const Connection,
        current_key_phase: bool,
        bytes: []u8,
        destination_connection_id_len: usize,
        expected_packet_number: u64,
        allow_zero_fixed_bit: bool,
    ) quic.protection.Error!quic.protection.CurrentKeyOpenResult {
        if (comptime quic.protection.prepared_packet_protection_enabled) {
            if (self.prepared_keys.receive()) |prepared| {
                return quic.protection
                    .openShortPacketInPlaceForPreparedKeyPhaseWithFixedBitPolicy(
                    prepared,
                    current_key_phase,
                    bytes,
                    destination_connection_id_len,
                    expected_packet_number,
                    allow_zero_fixed_bit,
                );
            }
        }
        return quic.protection
            .openShortPacketInPlaceForKeyPhaseWithFixedBitPolicy(
            self.receive_key_phase.currentKeys(),
            current_key_phase,
            bytes,
            destination_connection_id_len,
            expected_packet_number,
            allow_zero_fixed_bit,
        );
    }

    pub fn servicePacketBatchAt(self: *Connection, now_ns: ?u64) Error!usize {
        if (self.close_info != null or self.idle_timed_out) return error.ConnectionClosed;
        if (self.takePendingReceivedDatagram()) |pending_value| {
            var pending = pending_value;
            defer pending.deinit(self.endpoint.allocator);
            var packet = (self.processReceivedBytesOrDropPeerAddressAt(
                pending.from,
                pending.bytes,
                pending.ecn,
                now_ns,
            ) catch |err| switch (err) {
                error.DuplicatePacket => return 0,
                else => |other| return other,
            }) orelse return 0;
            packet.deinit(self.endpoint.allocator);
            return 1;
        }
        var datagrams = try self.endpoint.receiveBytesBatchInto(
            try self.stateOnlyBatchReceiveStorage(),
        );
        return self.processReceivedDatagramBatchVisitingAt(
            &datagrams,
            now_ns,
            {},
            discardPacketView,
        );
    }

    fn stateOnlyBatchReceiveStorage(self: *Connection) Error![]u8 {
        const required = if (self.endpoint.groReceiveEnabled())
            quic.runtime.max_gro_receive_bytes
        else
            self.endpoint.limits.max_datagram_size;
        try self.scratch.receive_packet.ensureTotalCapacity(
            self.endpoint.allocator,
            required,
        );
        return self.scratch.receive_packet.allocatedSlice();
    }

    fn processReceivedDatagramBatchVisitingAt(
        self: *Connection,
        datagrams: *quic.runtime.ReceivedBytesBatchView,
        now_ns: ?u64,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!usize {
        if (self.shouldDiscardPeerAddressBeforeAuthentication(datagrams.from)) {
            return 0;
        }
        var completed: usize = 0;
        for (0..datagrams.segment_count) |index| {
            const bytes = datagrams.datagramAtMutable(index) orelse
                return error.InvalidPacket;
            if (isDiscardedLongHeaderPacket(bytes)) continue;
            const path = self.receivePathForPacket(
                bytes,
                self.config.local_connection_id.len,
            );
            if (path.space.path_id != 0) {
                const delivered = self.processExtraPathDatagramVisitingAt(
                    path,
                    datagrams.from,
                    bytes,
                    self.config.local_connection_id.len,
                    datagrams.ecn,
                    now_ns,
                    datagrams.received_on,
                    context,
                    visitor,
                ) catch |err| switch (err) {
                    error.MultipathControlPending,
                    error.PathNotValidated,
                    error.PathAbandoned,
                    error.InvalidPathId,
                    => false,
                    else => |other| return @errorCast(other),
                };
                if (delivered) completed += 1;
                continue;
            }
            const reset_candidate = quic.stateless_reset.tokenCandidate(bytes);
            const current = self.openCurrentShortPacketInPlaceForKeyPhase(
                self.receive_key_phase.currentKeyPhase(),
                bytes,
                self.config.local_connection_id.len,
                self.path0.space.expected_packet_number,
                self.config.accept_zero_fixed_bit,
            ) catch |err| {
                return self.handlePacketProtectionErrorAt(
                    err,
                    reset_candidate,
                    now_ns,
                );
            };
            switch (current) {
                .opened => |packet| {
                    if (!try self.prevalidateReceivedPacketNumber(
                        packet.packet_number,
                    )) continue;
                    try self.processOpenedBytesInPlaceVisitingAt(
                        datagrams.from,
                        bytes,
                        datagrams.ecn,
                        now_ns,
                        packet,
                        datagrams.received_on,
                        context,
                        visitor,
                    );
                    completed += 1;
                    continue;
                },
                .key_phase_mismatch => {},
            }

            // The current-key phase is overwhelmingly common. Keep key-update
            // fallback on the owning path because a failed in-place AEAD trial
            // intentionally destroys its output and cannot safely retry
            // current/next/previous generations against the same ciphertext.
            {
                var packet = self.processReceivedBytesAt(
                    datagrams.from,
                    bytes,
                    datagrams.ecn,
                    now_ns,
                ) catch |err| switch (err) {
                    // Raised before applying any frames in this segment.
                    error.DuplicatePacket => continue,
                    else => |other| return other,
                };
                defer packet.deinit(self.endpoint.allocator);
                try visitor(context, .{
                    .from = packet.from,
                    .packet_number = packet.packet.packet_number,
                    .frames = packet.frames,
                    .peer_initiated_key_update = packet.peer_initiated_key_update,
                    .path_id = path.space.path_id,
                });
            }
            completed += 1;
        }
        return completed;
    }

    fn processOpenedBytesInPlaceVisitingAt(
        self: *Connection,
        from: net.IpAddress,
        bytes: []u8,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
        packet: quic.protection.OpenedShortPacketView,
        received_on_value: ?*quic.runtime.Endpoint,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!void {
        const frames = try self.parseServicePacketFramesOrClose(packet.payload, now_ns);
        defer {
            self.scratch.receive_frames.clearRetainingCapacity();
            self.scratch.receive_ack_ranges.clearRetainingCapacity();
        }
        var peer_address_update = try self.preparePeerAddressUpdate(
            from,
            bytes.len,
            frames,
        );
        defer peer_address_update.deinit();
        self.installPreparedPeerAddressUpdate(&peer_address_update);
        defer self.rollbackPreparedPeerAddressUpdate(&peer_address_update);
        var peer_connection_id_before: [
            quic.connection_id.max_connection_id_len
        ]u8 = undefined;
        const peer_connection_id_before_len =
            self.config.peer_connection_id.len;
        @memcpy(
            peer_connection_id_before[0..peer_connection_id_before_len],
            self.config.peer_connection_id,
        );
        const received_on = try self.validateReceiveEndpoint(
            received_on_value,
        );
        try self.applyReceivedFramesForDestinationOrClose(
            packet.packet_number,
            frames,
            now_ns,
            ecn,
            packet.destination_connection_id,
            from,
            received_on,
            packet.payload,
            &self.path0,
            true,
        );
        self.peer_key_phase_order.accept(
            .current,
            packet.packet_number,
        );
        const spin_connection_id_changed = !std.mem.eql(
            u8,
            peer_connection_id_before[0..peer_connection_id_before_len],
            self.config.peer_connection_id,
        );
        self.commitPeerAddressUpdate(&peer_address_update);
        self.commitReceiveEndpoint(received_on, frames, 0);
        if (spin_connection_id_changed) {
            self.resetSpinValueForConnectionId();
            self.rememberCurrentValidatedPeerPath();
            if (!self.config.peer.eql(&from)) {
                self.updateSpinBitAfterReceive(
                    from,
                    packet.packet_number,
                    packet.spin_bit,
                );
            }
        } else {
            self.updateSpinBitAfterReceive(
                from,
                packet.packet_number,
                packet.spin_bit,
            );
        }
        self.observePacketReceived(
            now_ns,
            packet.packet_number,
            bytes.len,
            frames,
            0,
        );
        try visitor(context, .{
            .from = from,
            .packet_number = packet.packet_number,
            .frames = frames,
        });
    }

    fn prevalidateReceivedPacketNumber(
        self: *const Connection,
        packet_number: u64,
    ) quic.packet_space.Error!bool {
        if (self.config.max_ack_ranges != 0 and
            packet_number >= self.path0.space.expected_packet_number)
        {
            return true;
        }
        return self.path0.space.received.wouldRecordFresh(packet_number);
    }

    fn parseServicePacketFramesOrClose(self: *Connection, payload: []const u8, now_ns: ?u64) Error![]quic.Frame {
        std.debug.assert(self.scratch.receive_frames.items.len == 0);
        std.debug.assert(self.scratch.receive_ack_ranges.items.len == 0);
        errdefer {
            self.scratch.receive_frames.clearRetainingCapacity();
            self.scratch.receive_ack_ranges.clearRetainingCapacity();
        }
        if (payload.len == 0) {
            try self.closeTransportAt(
                @intFromEnum(quic.TransportErrorCode.protocol_violation),
                0,
                "empty payload",
                nsToMs(now_ns),
                null,
            );
            return error.InvalidFrame;
        }

        var pos: usize = 0;
        while (pos < payload.len) {
            if (self.scratch.receive_frames.items.len >= self.config.max_frames_per_packet) return error.MissingFrame;
            const frame_type = quic.rawFrameTypeValue(payload[pos..]);
            const ack_range_start = self.scratch.receive_ack_ranges.items.len;
            self.scratch.receive_ack_ranges.items.len =
                self.scratch.receive_ack_ranges.capacity;
            const parsed = quic.parseFrameInto(
                payload[pos..],
                self.scratch.receive_ack_ranges.items[ack_range_start..],
            ) catch |err| {
                self.scratch.receive_ack_ranges.items.len = ack_range_start;
                if (err == error.OutOfMemory) return err;
                const code = quic.frameDecodeTransportErrorCode(err) orelse return err;
                try self.closeTransportAt(
                    @intFromEnum(code),
                    frame_type,
                    "frame encoding",
                    nsToMs(now_ns),
                    null,
                );
                return error.InvalidFrame;
            };
            self.scratch.receive_ack_ranges.items.len = ack_range_start +
                if (parsed.frame == .ack) parsed.frame.ack.ranges.len else 0;
            try self.scratch.receive_frames.append(
                self.endpoint.allocator,
                parsed.frame,
            );
            pos += parsed.consumed;
        }
        return self.scratch.receive_frames.items;
    }

    pub fn processReceivedBytesAt(
        self: *Connection,
        from: net.IpAddress,
        bytes: []const u8,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
    ) Error!ReceivedPacket {
        const destination_connection_id_len =
            self.localDestinationConnectionIdLength(bytes);
        return self.processReceivedBytesWithDestinationIdAt(
            from,
            bytes,
            destination_connection_id_len,
            ecn,
            now_ns,
            self.endpoint,
            self.receivePathForPacket(
                bytes,
                destination_connection_id_len,
            ),
        );
    }

    /// Receive one datagram on an RFC 10069 path.
    ///
    /// Path 0 keeps the existing receive behavior (including RFC 9000
    /// migration bookkeeping). Extra paths are registered with `addPath` and
    /// must be fed by the owner of that path's local address: they open with
    /// the path-adjusted PPN nonce, track packet numbers in the path's space,
    /// never rewrite the primary peer address, and acknowledge ack-eliciting
    /// packets with a PATH_ACK sent on the same path.
    pub fn processReceivedBytesOnPathAt(
        self: *Connection,
        path_id: u32,
        from: net.IpAddress,
        bytes: []const u8,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
    ) (Error || error{ InvalidPathId, MultipathControlPending, PathNotValidated, PathAbandoned })!ReceivedPacket {
        return self.processReceivedBytesOnPathOnEndpointAt(
            path_id,
            from,
            bytes,
            ecn,
            now_ns,
            self.endpoint,
        );
    }

    /// Receive one datagram on an RFC 10069 path from a specific local
    /// endpoint. A path bound with `setPathLocalEndpoint` must be fed through
    /// this variant so its 4-tuple stays independent of the connection's
    /// migration endpoint.
    pub fn processReceivedBytesOnPathOnEndpointAt(
        self: *Connection,
        path_id: u32,
        from: net.IpAddress,
        bytes: []const u8,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
        received_on: *quic.runtime.Endpoint,
    ) (Error || error{ InvalidPathId, MultipathControlPending, PathNotValidated, PathAbandoned })!ReceivedPacket {
        const path = self.pathState(path_id) orelse return error.InvalidPathId;
        const destination_connection_id_len =
            self.localDestinationConnectionIdLength(bytes);
        if (path_id == 0) {
            return self.processReceivedBytesWithDestinationIdAt(
                from,
                bytes,
                destination_connection_id_len,
                ecn,
                now_ns,
                received_on,
                &self.path0,
            );
        }
        const packet = try self.processReceivedBytesWithDestinationIdAt(
            from,
            bytes,
            destination_connection_id_len,
            ecn,
            now_ns,
            received_on,
            path,
        );
        // RFC 10069 §3.4.3: packets that arrive on an abandoned path while its
        // state is retained are still acknowledged, on a different open path.
        if (frame_traits.ackEliciting(packet.frames)) {
            self.sendPathAck(path_id, 0) catch |err| switch (err) {
                // A paced, control-deferred or not-yet-validated ACK is
                // retried by the peer's retransmission or the next receive
                // turn; it must not fail an authenticated packet.
                error.PacingLimited,
                error.MultipathControlPending,
                error.PathNotValidated,
                error.PathAbandoned,
                => {},
                else => return err,
            };
        }
        // Drain packet-threshold losses a PATH_ACK in this batch just marked.
        _ = self.retransmitPathPacketThresholdLosses(
            path_id,
            max_batch_packets,
        ) catch |err| switch (err) {
            error.PacingLimited, error.CongestionLimited => {},
            else => return err,
        };
        return packet;
    }

    fn processReceivedBytesWithDestinationIdAt(
        self: *Connection,
        from: net.IpAddress,
        bytes: []const u8,
        destination_connection_id_len: usize,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
        received_on_value: ?*quic.runtime.Endpoint,
        path: *quic.path.State,
    ) Error!ReceivedPacket {
        const received_on = try self.validateReceiveEndpoint(
            received_on_value,
        );
        var packet = try self.openReceivedBytesWithFrameClose(
            from,
            bytes,
            destination_connection_id_len,
            now_ns,
            path,
        );
        errdefer packet.deinit(self.endpoint.allocator);
        try self.validatePeerKeyPacketOrClose(
            packet.key_generation,
            packet.packet.key_phase,
            packet.packet.packet_number,
            now_ns,
        );
        // RFC 9000 §8.1: bytes received on an unvalidated extra path extend
        // that path's anti-amplification budget before any response frame in
        // this packet is sent (for example an automatic PATH_RESPONSE).
        if (path.space.path_id != 0 and
            self.config.local_endpoint == .server and
            !path.validated)
        {
            path.anti_amplification_received = std.math.add(
                usize,
                path.anti_amplification_received,
                bytes.len,
            ) catch std.math.maxInt(usize);
        }
        // RFC 9000 migration/NAT-rebinding bookkeeping applies to the initial
        // path. RFC 10069 extra paths are additional tuples owned by the
        // application, so they never rewrite the primary peer address.
        const initial_path = path.space.path_id == 0;
        var peer_address_update = if (initial_path)
            try self.preparePeerAddressUpdate(
                from,
                bytes.len,
                packet.frames,
            )
        else
            PeerAddressUpdate.none;
        defer peer_address_update.deinit();
        self.installPreparedPeerAddressUpdate(&peer_address_update);
        defer self.rollbackPreparedPeerAddressUpdate(&peer_address_update);
        var peer_connection_id_before: [
            quic.connection_id.max_connection_id_len
        ]u8 = undefined;
        const peer_connection_id_before_len =
            self.config.peer_connection_id.len;
        @memcpy(
            peer_connection_id_before[0..peer_connection_id_before_len],
            self.config.peer_connection_id,
        );
        try self.applyReceivedFramesForDestinationOrClose(
            packet.packet.packet_number,
            packet.frames,
            now_ns,
            ecn,
            packet.packet.destination_connection_id,
            from,
            received_on,
            packet.packet.payload,
            path,
            false,
        );
        const spin_connection_id_changed = !std.mem.eql(
            u8,
            peer_connection_id_before[0..peer_connection_id_before_len],
            self.config.peer_connection_id,
        );
        self.acceptPeerKeyPacket(
            packet.key_generation,
            packet.packet.key_phase,
            packet.packet.packet_number,
            now_ns,
        );
        self.commitPeerAddressUpdate(&peer_address_update);
        self.commitReceiveEndpoint(
            received_on,
            packet.frames,
            path.space.path_id,
        );
        if (!initial_path) {
            self.observePacketReceived(
                now_ns,
                packet.packet.packet_number,
                bytes.len,
                packet.frames,
                path.space.path_id,
            );
            return packet;
        }
        if (spin_connection_id_changed) {
            self.resetSpinValueForConnectionId();
            self.rememberCurrentValidatedPeerPath();
            if (!self.config.peer.eql(&from)) {
                self.updateSpinBitAfterReceive(
                    from,
                    packet.packet.packet_number,
                    packet.packet.spin_bit,
                );
            }
        } else {
            self.updateSpinBitAfterReceive(
                from,
                packet.packet.packet_number,
                packet.packet.spin_bit,
            );
        }
        self.observePacketReceived(
            now_ns,
            packet.packet.packet_number,
            bytes.len,
            packet.frames,
            path.space.path_id,
        );
        return packet;
    }

    pub fn processReceivedBytesOrDropPeerAddressAt(
        self: *Connection,
        from: net.IpAddress,
        bytes: []const u8,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
    ) Error!?ReceivedPacket {
        return self.processReceivedBytesOrDropPeerAddressOnEndpointAt(
            from,
            bytes,
            ecn,
            now_ns,
            self.endpoint,
        );
    }

    fn processReceivedBytesOrDropPeerAddressOnEndpointAt(
        self: *Connection,
        from: net.IpAddress,
        bytes: []const u8,
        ecn: quic.packet_space.EcnCodepoint,
        now_ns: ?u64,
        received_on: ?*quic.runtime.Endpoint,
    ) Error!?ReceivedPacket {
        if (self.shouldDiscardPeerAddressBeforeAuthentication(from)) return null;
        return try self.processReceivedBytesWithDestinationIdAt(
            from,
            bytes,
            self.localDestinationConnectionIdLength(bytes),
            ecn,
            now_ns,
            received_on,
            &self.path0,
        );
    }

    fn acceptPeerKeyUpdate(
        self: *Connection,
        peer_key_phase: bool,
        packet_number: u64,
        now_ns: ?u64,
    ) void {
        const peer_initiated =
            self.send_key_phase.currentKeyPhase() != peer_key_phase;
        if (!self.receive_key_phase.updateAfterReceiving(peer_key_phase)) return;
        self.peer_key_phase_order.accept(.next, packet_number);
        self.prepared_keys.replaceReceive(self.receive_key_phase.currentKeys());
        self.peer_key_phase_order.setUnacknowledgedUpdate(packet_number);
        if (self.config.qlog_observer) |observer| {
            observer.keyUpdated(
                self.qlogEventTime(now_ns orelse self.monotonicNowNs()),
                "remote_update",
                peerOneRttKeyType(self.config.local_endpoint),
                self.receive_key_phase.keyUpdateCount(),
            );
        }
        // RFC 9001 §6.2 requires sending keys to reach the corresponding phase
        // before acknowledging a peer's updated-key packet.
        if (peer_initiated) {
            self.advanceSendKeyPhase(self.path0.space.next_packet_number, now_ns);
        }
    }

    fn acceptPeerKeyPacket(
        self: *Connection,
        generation: quic.protection.OpenedKeyGeneration,
        peer_key_phase: bool,
        packet_number: u64,
        now_ns: ?u64,
    ) void {
        if (generation == .next) {
            self.acceptPeerKeyUpdate(
                peer_key_phase,
                packet_number,
                now_ns,
            );
            return;
        }
        self.peer_key_phase_order.accept(generation, packet_number);
    }

    fn validatePeerKeyPacketOrClose(
        self: *Connection,
        generation: quic.protection.OpenedKeyGeneration,
        peer_key_phase: bool,
        packet_number: u64,
        now_ns: ?u64,
    ) Error!void {
        self.validatePeerKeyPacket(
            generation,
            peer_key_phase,
            packet_number,
        ) catch |err| {
            try self.closeTransportAt(
                @intFromEnum(quic.TransportErrorCode.key_update_error),
                0,
                "key update",
                nsToMs(now_ns),
                null,
            );
            return err;
        };
    }

    fn validatePeerKeyPacket(
        self: Connection,
        generation: quic.protection.OpenedKeyGeneration,
        peer_key_phase: bool,
        packet_number: u64,
    ) error{KeyUpdateError}!void {
        try self.peer_key_phase_order.validate(
            generation,
            packet_number,
            self.path0.space.expected_packet_number,
        );
        if (generation != .next) return;
        const peer_initiated =
            self.send_key_phase.currentKeyPhase() != peer_key_phase;
        if (peer_initiated and
            self.peer_key_phase_order.unacknowledgedUpdate() != null)
        {
            return error.KeyUpdateError;
        }
    }

    /// Process one datagram already routed by Destination Connection ID.
    /// Returns null when role-specific peer-address policy discards it.
    pub fn receiveRoutedDatagram(self: *Connection, routed: quic.runtime.RoutedBytes) Error!?ReceivedPacket {
        return self.receiveRoutedDatagramAt(routed, self.monotonicNowNs());
    }

    pub fn receiveRoutedDatagramOrDropAfterClose(self: *Connection, routed: quic.runtime.RoutedBytes) Error!?ReceivedPacket {
        return self.receiveRoutedDatagramOrDropAfterCloseAt(routed, self.monotonicNowNs());
    }

    /// Process an active connection normally, while retaining CID ownership
    /// through closing/draining without surfacing a fatal receive error. A
    /// current-path datagram observed during closing schedules a rate-limited
    /// CONNECTION_CLOSE response; draining remains strictly silent. Clients
    /// also return null for packets from unknown server tuples, as required by
    /// RFC 9000 section 9.
    pub fn receiveRoutedDatagramOrDropAfterCloseAt(self: *Connection, routed: quic.runtime.RoutedBytes, now_ns: ?u64) Error!?ReceivedPacket {
        if (self.close_info != null or self.idle_timed_out) {
            if (now_ns) |timestamp| {
                if (self.config.peer.eql(&routed.datagram.from)) {
                    self.noteCloseDatagramAt(timestamp);
                }
            }
            return null;
        }
        return try self.receiveRoutedDatagramAt(routed, now_ns);
    }

    pub fn visitRoutedDatagramOrDropAfterCloseAt(
        self: *Connection,
        routed: quic.runtime.RoutedBytesView,
        now_ns: ?u64,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!bool {
        if (self.close_info != null or self.idle_timed_out) {
            if (now_ns) |timestamp| {
                if (self.config.peer.eql(&routed.datagram.from)) {
                    self.noteCloseDatagramAt(timestamp);
                }
            }
            return false;
        }
        return self.visitRoutedDatagramAt(
            routed,
            now_ns,
            context,
            visitor,
        );
    }

    pub const RoutedReceiveResult = union(enum) {
        packet: ReceivedPacket,
        stateless_reset: u64,
        dropped_after_close,
        dropped_peer_address,
    };

    pub fn receiveRoutedDatagramOrStatelessReset(self: *Connection, routed: quic.runtime.RoutedBytes, now_ms: ?u64, pto_ms: ?u64) Error!RoutedReceiveResult {
        if (self.close_info != null or self.idle_timed_out) return .dropped_after_close;
        if (self.shouldDiscardPeerAddressBeforeAuthentication(routed.datagram.from)) {
            return .dropped_peer_address;
        }
        if (self.processStatelessResetDatagram(routed.datagram.bytes, now_ms, pto_ms)) |sequence_number| {
            return .{ .stateless_reset = sequence_number };
        }
        return .{ .packet = (try self.receiveRoutedDatagramAt(
            routed,
            self.monotonicNowNs(),
        )).? };
    }

    pub fn receiveRoutedDatagramAt(self: *Connection, routed: quic.runtime.RoutedBytes, now_ns: ?u64) Error!?ReceivedPacket {
        return self.receiveRoutedDatagramWithEcnAt(
            routed,
            now_ns,
            routed.datagram.ecn,
        );
    }

    /// Process one caller-buffer datagram already matched to this connection.
    /// The current-key path decrypts in place and reuses retained frame
    /// storage; key updates retain the safe allocating fallback. `false` means
    /// the authenticated peer-address policy or packet-number tracker discarded
    /// the datagram.
    pub fn visitRoutedDatagramAt(
        self: *Connection,
        routed: quic.runtime.RoutedBytesView,
        now_ns: ?u64,
        context: anytype,
        comptime visitor: anytype,
    ) (Error || callbackErrorSet(visitor))!bool {
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        if (self.shouldDiscardPeerAddressBeforeAuthentication(
            routed.datagram.from,
        )) return false;
        return self.processReceivedBytesVisitingWithDestinationIdAt(
            routed.datagram.from,
            routed.datagram.bytes,
            routed.destination_connection_id.len,
            routed.datagram.ecn,
            now_ns,
            routed.datagram.received_on,
            context,
            visitor,
        );
    }

    pub fn receiveRoutedDatagramWithEcnAt(self: *Connection, routed: quic.runtime.RoutedBytes, now_ns: ?u64, ecn: quic.packet_space.EcnCodepoint) Error!?ReceivedPacket {
        if (self.close_info != null or self.idle_timed_out) return error.ConnectionClosed;
        if (self.shouldDiscardPeerAddressBeforeAuthentication(routed.datagram.from)) {
            return null;
        }
        const received_on = try self.validateReceiveEndpoint(
            routed.datagram.received_on,
        );
        const path = self.receivePathForPacket(
            routed.datagram.bytes,
            routed.destination_connection_id.len,
        );
        var packet = try self.openReceivedBytesWithFrameClose(
            routed.datagram.from,
            routed.datagram.bytes,
            routed.destination_connection_id.len,
            now_ns,
            path,
        );
        errdefer packet.deinit(self.endpoint.allocator);
        try self.validatePeerKeyPacketOrClose(
            packet.key_generation,
            packet.packet.key_phase,
            packet.packet.packet_number,
            now_ns,
        );
        var peer_address_update = try self.preparePeerAddressUpdate(
            routed.datagram.from,
            routed.datagram.bytes.len,
            packet.frames,
        );
        defer peer_address_update.deinit();
        self.installPreparedPeerAddressUpdate(&peer_address_update);
        defer self.rollbackPreparedPeerAddressUpdate(&peer_address_update);
        var peer_connection_id_before: [
            quic.connection_id.max_connection_id_len
        ]u8 = undefined;
        const peer_connection_id_before_len =
            self.config.peer_connection_id.len;
        @memcpy(
            peer_connection_id_before[0..peer_connection_id_before_len],
            self.config.peer_connection_id,
        );
        try self.applyReceivedFramesForDestinationOrClose(
            packet.packet.packet_number,
            packet.frames,
            now_ns,
            ecn,
            packet.packet.destination_connection_id,
            routed.datagram.from,
            received_on,
            packet.packet.payload,
            path,
            false,
        );
        const spin_connection_id_changed = !std.mem.eql(
            u8,
            peer_connection_id_before[0..peer_connection_id_before_len],
            self.config.peer_connection_id,
        );
        self.acceptPeerKeyPacket(
            packet.key_generation,
            packet.packet.key_phase,
            packet.packet.packet_number,
            now_ns,
        );
        self.commitPeerAddressUpdate(&peer_address_update);
        self.commitReceiveEndpoint(
            received_on,
            packet.frames,
            path.space.path_id,
        );
        if (spin_connection_id_changed) {
            self.resetSpinValueForConnectionId();
            self.rememberCurrentValidatedPeerPath();
            if (!self.config.peer.eql(&routed.datagram.from)) {
                self.updateSpinBitAfterReceive(
                    routed.datagram.from,
                    packet.packet.packet_number,
                    packet.packet.spin_bit,
                );
            }
        } else {
            self.updateSpinBitAfterReceive(
                routed.datagram.from,
                packet.packet.packet_number,
                packet.packet.spin_bit,
            );
        }
        self.observePacketReceived(
            now_ns,
            packet.packet.packet_number,
            routed.datagram.bytes.len,
            packet.frames,
            path.space.path_id,
        );
        return packet;
    }

    fn openReceivedBytesWithFrameClose(
        self: *Connection,
        from: net.IpAddress,
        bytes: []const u8,
        destination_connection_id_len: usize,
        now_ns: ?u64,
        path: *const quic.path.State,
    ) Error!ReceivedPacket {
        var decoded = quic.protection.openShortPacketWithKeyUpdateAndFixedBitPolicy(
            self.endpoint.allocator,
            quic.protection.keyUpdateKeysWithPathIv(
                self.receive_key_phase.keyUpdateKeys(),
                path.space.path_id,
            ),
            bytes,
            destination_connection_id_len,
            path.space.expected_packet_number,
            self.config.accept_zero_fixed_bit,
        ) catch |err| return self.handlePacketProtectionErrorAt(
            err,
            quic.stateless_reset.tokenCandidate(bytes),
            now_ns,
        );
        errdefer decoded.deinit(self.endpoint.allocator);

        if (try quic.classifyFramePayloadCloseError(self.endpoint.allocator, decoded.packet.payload, .one_rtt)) |close| {
            try self.closeTransportAt(@intFromEnum(close.code), close.frame_type, close.reason_phrase, nsToMs(now_ns), null);
            return error.InvalidFrame;
        }

        const frames = try parsePacketFramesForType(self.endpoint, decoded.packet.payload, self.config.max_frames_per_packet, .one_rtt);
        errdefer {
            quic.deinitOwnedFrameSlice(frames, self.endpoint.allocator);
            self.endpoint.allocator.free(frames);
        }
        return .{
            .from = from,
            .packet = decoded.packet,
            .frames = frames,
            .key_generation = decoded.key_generation,
            .peer_initiated_key_update = decoded.peer_initiated_key_update,
        };
    }

    fn preparePeerAddressUpdate(
        self: *Connection,
        from: net.IpAddress,
        datagram_len: usize,
        frames: []const quic.Frame,
    ) Error!PeerAddressUpdate {
        if (self.config.peer.eql(&from)) {
            return if (self.peer_address_validated)
                .none
            else
                .{ .same_unvalidated = datagram_len };
        }
        // The client-side address filter permits the retained validated server
        // tuple while a replacement is being probed. Receiving a delayed or
        // fallback packet there must not reinterpret the server as migrating.
        if (self.config.local_endpoint == .client) {
            std.debug.assert(self.peer_preferred_address_migration_active);
            std.debug.assert(self.last_validated_peer_path.peer.eql(&from));
            return .none;
        }
        if (!hasNonProbingFrame(frames)) return .{
            .probing_candidate = .{
                .from = from,
                .datagram_len = datagram_len,
                .budget_index = if (self.config.local_endpoint == .server)
                    try self.prepareCandidatePathBudget(from)
                else
                    0,
            },
        };
        const previous = self.config.peer;
        if (peerAddressSameIp(previous, from)) {
            return .{ .nat_rebinding = from };
        }

        var path_validation = try self.path_validation.clone(
            self.endpoint.allocator,
        );
        errdefer path_validation.deinit();

        var challenge: [8]u8 = undefined;
        try secure_random.fill(self.endpoint.io, &challenge);
        var attempts: usize = 0;
        while (!try path_validation.queueChallengeForPath(
            challenge,
            nextPathEpoch(self.pmtu_path_epoch),
        )) {
            attempts += 1;
            if (attempts == quic.connection_id.max_pool_size) {
                return error.PathValidationLimit;
            }
            try secure_random.fill(self.endpoint.io, &challenge);
        }
        return .{ .new_path = .{
            .from = from,
            .datagram_len = datagram_len,
            .path_validation = path_validation,
        } };
    }

    /// Install the fallibly prepared path-validation clone before applying
    /// authenticated frames. A new-path packet can itself carry
    /// PATH_CHALLENGE or PATH_RESPONSE; applying those frames to the old state
    /// and replacing it afterward would silently discard their effects.
    fn installPreparedPeerAddressUpdate(
        self: *Connection,
        update: *PeerAddressUpdate,
    ) void {
        switch (update.*) {
            .new_path => |*new_path| std.mem.swap(
                quic.path_validation.State,
                &self.path_validation,
                &new_path.path_validation,
            ),
            else => {},
        }
    }

    /// Restore the original path-validation state when frame application
    /// fails. On success `commitPeerAddressUpdate` consumes the update first,
    /// making this deferred rollback a no-op.
    fn rollbackPreparedPeerAddressUpdate(
        self: *Connection,
        update: *PeerAddressUpdate,
    ) void {
        switch (update.*) {
            .new_path => |*new_path| std.mem.swap(
                quic.path_validation.State,
                &self.path_validation,
                &new_path.path_validation,
            ),
            else => {},
        }
    }

    fn commitPeerAddressUpdate(
        self: *Connection,
        update: *PeerAddressUpdate,
    ) void {
        switch (update.*) {
            .none => {},
            .same_unvalidated => |datagram_len| {
                self.recordPeerAddressBytesReceived(datagram_len);
            },
            .probing_candidate => |candidate| {
                self.recordCandidatePathBytesReceived(
                    candidate.budget_index,
                    candidate.from,
                    candidate.datagram_len,
                );
            },
            .nat_rebinding => |from| {
                const candidate = self.takeCandidatePathBudget(from);
                self.config.peer = from;
                // A port-only NAT rebinding remains the same network path for
                // RTT purposes while every tuple-local recovery signal starts
                // a fresh epoch.
                self.resetRecoveryForPath(true);
                if (candidate) |state| {
                    self.spin_bit_value = state.spin_bit_value;
                    self.spin_largest_received_packet_number =
                        state.spin_largest_received_packet_number;
                }
                self.setPeerAddressValidated(true);
            },
            .new_path => |*new_path| {
                // `installPreparedPeerAddressUpdate` moved the prepared clone
                // into the live connection before frame application. The
                // value retained by the update is the previous path state.
                // Discard it only after every frame has committed, preserving
                // PATH_RESPONSE work queued by a PATH_CHALLENGE that shares a
                // packet with non-probing traffic.
                self.rememberCurrentValidatedPeerPath();
                self.config.peer = new_path.from;
                self.peer_address_validated = false;
                const candidate = self.takeCandidatePathBudget(
                    new_path.from,
                );
                self.peer_address_bytes_received = if (candidate) |budget|
                    budget.bytes_received
                else
                    0;
                self.peer_address_bytes_sent = if (candidate) |budget|
                    budget.bytes_sent
                else
                    0;
                self.recordPeerAddressBytesReceived(
                    new_path.datagram_len,
                );
                self.resetRecoveryForPath(false);
                if (candidate) |state| {
                    self.spin_bit_value = state.spin_bit_value;
                    self.spin_largest_received_packet_number =
                        state.spin_largest_received_packet_number;
                }
                new_path.path_validation.deinit();
                self.path_validation.abandonPendingChallengesExceptPathEpoch(
                    self.pmtu_path_epoch,
                );
            },
        }
        update.* = .none;
    }

    pub fn applyReceivedFrames(self: *Connection, packet_number: u64, frames: []const quic.Frame, now_ns: ?u64, ecn: quic.packet_space.EcnCodepoint) Error!void {
        var triggering_frame_index: ?usize = null;
        try self.applyReceivedFramesForDestination(
            packet_number,
            frames,
            now_ns,
            ecn,
            null,
            null,
            null,
            &triggering_frame_index,
            &self.path0,
            false,
        );
    }

    fn applyReceivedFramesForDestinationOrClose(
        self: *Connection,
        packet_number: u64,
        frames: []const quic.Frame,
        now_ns: ?u64,
        ecn: quic.packet_space.EcnCodepoint,
        packet_destination_connection_id: ?[]const u8,
        path_response_peer: ?net.IpAddress,
        path_response_endpoint: ?*quic.runtime.Endpoint,
        packet_payload: ?[]const u8,
        path: *quic.path.State,
        comptime packet_number_prevalidated: bool,
    ) Error!void {
        var triggering_frame_index: ?usize = null;
        self.applyReceivedFramesForDestination(
            packet_number,
            frames,
            now_ns,
            ecn,
            packet_destination_connection_id,
            path_response_peer,
            path_response_endpoint,
            &triggering_frame_index,
            path,
            packet_number_prevalidated,
        ) catch |err| {
            const triggering_frame = if (triggering_frame_index) |index|
                frames[index]
            else
                null;
            const raw_frame_type = if (triggering_frame_index) |index|
                if (packet_payload) |payload|
                    rawFrameTypeAtIndex(self.endpoint.allocator, payload, index)
                else
                    null
            else
                null;
            if (self.classifySemanticCloseError(
                triggering_frame,
                raw_frame_type,
                err,
            )) |close| {
                try self.closeTransportAt(@intFromEnum(close.code), close.frame_type, close.reason_phrase, nsToMs(now_ns), null);
            }
            return err;
        };
    }

    fn applyReceivedFramesForDestination(
        self: *Connection,
        packet_number: u64,
        frames: []const quic.Frame,
        now_ns: ?u64,
        ecn: quic.packet_space.EcnCodepoint,
        packet_destination_connection_id: ?[]const u8,
        path_response_peer: ?net.IpAddress,
        path_response_endpoint: ?*quic.runtime.Endpoint,
        triggering_frame_index: *?usize,
        path: *quic.path.State,
        comptime packet_number_prevalidated: bool,
    ) Error!void {
        if (!packet_number_prevalidated and
            !try path.space.received.wouldRecordFresh(packet_number))
        {
            return error.DuplicatePacket;
        }
        const validated_ack = try self.validateReceivedFramePreconditions(
            frames,
            packet_destination_connection_id,
            triggering_frame_index,
            path,
        );
        if (packet_number_prevalidated) {
            if (!try path.space.received.recordPrevalidatedWithEcn(
                packet_number,
                ecn,
            )) return error.DuplicatePacket;
        } else if (!try path.space.received.recordWithEcn(packet_number, ecn)) {
            return error.DuplicatePacket;
        }
        if (packet_number >= path.space.expected_packet_number) {
            path.space.expected_packet_number = packet_number + 1;
        }
        const path_challenge_count = countPathChallenges(frames);
        const path_response_capacity = self.config.max_pending_path_responses -|
            self.path_validation.pendingResponseCount();
        const path_response_reserve = @min(
            path_challenge_count,
            path_response_capacity,
        );
        if (path_response_reserve != 0) {
            if (self.path_response_target_head != 0 and
                self.path_response_targets.items.len + path_response_reserve >
                    self.path_response_targets.capacity)
            {
                self.compactPathResponseTargets();
            }
            try self.path_response_targets.ensureUnusedCapacity(
                self.endpoint.allocator,
                path_response_reserve,
            );
        }
        var current_path_validated = false;
        for (frames, 0..) |frame, frame_index| {
            triggering_frame_index.* = frame_index;
            switch (frame) {
                .ack => {
                    var loss_time_refreshed = false;
                    defer if (!loss_time_refreshed) {
                        // Calls without an explicit receive timestamp and
                        // exceptional exits cannot publish the next loss time
                        // from the detection pass below. Recompute only on
                        // those uncommon paths.
                        self.refreshLossTimeDeadline();
                    };
                    const pto_anchor_before =
                        self.path0.space.sent.latestAckElicitingInFlightSentTimeForPathEpoch(
                            self.pmtu_path_epoch,
                        );
                    const pto_base_before = self.basePtoNanos();
                    // Sample utilization before ACK accounting removes bytes
                    // from flight. Otherwise every ACK would make the sender
                    // look less utilized than it was while transmitting.
                    const congestion_window_utilized =
                        self.path0.congestion.isCongestionWindowUtilized();
                    const handshake_done_group =
                        self.handshake_status.recoveryGroupId();
                    const plain_ack_current_path_failure =
                        self.precheckPlainAckCurrentPathFailure(frame.ack);
                    const rtt_sample = if (now_ns) |now|
                        try self.ackRttSample(frame.ack, now)
                    else
                        null;
                    const acked = self.path0.space.sent.applyAckDetailedForProbeValidated(
                        frame.ack,
                        self.path0.pmtud.active_probe_packet_number,
                        self.path0.pmtud.active_probe_epoch,
                        self.path0.pmtud.ackedMtu(),
                        self.pmtu_path_epoch,
                        validated_ack,
                    ) catch |err| switch (err) {
                        error.InvalidAckFrame => try self.applyAckWithEcnFailure(
                            frame.ack,
                            validated_ack,
                        ),
                        else => return err,
                    };
                    const ack_frequency_updated =
                        self.ackFrequencyRequestAcknowledged(frame.ack);
                    if (rtt_sample) |sample| self.applyRttSample(sample);
                    self.handshake_status.onOneRttAcknowledged(
                        switch (self.config.local_endpoint) {
                            .client => .client,
                            .server => .server,
                        },
                        self.lowest_one_rtt_packet_number,
                        frame.ack.largest_acknowledged,
                    );
                    if (acked.current_path_ack_eliciting_packets > 0) {
                        self.path0.pto_count = 0;
                    }
                    if (acked.active_pmtu_probe_packet_number) |probe_packet_number| {
                        self.path0.pmtud.onProbeAckedWithIdentity(
                            probe_packet_number,
                            acked.active_pmtu_probe_epoch,
                            acked.active_pmtu_probe_size.?,
                            self.config.max_datagram_size,
                            now_ns,
                        );
                        self.applyCurrentPmtuToPath();
                    }
                    const consumed_retired_path_baseline =
                        self.ecn_path_baseline_pending and
                        acked.ecn_counts_updated;
                    if (consumed_retired_path_baseline) {
                        self.ecn_path_baseline_pending = false;
                    }
                    if (frame.ack.ecn_counts != null and
                        (acked.current_path_ect0_packets != 0 or
                            acked.current_path_ect1_packets != 0) and
                        !consumed_retired_path_baseline)
                    {
                        self.path0.ecn_path.onValidatedAck();
                    } else if (plain_ack_current_path_failure) {
                        self.path0.ecn_path.onValidationFailure();
                    }
                    if (frame.ack.ecn_counts == null and
                        (acked.ect0_packets != 0 or
                            acked.ect1_packets != 0))
                    {
                        // A future cumulative ACK_ECN can include these marks
                        // even though this ACK supplied no usable baseline.
                        // Consume the next valid counter update before using
                        // its delta to validate the active path.
                        self.ecn_path_baseline_pending = true;
                    }
                    if (!self.ecn_path_baseline_pending and
                        self.path0.space.sent.hasAcknowledgedEctBeyondEcnWatermark())
                    {
                        self.ecn_path_baseline_pending = true;
                    }
                    self.reportAckedPmtuEvidence(acked);
                    if (acked.ecn_ce_delta > 0 and
                        !consumed_retired_path_baseline and
                        (acked.current_path_ect0_packets != 0 or
                            acked.current_path_ect1_packets != 0) and
                        acked.current_path_ect0_packets == acked.ect0_packets and
                        acked.current_path_ect1_packets == acked.ect1_packets)
                    {
                        self.path0.congestion.onExplicitCongestion(now_ns);
                    }
                    self.path0.congestion.onAckedWithContextAndUtilization(
                        acked.current_path_bytes,
                        acked.current_path_largest_sent_time_ns,
                        now_ns,
                        self.path0.rtt_stats.smoothedOrInitial(),
                        congestion_window_utilized,
                    );
                    self.path0.congestion.endAck();
                    if (acked.largest_acknowledged_sent) |acknowledged| {
                        self.path0.space.received.pruneAckedRanges(acknowledged);
                    }
                    const lost = self.path0.space.sent.detectPacketThresholdLossForProbeAndPathEpoch(
                        frame.ack.largest_acknowledged,
                        quic.packet_space.default_packet_threshold,
                        self.path0.pmtud.active_probe_packet_number,
                        self.path0.pmtud.active_probe_epoch,
                        self.pmtu_path_epoch,
                    );
                    if (lost.bytes > 0 or lost.probe_bytes > 0) {
                        const loss_generation = self.path0.space.sent.currentLossGeneration();
                        self.recordPacketsLost(lost.packets);
                        self.observeLostPackets(now_ns, "packet_threshold");
                        self.path0.congestion.onLostAt(
                            lost.current_path_bytes,
                            lost.current_path_largest_nonprobe_sent_time_ns,
                            now_ns,
                        );
                        self.path0.congestion.discard(
                            lost.current_path_probe_bytes,
                        );
                        if (lost.active_pmtu_probe_packet_number) |probe_packet_number| {
                            self.path0.pmtud.onProbeLostWithIdentity(
                                probe_packet_number,
                                lost.active_pmtu_probe_epoch,
                                lost.active_pmtu_probe_size.?,
                                self.config.max_datagram_size,
                                now_ns,
                            );
                        }
                        self.reportLostPmtuEvidence(loss_generation, now_ns);
                        self.applyCurrentPmtuToPath();
                        if (lost.current_path_bytes > 0) {
                            _ = self.applyPersistentCongestionIfDetected();
                        }
                    }
                    if (now_ns) |now| {
                        const timed_lost = self.path0.space.sent.detectTimeThresholdLossForProbeAndPathEpoch(
                            now,
                            self.path0.rtt_stats.lossDelay(),
                            self.path0.space.sent.largestAcknowledged(),
                            self.path0.pmtud.active_probe_packet_number,
                            self.path0.pmtud.active_probe_epoch,
                            self.pmtu_path_epoch,
                        );
                        self.loss_time_deadline_ns =
                            timed_lost.next_loss_time_ns;
                        loss_time_refreshed = true;
                        if (timed_lost.bytes > 0 or timed_lost.probe_bytes > 0) {
                            const loss_generation = self.path0.space.sent.currentLossGeneration();
                            self.recordPacketsLost(timed_lost.packets);
                            self.observeLostPackets(now_ns, "time_threshold");
                            self.path0.congestion.onLostAt(
                                timed_lost.current_path_bytes,
                                timed_lost.current_path_largest_nonprobe_sent_time_ns,
                                now,
                            );
                            self.path0.congestion.discard(
                                timed_lost.current_path_probe_bytes,
                            );
                            if (timed_lost.active_pmtu_probe_packet_number) |probe_packet_number| {
                                self.path0.pmtud.onProbeLostWithIdentity(
                                    probe_packet_number,
                                    timed_lost.active_pmtu_probe_epoch,
                                    timed_lost.active_pmtu_probe_size.?,
                                    self.config.max_datagram_size,
                                    now_ns,
                                );
                            }
                            self.reportLostPmtuEvidence(loss_generation, now_ns);
                            self.applyCurrentPmtuToPath();
                            if (timed_lost.current_path_bytes > 0) {
                                _ = self.applyPersistentCongestionIfDetected();
                            }
                        }
                    }
                    self.observeRecoveryMetrics(now_ns);
                    _ = try self.path0.recovery.applyAck(frame.ack);
                    self.reclaimRequestedLocalStreamsAfterAck();
                    if (handshake_done_group) |group_id| {
                        self.handshake_status.onRecoveryUpdated(
                            self.path0.recovery.containsGroupId(group_id),
                        );
                    }
                    if (self.pending_key_update_ack_threshold) |threshold| {
                        if (self.hasAcknowledgedPacketAtOrAbove(threshold)) {
                            self.pending_key_update_ack_threshold = null;
                        }
                    }
                    if ((acked.current_path_ack_eliciting_packets != 0 and
                        (self.path0.space.sent.latestAckElicitingInFlightSentTimeForPathEpoch(
                            self.pmtu_path_epoch,
                        ) != null or
                            self.path0.recovery.pendingCount() != 0)) or
                        self.path0.space.sent.latestAckElicitingInFlightSentTimeForPathEpoch(
                            self.pmtu_path_epoch,
                        ) !=
                            pto_anchor_before or
                        self.basePtoNanos() != pto_base_before or
                        ack_frequency_updated)
                    {
                        self.pto_jitter_state.rearm();
                    }
                },
                .path_ack => |path_ack| try self.applyPathAck(path_ack, now_ns),
                .path_status_backup => |status| self.receivePathStatus(
                    status.path_id,
                    status.sequence_number,
                    .backup,
                ),
                .path_status_available => |status| self.receivePathStatus(
                    status.path_id,
                    status.sequence_number,
                    .available,
                ),
                .path_new_connection_id => |new_cid| try self.receivePathNewConnectionId(new_cid),
                .path_retire_connection_id => |retire| try self.receivePathRetireConnectionId(retire),
                .path_abandon => |abandon| try self.receivePathAbandon(abandon),
                .max_path_id => |max_path_id| try self.receiveMaxPathId(max_path_id),
                .paths_blocked => |blocked| self.receivePathsBlocked(blocked),
                .path_cids_blocked => |blocked| self.receivePathCidsBlocked(blocked),
                .max_data => |max_data| self.send_flow.updateLimit(max_data.maximum_data),
                .max_stream_data => |max_stream_data| {
                    if (self.isClosedStream(max_stream_data.stream_id) or
                        self.sendStreamTerminal(max_stream_data.stream_id))
                    {
                        continue;
                    }
                    const flow = try self.sendStreamFlow(max_stream_data.stream_id);
                    flow.updateLimit(max_stream_data.maximum_stream_data);
                },
                .max_streams_bidi => |max_streams| try self.receiveMaxStreams(max_streams.maximum_streams, .bidirectional),
                .max_streams_uni => |max_streams| try self.receiveMaxStreams(max_streams.maximum_streams, .unidirectional),
                .streams_blocked_bidi => |blocked| try self.receiveStreamsBlocked(blocked.maximum_streams, .bidirectional),
                .streams_blocked_uni => |blocked| try self.receiveStreamsBlocked(blocked.maximum_streams, .unidirectional),
                .new_connection_id => |new_connection_id| {
                    var current_peer_connection_id: [quic.connection_id.max_connection_id_len]u8 =
                        undefined;
                    const current_peer_connection_id_len =
                        self.config.peer_connection_id.len;
                    @memcpy(
                        current_peer_connection_id[0..current_peer_connection_id_len],
                        self.config.peer_connection_id,
                    );
                    try self.peer_connection_ids.addWithRetirePriorTo(
                        new_connection_id.sequence_number,
                        new_connection_id.retire_prior_to,
                        new_connection_id.connection_id,
                        new_connection_id.stateless_reset_token,
                        self.config.active_connection_id_limit,
                    );
                    const selected = self.peer_connection_ids.selectForPath(
                        current_peer_connection_id[0..current_peer_connection_id_len],
                    ) orelse return error.UnknownConnectionId;
                    self.setPeerConnectionId(selected);
                    if (!std.mem.eql(
                        u8,
                        current_peer_connection_id[0..current_peer_connection_id_len],
                        self.config.peer_connection_id,
                    )) {
                        self.resetSpinValueForConnectionId();
                    }
                    self.rememberCurrentValidatedPeerPath();
                },
                .retire_connection_id => |retire| try self.local_connection_ids.retireExceptPacketDestination(retire.sequence_number, packet_destination_connection_id),
                .path_challenge => |path_challenge| {
                    if (path.abandoned) continue;
                    if (path.space.path_id != 0) {
                        // RFC 9000 §8.2.2: the response goes back on the path
                        // that carried the challenge. PATH_RESPONSE is a
                        // probing frame, so it may use an unvalidated path.
                        const response = quic.Frame{ .path_response = .{
                            .data = path_challenge.data,
                        } };
                        self.sendOnPath(
                            path.space.path_id,
                            &[_]quic.Frame{response},
                        ) catch |err| switch (err) {
                            error.PacingLimited,
                            error.MultipathControlPending,
                            error.PathNotValidated,
                            => {},
                            else => |other| return @errorCast(other),
                        };
                        continue;
                    }
                    if (try self.path_validation.receiveChallenge(path_challenge.data)) {
                        self.path_response_targets.appendAssumeCapacity(
                            .{
                                .peer = path_response_peer,
                                .endpoint = path_response_endpoint,
                            },
                        );
                        const response_now = now_ns orelse
                            self.monotonicNowNs();
                        if (self.path_response_retry_deadline_ns == null or
                            response_now < self.path_response_retry_deadline_ns.?)
                        {
                            self.path_response_retry_deadline_ns = response_now;
                        }
                    }
                },
                .path_response => |path_response| {
                    if (path.abandoned) continue;
                    if (path.space.path_id != 0) {
                        if (path.challenge) |expected| {
                            if (std.mem.eql(
                                u8,
                                &path_response.data,
                                &expected,
                            )) {
                                path.validated = true;
                                path.challenge = null;
                            }
                        }
                        continue;
                    }
                    if (self.path_validation
                        .takeResponseValidated(path_response.data)) |matched|
                    {
                        if (matched.path_epoch == self.pmtu_path_epoch) {
                            current_path_validated = true;
                        }
                    }
                },
                .reset_stream => |reset| {
                    if (self.isClosedStream(reset.stream_id)) continue;
                    try self.receiveResetStream(reset);
                },
                .reset_stream_at => |reset| {
                    if (self.isClosedStream(reset.stream_id)) continue;
                    try self.receiveResetStreamAt(reset);
                },
                .stop_sending => |stop| {
                    if (self.isClosedStream(stop.stream_id) or
                        self.sendStreamTerminal(stop.stream_id)) continue;
                    try self.receiveStopSending(stop);
                },
                .new_token => |new_token| try self.receiveNewToken(new_token),
                .handshake_done => try self.receiveHandshakeDone(),
                .datagram => |datagram| try self.receiveDatagramFrame(
                    datagram,
                    packet_number,
                ),
                .ack_frequency => |ack_frequency| try self.receiveAckFrequency(ack_frequency),
                .immediate_ack => self.receiveImmediateAck(),
                .connection_close => |close| try self.setCloseInfo(.{
                    .application = false,
                    .error_code = close.error_code,
                    .frame_type = close.frame_type,
                    .reason_phrase = close.reason_phrase,
                    .peer_close_frame_received = true,
                    .state = .draining,
                    .now_ms = nsToMs(now_ns),
                }),
                .application_close => |close| try self.setCloseInfo(.{
                    .application = true,
                    .error_code = close.error_code,
                    .reason_phrase = close.reason_phrase,
                    .peer_close_frame_received = true,
                    .state = .draining,
                    .now_ms = nsToMs(now_ns),
                }),
                .stream => |stream| {
                    if (self.isClosedStream(stream.stream_id)) continue;
                    var recv_stream = try self.recvStreamFlow(stream.stream_id);
                    if (recv_stream.first_received_at_ns == null and
                        (stream.data.len != 0 or stream.fin))
                    {
                        recv_stream.first_received_at_ns = now_ns orelse
                            self.monotonicNowNs();
                    }
                    const data_len = std.math.cast(u64, stream.data.len) orelse return error.InvalidFrameLength;
                    const stream_end = std.math.add(u64, stream.offset, data_len) catch return error.InvalidFrameLength;
                    const old_highest_received_end = recv_stream.highest_received_end;
                    try self.applyFinalSize(recv_stream, stream_end, stream.fin);
                    try recv_stream.flow.receive(stream_end);
                    _ = try recv_stream.recv_state.insertTracked(stream);

                    // RFC 9000 connection flow control counts the sum of each
                    // stream's largest received offset. A sparse frame therefore
                    // consumes its gap, while retransmissions and lower-offset
                    // gap fills consume no additional connection credit.
                    const offset_increment = receiveOffsetIncrement(
                        old_highest_received_end,
                        stream_end,
                    );
                    if (offset_increment != 0) {
                        const next_total = std.math.add(u64, self.recv_data_total, offset_increment) catch return error.FlowControlViolation;
                        try self.recv_flow.receive(next_total);
                        self.recv_data_total = next_total;
                    }
                    recv_stream.highest_received_end = @max(recv_stream.highest_received_end, stream_end);
                    if (recv_stream.stop_sending_sent != null) {
                        _ = self.consumeAbandonedReceived(recv_stream);
                    }
                },
                else => {},
            }
        }
        if (current_path_validated) {
            self.setPeerAddressValidated(true);
            // One successful challenge validates the path. Remaining probes
            // for the same selected tuple are redundant and must not retain a
            // timer or later inflate failed-path statistics. Deferring cleanup
            // until the packet is fully applied lets one packet legitimately
            // answer several outstanding challenges.
            self.path_validation.abandonAllChallenges();
        }
        triggering_frame_index.* = null;
        const credit_now_ns = now_ns orelse self.monotonicNowNs();
        self.flushPendingStopSendingResetAt(credit_now_ns) catch |err| {
            self.scheduleStopSendingResetRetry(err, credit_now_ns);
        };
        self.flushPendingStreamsBlockedResponseAt(credit_now_ns) catch |err| {
            self.scheduleStreamsBlockedResponseRetry(err, credit_now_ns);
        };
        self.flushRequestedStreamReleasesAt(credit_now_ns) catch |err| {
            // ACK and stream state above are already committed. Treat this
            // internal credit packet like an event-loop send: preserve the
            // pending release and arm an independent retry instead of making
            // the authenticated packet appear rejected to the caller.
            self.scheduleStreamReleaseRetry(err, credit_now_ns);
        };
        self.flushPendingReceiveCreditAt(credit_now_ns) catch |err| {
            self.scheduleReceiveCreditRetry(err, credit_now_ns);
        };
    }

    fn validateReceivedFramePreconditions(
        self: *Connection,
        frames: []const quic.Frame,
        packet_destination_connection_id: ?[]const u8,
        triggering_frame_index: *?usize,
        path: *quic.path.State,
    ) Error!?quic.packet_space.SentPacketTracker.ValidatedAck {
        if (frames.len == 1 and frames[0] == .ack) {
            triggering_frame_index.* = 0;
            const validated = try self.path0.space.sent.validateAckForApply(
                frames[0].ack,
                self.pmtu_path_epoch,
            );
            triggering_frame_index.* = null;
            return validated;
        }
        if (frames.len == 1 and frames[0] == .path_ack) {
            triggering_frame_index.* = 0;
            const local_max = self.receiveMultipathLimit() orelse
                return error.InvalidFrame;
            if (quic.multipathPathIdExceedsLimit(frames[0], local_max)) {
                return error.InvalidFrame;
            }
            const path_id = std.math.cast(
                u32,
                frames[0].path_ack.path_id,
            ) orelse return error.InvalidFrame;
            const target = self.pathState(path_id) orelse
                return error.InvalidFrame;
            if (target.abandoned) {
                triggering_frame_index.* = null;
                return null;
            }
            try target.space.sent.validateAckCoversSentPackets(
                frames[0].path_ack.ack,
            );
            triggering_frame_index.* = null;
            return null;
        }
        if (frames.len == 1 and frames[0] == .stream) {
            if (self.isClosedStream(frames[0].stream.stream_id)) {
                try self.validateStreamReceiveFrameId(
                    frames[0].stream.stream_id,
                );
                triggering_frame_index.* = null;
                return null;
            }
            triggering_frame_index.* = 0;
            try self.validateSingleStreamFramePrecondition(frames[0].stream);
            triggering_frame_index.* = null;
            return null;
        }
        if (frames.len == 1 and frames[0] == .datagram) {
            triggering_frame_index.* = 0;
            try self.validateDatagramFrame(frames[0].datagram);
            triggering_frame_index.* = null;
            return null;
        }
        var recv_data_total = self.recv_data_total;
        var stack_recv_streams: [16]RecvStreamPreflightEntry = undefined;
        var recv_streams: std.ArrayList(RecvStreamPreflightEntry) =
            .initBuffer(&stack_recv_streams);
        var recv_streams_allocated = false;
        var stack_stream_frames: [16]quic.StreamFrame = undefined;
        var stream_frames = quic.stream_state.RecvState.PreflightFrames.init(
            self.endpoint.allocator,
            &stack_stream_frames,
        );
        defer {
            for (recv_streams.items) |*entry| entry.deinit();
            if (recv_streams_allocated) {
                recv_streams.deinit(self.endpoint.allocator);
            }
            stream_frames.deinit();
        }
        var peer_connection_ids = self.peer_connection_ids;
        var local_connection_ids = self.local_connection_ids;
        var stack_path_challenges: [16][8]u8 = undefined;
        var stack_path_responses: [16][8]u8 = undefined;
        const path_challenge_count = countPathChallenges(frames);
        const path_response_count = countPathResponses(frames);
        const path_challenge_slots = @min(
            path_challenge_count,
            self.config.max_pending_path_responses -|
                self.path_validation.pendingResponseCount(),
        );
        const path_challenges = if (path_challenge_slots <=
            stack_path_challenges.len)
            stack_path_challenges[0..path_challenge_slots]
        else
            try self.endpoint.allocator.alloc([8]u8, path_challenge_slots);
        defer if (path_challenges.ptr != stack_path_challenges[0..].ptr) {
            self.endpoint.allocator.free(path_challenges);
        };
        const path_responses = if (path_response_count <=
            stack_path_responses.len)
            stack_path_responses[0..path_response_count]
        else
            try self.endpoint.allocator.alloc([8]u8, path_response_count);
        defer if (path_responses.ptr != stack_path_responses[0..].ptr) {
            self.endpoint.allocator.free(path_responses);
        };
        var path_validation = quic.path_validation.State.ReceivePreflight.init(
            &self.path_validation,
            path_challenges,
            path_responses,
        );

        for (frames, 0..) |frame, frame_index| {
            triggering_frame_index.* = frame_index;
            switch (frame) {
                .ack => |ack| {
                    // ACK handling mutates sent-packet, recovery, congestion, and
                    // key-update state.  Validate peer-provided ACK ranges before
                    // any earlier frame in the same packet can apply
                    // receive-side effects; mature stacks such as quicz use the
                    // same validate-before-mutate boundary for malformed
                    // multi-frame packets.
                    try self.path0.space.sent.validateAckCoversSentPackets(ack);
                },
                .path_ack => |path_ack| {
                    const local_max = self.receiveMultipathLimit() orelse
                        return error.InvalidFrame;
                    if (quic.multipathPathIdExceedsLimit(frame, local_max)) {
                        return error.InvalidFrame;
                    }
                    const path_id = std.math.cast(u32, path_ack.path_id) orelse
                        return error.InvalidFrame;
                    const target = self.pathState(path_id) orelse
                        return error.InvalidFrame;
                    if (target.abandoned) continue;
                    try target.space.sent.validateAckCoversSentPackets(
                        path_ack.ack,
                    );
                },
                .stream => |stream| {
                    if (self.isClosedStream(stream.stream_id)) {
                        try self.validateStreamReceiveFrameId(stream.stream_id);
                    } else {
                        try self.validateStreamFramePrecondition(stream, &recv_streams, &recv_streams_allocated, &stream_frames, &recv_data_total);
                    }
                },
                .reset_stream => |reset| {
                    if (self.isClosedStream(reset.stream_id)) {
                        try self.validateStreamReceiveFrameId(reset.stream_id);
                    } else {
                        try self.validateResetStreamPrecondition(reset, &recv_streams, &recv_streams_allocated, &stream_frames, &recv_data_total);
                    }
                },
                .reset_stream_at => |reset| {
                    if (!self.config.reliable_reset.local) return error.InvalidFrame;
                    if (self.isClosedStream(reset.stream_id)) {
                        try self.validateStreamReceiveFrameId(reset.stream_id);
                    } else {
                        try self.validateResetStreamAtPrecondition(
                            reset,
                            &recv_streams,
                            &recv_streams_allocated,
                            &stream_frames,
                            &recv_data_total,
                        );
                    }
                },
                .stream_data_blocked => |blocked| try self.validateStreamReceiveFrameId(blocked.stream_id),
                .max_stream_data => |max_stream_data| try self.validateStreamSendControlId(max_stream_data.stream_id),
                .stop_sending => |stop| try self.validateStreamSendControlId(stop.stream_id),
                .new_connection_id => |new_connection_id| {
                    // CID frames mutate fixed-size pools and can fail because of
                    // duplicate CIDs/tokens, active_connection_id_limit, or
                    // retire-prior-to queue pressure. Apply them to shadow pools
                    // first so an invalid CID frame later in the packet cannot
                    // leave earlier STREAM/ACK effects committed.
                    try peer_connection_ids.addWithRetirePriorTo(
                        new_connection_id.sequence_number,
                        new_connection_id.retire_prior_to,
                        new_connection_id.connection_id,
                        new_connection_id.stateless_reset_token,
                        self.config.active_connection_id_limit,
                    );
                },
                .retire_connection_id => |retire| try local_connection_ids.retireExceptPacketDestination(retire.sequence_number, packet_destination_connection_id),
                .path_challenge => |path_challenge| {
                    if (path.space.path_id == 0) {
                        try path_validation.receiveChallenge(path_challenge.data);
                    }
                },
                .path_response => |path_response| {
                    if (path.space.path_id == 0) {
                        try path_validation.recordResponse(path_response.data);
                    }
                },
                .new_token => |new_token| {
                    if (self.config.local_endpoint == .server) return error.InvalidFrame;
                    if (new_token.token.len == 0) return error.InvalidFrame;
                },
                .handshake_done => {
                    if (self.config.local_endpoint == .server) return error.InvalidFrame;
                },
                .datagram => |datagram| try self.validateDatagramFrame(datagram),
                .ack_frequency => |ack_frequency| try self.validateAckFrequencyForReceive(ack_frequency),
                .immediate_ack => if (!self.ackFrequencyReceiveEnabled()) return error.AckFrequencyDisabled,
                // RFC 10069 §3: PATH_* frames are a protocol violation unless
                // this endpoint advertised initial_max_path_id, and every
                // path identifier must stay within the advertised limit.
                // Per-path state arrives with the milestone-2 packet number
                // spaces.
                .path_abandon,
                .path_status_backup,
                .path_status_available,
                .paths_blocked,
                => {
                    const local_max = self.receiveMultipathLimit() orelse
                        return error.InvalidFrame;
                    if (quic.multipathPathIdExceedsLimit(frame, local_max)) {
                        return error.InvalidFrame;
                    }
                },
                .max_path_id => |max_path_id| {
                    const local_max = self.receiveMultipathLimit() orelse
                        return error.InvalidFrame;
                    if (quic.multipathPathIdExceedsLimit(frame, local_max)) {
                        return error.InvalidFrame;
                    }
                    // RFC 10069 §4.6: a ceiling below the peer's advertised
                    // initial_max_path_id is invalid, not merely stale.
                    const peer_initial =
                        self.config.peer_initial_max_path_id.?;
                    if (max_path_id.maximum_path_id < peer_initial) {
                        return error.InvalidFrame;
                    }
                },
                .path_cids_blocked => |blocked| {
                    const local_max = self.receiveMultipathLimit() orelse
                        return error.InvalidFrame;
                    if (quic.multipathPathIdExceedsLimit(frame, local_max)) {
                        return error.InvalidFrame;
                    }
                    // RFC 10069 §4.7: the next expected sequence cannot be
                    // beyond the next sequence this endpoint will issue.
                    if (blocked.next_sequence_number >
                        self.local_connection_ids.next_sequence_number)
                    {
                        return error.InvalidFrame;
                    }
                },
                .path_new_connection_id => |new_cid| {
                    const local_max = self.receiveMultipathLimit() orelse
                        return error.InvalidFrame;
                    if (quic.multipathPathIdExceedsLimit(frame, local_max)) {
                        return error.InvalidFrame;
                    }
                    if (new_cid.connection_id.len == 0 or
                        new_cid.connection_id.len > quic.connection_id.max_connection_id_len)
                    {
                        return error.InvalidFrame;
                    }
                    if (new_cid.retire_prior_to > new_cid.sequence_number) {
                        return error.InvalidFrame;
                    }
                    if (std.mem.eql(
                        u8,
                        new_cid.connection_id,
                        self.config.peer_connection_id,
                    )) return error.DuplicateConnectionId;
                    for (self.extra_paths.items) |*other_path| {
                        const existing = other_path.peerConnectionId();
                        if (existing.len != 0 and
                            std.mem.eql(u8, existing, new_cid.connection_id))
                        {
                            return error.DuplicateConnectionId;
                        }
                    }
                },
                .path_retire_connection_id => |retire| {
                    const local_max = self.receiveMultipathLimit() orelse
                        return error.InvalidFrame;
                    if (quic.multipathPathIdExceedsLimit(frame, local_max)) {
                        return error.InvalidFrame;
                    }
                    const id = std.math.cast(u32, retire.path_id) orelse
                        return error.InvalidFrame;
                    if (self.local_connection_ids.pathIdForSequence(
                        retire.sequence_number,
                    )) |bound| {
                        if (bound != id) return error.InvalidFrame;
                    } else if (retire.sequence_number >=
                        self.local_connection_ids.next_sequence_number)
                    {
                        return error.UnknownConnectionId;
                    }
                },
                else => {},
            }
        }
        try path_validation.prepare();
        triggering_frame_index.* = null;
        return null;
    }

    /// Preserve packet-level validate-before-mutate semantics for the common
    /// one-STREAM packet without constructing the general multi-frame shadow
    /// state for connection IDs and path validation.
    fn validateSingleStreamFramePrecondition(
        self: *Connection,
        stream: quic.StreamFrame,
    ) Error!void {
        try self.validateStreamReceiveFrameId(stream.stream_id);

        var stack_stream_frames: [1]quic.StreamFrame = undefined;
        var stream_frames = quic.stream_state.RecvState.PreflightFrames.init(
            self.endpoint.allocator,
            &stack_stream_frames,
        );
        defer stream_frames.deinit();

        var recv_stream: RecvStreamPreflightEntry = if (self.findRecvStreamEntry(stream.stream_id)) |existing| .{
            .stream_id = stream.stream_id,
            .flow_limit = existing.flow.limit,
            .recv_state = quic.stream_state.RecvState.Preflight.init(
                &existing.recv_state,
                &stream_frames,
            ),
            .highest_received_end = existing.highest_received_end,
            .final_size = existing.final_size,
        } else blk: {
            try self.validatePeerStreamCount(stream.stream_id);
            const flow_limit = self.initialReceiveStreamDataLimit(
                stream.stream_id,
            );
            const max_buffered = @max(
                flow_limit,
                self.config.max_stream_receive_window orelse
                    self.config.stream_receive_window,
            );
            break :blk .{
                .stream_id = stream.stream_id,
                .flow_limit = flow_limit,
                .recv_state = quic.stream_state.RecvState.Preflight.initEmpty(
                    self.endpoint.allocator,
                    stream.stream_id,
                    maxBufferedForLimit(max_buffered),
                    &stream_frames,
                ),
            };
        };
        defer recv_stream.deinit();

        var recv_data_total = self.recv_data_total;
        try self.validateStreamFrameAgainstPreflight(
            stream,
            &recv_stream,
            &recv_data_total,
        );
    }

    fn classifySemanticCloseError(
        self: Connection,
        triggering_frame: ?quic.Frame,
        raw_frame_type: ?u64,
        err: anyerror,
    ) ?quic.FramePayloadCloseError {
        const frame = triggering_frame orelse return null;
        return switch (err) {
            error.InvalidFrame => blk: {
                if (frame == .new_token) {
                    if (self.config.local_endpoint == .server) break :blk semanticClose(.protocol_violation, @intFromEnum(quic.FrameType.new_token), "new token");
                    if (frame.new_token.token.len == 0) break :blk semanticClose(.frame_encoding_error, @intFromEnum(quic.FrameType.new_token), "empty new token");
                }
                if (self.config.local_endpoint == .server and frame == .handshake_done) break :blk semanticClose(.protocol_violation, @intFromEnum(quic.FrameType.handshake_done), "handshake done");
                if (frame == .ack_frequency) break :blk ackFrequencyFrameClose(frame);
                if (frame == .datagram) {
                    const frame_type = if (frame.datagram.length_present)
                        quic.FrameType.datagram_len
                    else
                        quic.FrameType.datagram;
                    break :blk semanticClose(
                        .protocol_violation,
                        @intFromEnum(frame_type),
                        "datagram",
                    );
                }
                if (frame == .reset_stream_at) break :blk semanticClose(
                    .protocol_violation,
                    @intFromEnum(quic.FrameType.reset_stream_at),
                    "reset stream at not negotiated",
                );
                if (quic.multipathFrameType(frame)) |frame_type| break :blk semanticClose(
                    .protocol_violation,
                    frame_type,
                    "multipath not negotiated",
                );
                break :blk null;
            },
            error.StreamLimitExceeded => triggeringFrameClose(frame, raw_frame_type, .stream_limit_error, "stream limit"),
            error.StreamStateError => triggeringFrameClose(frame, raw_frame_type, .stream_state_error, "stream state"),
            error.FlowControlViolation => triggeringFrameClose(frame, raw_frame_type, .flow_control_error, "flow control"),
            error.FinalSizeMismatch => triggeringFrameClose(frame, raw_frame_type, .final_size_error, "final size"),
            error.ConflictingStreamData => triggeringFrameClose(frame, raw_frame_type, .protocol_violation, "stream data"),
            error.InvalidAckFrame => ackFrameClose(frame, raw_frame_type),
            error.DuplicateConnectionId => connectionIdFrameClose(frame, .protocol_violation, "connection id reuse"),
            error.DuplicateResetToken => connectionIdFrameClose(frame, .protocol_violation, "reset token reuse"),
            error.ActiveConnectionIdLimit => connectionIdFrameClose(frame, .connection_id_limit_error, "connection id limit"),
            error.InvalidConnectionId, error.UnknownConnectionId => retireConnectionIdFrameClose(frame),
            error.AckFrequencyDisabled => ackFrequencyFrameClose(frame),
            else => null,
        };
    }

    fn triggeringFrameClose(
        frame: quic.Frame,
        raw_frame_type: ?u64,
        code: quic.TransportErrorCode,
        reason: []const u8,
    ) ?quic.FramePayloadCloseError {
        const frame_type = frameTypeForSemanticClose(
            frame,
            raw_frame_type,
        ) orelse return null;
        return semanticClose(code, frame_type, reason);
    }

    fn ackFrameClose(
        frame: quic.Frame,
        raw_frame_type: ?u64,
    ) ?quic.FramePayloadCloseError {
        if (frame != .ack) return null;
        const fallback = if (frame.ack.ecn_counts == null)
            @intFromEnum(quic.FrameType.ack)
        else
            @intFromEnum(quic.FrameType.ack_ecn);
        const frame_type = if (raw_frame_type) |value|
            if (value == @intFromEnum(quic.FrameType.ack) or
                value == @intFromEnum(quic.FrameType.ack_ecn)) value else fallback
        else
            fallback;
        return semanticClose(.protocol_violation, frame_type, "ack");
    }

    fn ackFrequencyFrameClose(frame: quic.Frame) ?quic.FramePayloadCloseError {
        if (frame == .ack_frequency) return semanticClose(.protocol_violation, @intFromEnum(quic.FrameType.ack_frequency), "ack frequency");
        if (frame == .immediate_ack) return semanticClose(.protocol_violation, @intFromEnum(quic.FrameType.immediate_ack), "immediate ack");
        return null;
    }

    fn connectionIdFrameClose(frame: quic.Frame, code: quic.TransportErrorCode, reason: []const u8) ?quic.FramePayloadCloseError {
        return if (frame == .new_connection_id)
            semanticClose(code, @intFromEnum(quic.FrameType.new_connection_id), reason)
        else if (frame == .path_new_connection_id)
            semanticClose(code, @intFromEnum(quic.FrameType.path_new_connection_id), reason)
        else if (frame == .path_retire_connection_id)
            semanticClose(code, @intFromEnum(quic.FrameType.path_retire_connection_id), reason)
        else
            null;
    }

    fn retireConnectionIdFrameClose(frame: quic.Frame) ?quic.FramePayloadCloseError {
        return if (frame == .retire_connection_id)
            semanticClose(.protocol_violation, @intFromEnum(quic.FrameType.retire_connection_id), "retire connection id")
        else
            null;
    }

    fn semanticClose(code: quic.TransportErrorCode, frame_type: u64, reason: []const u8) quic.FramePayloadCloseError {
        return .{ .code = code, .frame_type = frame_type, .reason_phrase = reason };
    }

    fn frameTypeForSemanticClose(
        frame: quic.Frame,
        raw_frame_type: ?u64,
    ) ?u64 {
        return switch (frame) {
            .stream => if (raw_frame_type) |value|
                if (quic.FrameType.isStream(value)) value else @intFromEnum(quic.FrameType.stream) | 0x02
            else
                @intFromEnum(quic.FrameType.stream) | 0x02,
            .reset_stream => @intFromEnum(quic.FrameType.reset_stream),
            .reset_stream_at => @intFromEnum(quic.FrameType.reset_stream_at),
            .stream_data_blocked => @intFromEnum(quic.FrameType.stream_data_blocked),
            .max_stream_data => @intFromEnum(quic.FrameType.max_stream_data),
            .stop_sending => @intFromEnum(quic.FrameType.stop_sending),
            else => null,
        };
    }

    fn validateStreamFramePrecondition(
        self: *Connection,
        stream: quic.StreamFrame,
        recv_streams: *std.ArrayList(RecvStreamPreflightEntry),
        recv_streams_allocated: *bool,
        stream_frames: *quic.stream_state.RecvState.PreflightFrames,
        recv_data_total: *u64,
    ) Error!void {
        try self.validateStreamReceiveFrameId(stream.stream_id);
        const recv_stream = try self.preflightRecvStreamEntry(
            recv_streams,
            recv_streams_allocated,
            stream_frames,
            stream.stream_id,
        );
        _ = try self.validateStreamFrameAgainstPreflight(
            stream,
            recv_stream,
            recv_data_total,
        );
    }

    fn validateStreamFrameAgainstPreflight(
        self: *Connection,
        stream: quic.StreamFrame,
        recv_stream: *RecvStreamPreflightEntry,
        recv_data_total: *u64,
    ) Error!void {
        const data_len = std.math.cast(u64, stream.data.len) orelse return error.InvalidFrameLength;
        const stream_end = std.math.add(u64, stream.offset, data_len) catch return error.InvalidFrameLength;

        try preflightApplyFinalSize(recv_stream, stream_end, stream.fin);
        if (stream_end > recv_stream.flow_limit) return error.FlowControlViolation;
        _ = try recv_stream.recv_state.insertTracked(stream);
        try self.preflightRecvCredit(
            receiveOffsetIncrement(
                recv_stream.highest_received_end,
                stream_end,
            ),
            recv_data_total,
        );
        recv_stream.highest_received_end = @max(recv_stream.highest_received_end, stream_end);
    }

    fn validateResetStreamPrecondition(
        self: *Connection,
        reset: quic.ResetStreamFrame,
        recv_streams: *std.ArrayList(RecvStreamPreflightEntry),
        recv_streams_allocated: *bool,
        stream_frames: *quic.stream_state.RecvState.PreflightFrames,
        recv_data_total: *u64,
    ) Error!void {
        return self.validateResetPrecondition(
            reset.stream_id,
            reset.application_error_code,
            reset.final_size,
            0,
            recv_streams,
            recv_streams_allocated,
            stream_frames,
            recv_data_total,
        );
    }

    fn validateResetPrecondition(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        final_size: u64,
        reliable_size: u64,
        recv_streams: *std.ArrayList(RecvStreamPreflightEntry),
        recv_streams_allocated: *bool,
        stream_frames: *quic.stream_state.RecvState.PreflightFrames,
        recv_data_total: *u64,
    ) Error!void {
        try self.validateStreamReceiveFrameId(stream_id);
        const recv_stream = try self.preflightRecvStreamEntry(
            recv_streams,
            recv_streams_allocated,
            stream_frames,
            stream_id,
        );
        try validateResetIdentity(recv_stream.reset, .{
            .application_error_code = application_error_code,
            .final_size = final_size,
            .reliable_size = reliable_size,
        });
        try preflightApplyFinalSize(recv_stream, final_size, true);
        if (final_size > recv_stream.flow_limit) return error.FlowControlViolation;
        const received = recv_stream.recv_state.receivedByteCount();
        if (final_size < received) return error.FinalSizeMismatch;
        try self.preflightRecvCredit(
            receiveOffsetIncrement(
                recv_stream.highest_received_end,
                final_size,
            ),
            recv_data_total,
        );
        recv_stream.highest_received_end = @max(
            recv_stream.highest_received_end,
            final_size,
        );
        if (recv_stream.reset) |existing| {
            if (reliable_size > existing.reliable_size) return;
        }
        recv_stream.reset = .{
            .application_error_code = application_error_code,
            .final_size = final_size,
            .reliable_size = reliable_size,
        };
    }

    fn validateResetStreamAtPrecondition(
        self: *Connection,
        reset: quic.ResetStreamAtFrame,
        recv_streams: *std.ArrayList(RecvStreamPreflightEntry),
        recv_streams_allocated: *bool,
        stream_frames: *quic.stream_state.RecvState.PreflightFrames,
        recv_data_total: *u64,
    ) Error!void {
        if (reset.reliable_size > reset.final_size) return error.InvalidFrame;
        try self.validateResetPrecondition(
            reset.stream_id,
            reset.application_error_code,
            reset.final_size,
            reset.reliable_size,
            recv_streams,
            recv_streams_allocated,
            stream_frames,
            recv_data_total,
        );
    }

    fn preflightRecvStreamEntry(
        self: *Connection,
        recv_streams: *std.ArrayList(RecvStreamPreflightEntry),
        recv_streams_allocated: *bool,
        stream_frames: *quic.stream_state.RecvState.PreflightFrames,
        stream_id: u64,
    ) Error!*RecvStreamPreflightEntry {
        for (recv_streams.items) |*entry| {
            if (entry.stream_id == stream_id) return entry;
        }

        if (self.findRecvStreamEntry(stream_id)) |existing| {
            var recv_state = quic.stream_state.RecvState.Preflight.init(
                &existing.recv_state,
                stream_frames,
            );
            var appended = false;
            errdefer if (!appended) recv_state.deinit();
            try appendRecvStreamPreflight(recv_streams, recv_streams_allocated, self.endpoint.allocator, .{
                .stream_id = stream_id,
                .flow_limit = existing.flow.limit,
                .recv_state = recv_state,
                .highest_received_end = existing.highest_received_end,
                .final_size = existing.final_size,
                .reset = existing.reset,
            });
            appended = true;
        } else {
            try self.validatePeerStreamCount(stream_id);
            const flow_limit = self.initialReceiveStreamDataLimit(stream_id);
            const max_buffered = @max(
                flow_limit,
                self.config.max_stream_receive_window orelse
                    self.config.stream_receive_window,
            );
            try appendRecvStreamPreflight(recv_streams, recv_streams_allocated, self.endpoint.allocator, .{
                .stream_id = stream_id,
                .flow_limit = flow_limit,
                .recv_state = quic.stream_state.RecvState.Preflight.initEmpty(
                    self.endpoint.allocator,
                    stream_id,
                    maxBufferedForLimit(max_buffered),
                    stream_frames,
                ),
            });
        }
        return &recv_streams.items[recv_streams.items.len - 1];
    }

    fn preflightRecvCredit(
        self: Connection,
        offset_increment: u64,
        recv_data_total: *u64,
    ) Error!void {
        if (offset_increment == 0) return;
        const next_total = std.math.add(u64, recv_data_total.*, offset_increment) catch return error.FlowControlViolation;
        if (next_total > self.recv_flow.limit) return error.FlowControlViolation;
        recv_data_total.* = next_total;
    }

    fn appendRecvStreamPreflight(
        entries: *std.ArrayList(RecvStreamPreflightEntry),
        allocated: *bool,
        allocator: std.mem.Allocator,
        entry: RecvStreamPreflightEntry,
    ) Error!void {
        if (!allocated.*) {
            if (entries.items.len < entries.capacity) {
                entries.appendAssumeCapacity(entry);
                return;
            }
            // ArrayList.initBuffer cannot grow with an allocator because its
            // stack storage is not allocator-owned. Spill only the rare packet
            // touching more distinct streams than the common fixed capacity.
            var grown = try std.ArrayList(RecvStreamPreflightEntry)
                .initCapacity(allocator, entries.capacity * 2);
            grown.appendSliceAssumeCapacity(entries.items);
            entries.* = grown;
            allocated.* = true;
        }
        try entries.append(allocator, entry);
    }

    fn preflightApplyFinalSize(recv_stream: *RecvStreamPreflightEntry, final_size: u64, final: bool) Error!void {
        try recv_stream.recv_state.applyFinalSize(final_size, final);
        recv_stream.final_size = if (recv_stream.recv_state.final_size) |size|
            std.math.cast(u64, size) orelse return error.InvalidStreamRange
        else
            null;
    }

    fn receiveMaxStreams(self: *Connection, maximum_streams: u64, direction: StreamDirection) Error!void {
        if (maximum_streams > quic.max_stream_count) return error.InvalidFrame;
        switch (direction) {
            .bidirectional => {
                if (maximum_streams > self.peer_max_streams_bidi) {
                    self.peer_max_streams_bidi = maximum_streams;
                    self.streams_blocked_bidi_at = null;
                }
            },
            .unidirectional => {
                if (maximum_streams > self.peer_max_streams_uni) {
                    self.peer_max_streams_uni = maximum_streams;
                    self.streams_blocked_uni_at = null;
                }
            },
        }
    }

    pub fn nextSpinBit(self: Connection) bool {
        return self.config.enable_spin_bit and self.spin_bit_value;
    }

    fn nextFixedBit(self: *Connection) bool {
        return self.fixed_bit_generator.next();
    }

    pub fn resetSpinBit(self: *Connection) void {
        self.spin_bit_value = false;
        self.spin_largest_received_packet_number = null;
    }

    fn resetSpinValueForConnectionId(self: *Connection) void {
        self.spin_bit_value = false;
    }

    fn updateSpinBitAfterReceive(
        self: *Connection,
        from: net.IpAddress,
        packet_number: u64,
        peer_spin_bit: bool,
    ) void {
        if (!self.config.enable_spin_bit) return;
        if (self.config.peer.eql(&from)) {
            updateSpinState(
                self.config.local_endpoint,
                &self.spin_bit_value,
                &self.spin_largest_received_packet_number,
                packet_number,
                peer_spin_bit,
            );
            if (self.peer_address_validated and
                self.last_validated_peer_path.peer.eql(&from) and
                std.mem.eql(
                    u8,
                    self.last_validated_peer_path.connectionId(),
                    self.config.peer_connection_id,
                ))
            {
                self.last_validated_peer_path.spin_bit_value =
                    self.spin_bit_value;
                self.last_validated_peer_path
                    .spin_largest_received_packet_number =
                    self.spin_largest_received_packet_number;
            }
            return;
        }
        if (self.last_validated_peer_path.peer.eql(&from)) {
            updateSpinState(
                self.config.local_endpoint,
                &self.last_validated_peer_path.spin_bit_value,
                &self.last_validated_peer_path
                    .spin_largest_received_packet_number,
                packet_number,
                peer_spin_bit,
            );
            return;
        }
        const index = self.findCandidatePathBudget(from) orelse return;
        const candidate = &self.candidate_path_budgets[index].?;
        updateSpinState(
            self.config.local_endpoint,
            &candidate.spin_bit_value,
            &candidate.spin_largest_received_packet_number,
            packet_number,
            peer_spin_bit,
        );
    }

    fn receiveStreamsBlocked(self: *Connection, maximum_streams: u64, direction: StreamDirection) Error!void {
        if (maximum_streams > quic.max_stream_count) return error.InvalidFrame;
        const current_limit = switch (direction) {
            .bidirectional => self.recv_max_streams_bidi,
            .unidirectional => self.recv_max_streams_uni,
        };
        if (maximum_streams < current_limit) {
            switch (direction) {
                .bidirectional => self.pending_streams_blocked_bidi_response = true,
                .unidirectional => self.pending_streams_blocked_uni_response = true,
            }
        }
    }

    fn hasAcknowledgedPacketAtOrAbove(self: Connection, threshold: u64) bool {
        // `SentPacketTracker` maintains the largest acknowledged packet number
        // incrementally while applying ACK ranges.  Use that cached value for
        // the key-update ACK gate instead of rescanning the sent-packet list on
        // every ACK frame, matching the largest-acked bookkeeping used by
        // production recovery implementations.
        return self.path0.space.sent.hasAcknowledgedAtOrAbove(threshold);
    }

    fn receiveNewToken(self: *Connection, new_token: quic.NewTokenFrame) Error!void {
        if (self.config.local_endpoint == .server) return error.InvalidFrame;
        if (new_token.token.len == 0) return error.InvalidFrame;
        if (self.stored_new_tokens.items.len >= self.config.max_stored_new_tokens) return;
        const owned = try self.endpoint.allocator.dupe(u8, new_token.token);
        errdefer self.endpoint.allocator.free(owned);
        try self.stored_new_tokens.append(self.endpoint.allocator, owned);
    }

    fn receiveHandshakeDone(self: *Connection) Error!void {
        try self.handshake_status.onHandshakeDoneReceived(switch (self.config.local_endpoint) {
            .client => .client,
            .server => .server,
        });
    }

    fn noteOneRttPacketSent(
        self: *Connection,
        path: *quic.path.State,
        packet_number: u64,
        packet_len: usize,
        now_ns: u64,
        ack_eliciting: bool,
    ) void {
        self.packets_sent_count +|= 1;
        const packet_len_u64 = std.math.cast(u64, packet_len) orelse
            std.math.maxInt(u64);
        self.bytes_sent_count +|= packet_len_u64;
        path.packets_sent +|= 1;
        path.bytes_sent +|= packet_len_u64;
        if (ack_eliciting) {
            self.markAckElicitingActivity(nanosToMillisFloor(now_ns));
            // Successful transmission, rather than packet construction,
            // starts a new PTO arm epoch. This also distinguishes packets sent
            // at the same clock timestamp.
            self.pto_jitter_state.rearm();
        }
        if (self.lowest_one_rtt_packet_number == null or
            packet_number < self.lowest_one_rtt_packet_number.?)
        {
            self.lowest_one_rtt_packet_number = packet_number;
        }
    }

    pub fn receiveDatagramFrame(
        self: *Connection,
        datagram: quic.DatagramFrame,
        packet_number: u64,
    ) Error!void {
        try self.validateDatagramFrame(datagram);
        if (self.datagram_receive_target) |target| {
            if (target.consume(datagram.data)) {
                self.datagrams_received_count +|= 1;
                return;
            }
        }
        const result = try self.datagram_recv_queue.pushCopyWithinLimits(
            self.endpoint.allocator,
            datagram.data,
            packet_number,
            self.config.max_datagram_queue_items,
            self.config.max_datagram_queue_bytes,
        );
        const dropped = std.math.cast(u64, result.dropped) orelse
            std.math.maxInt(u64);
        self.datagrams_dropped_incoming_count +|= dropped;
        self.datagrams_received_count +|= 1;
    }

    pub fn validateDatagramFrame(self: Connection, datagram: quic.DatagramFrame) Error!void {
        const frame_limit = self.config.local_max_datagram_frame_size orelse return error.InvalidFrame;
        const frame_size = datagramFrameWireSize(datagram) orelse return error.InvalidFrameLength;
        if (frame_size > frame_limit) return error.InvalidFrame;
    }

    fn receiveAckFrequency(self: *Connection, ack_frequency: quic.AckFrequencyFrame) Error!void {
        try self.validateAckFrequencyForReceive(ack_frequency);
        if (ack_frequency.sequence_number < self.ack_frequency_recv_next_sequence) return;
        self.ack_frequency_recv_next_sequence = ack_frequency.sequence_number +| 1;
        self.ack_frequency_received = true;
        // The wire value is how many ack-eliciting packets may remain
        // unacknowledged. Internally we store the count that triggers an ACK.
        self.ack_eliciting_threshold = ack_frequency.ack_eliciting_threshold +| 1;
        self.requested_max_ack_delay = ack_frequency.request_max_ack_delay;
        self.ack_reordering_threshold = ack_frequency.reordering_threshold;
    }

    fn validateAckFrequencyForReceive(
        self: Connection,
        ack_frequency: quic.AckFrequencyFrame,
    ) Error!void {
        if (!self.ackFrequencyReceiveEnabled()) {
            return error.AckFrequencyDisabled;
        }
        // Obsolete frames are ignored in their entirety, including fields
        // that would be invalid in a newer request.
        if (ack_frequency.sequence_number <
            self.ack_frequency_recv_next_sequence) return;
        try validateRequestedMaxAckDelay(
            ack_frequency.request_max_ack_delay,
            self.config.local_min_ack_delay,
        );
    }

    fn ackFrequencySendEnabled(self: *const Connection) bool {
        if (!self.config.enable_ack_frequency) return false;
        if (self.config.local_min_ack_delay == null and
            self.config.peer_min_ack_delay == null) return true;
        return self.config.peer_min_ack_delay != null;
    }

    fn ackFrequencyReceiveEnabled(self: Connection) bool {
        if (!self.config.enable_ack_frequency) return false;
        if (self.config.local_min_ack_delay == null and
            self.config.peer_min_ack_delay == null) return true;
        return self.config.local_min_ack_delay != null;
    }

    fn receiveImmediateAck(self: *Connection) void {
        self.immediate_ack_requested = true;
    }

    fn receiveResetStream(self: *Connection, reset: quic.ResetStreamFrame) Error!void {
        return self.receiveReset(
            reset.stream_id,
            reset.application_error_code,
            reset.final_size,
            0,
        );
    }

    fn receiveResetStreamAt(
        self: *Connection,
        reset: quic.ResetStreamAtFrame,
    ) Error!void {
        if (!self.config.reliable_reset.local) return error.InvalidFrame;
        if (reset.reliable_size > reset.final_size) return error.InvalidFrame;
        return self.receiveReset(
            reset.stream_id,
            reset.application_error_code,
            reset.final_size,
            reset.reliable_size,
        );
    }

    fn receiveReset(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        final_size: u64,
        reliable_size: u64,
    ) Error!void {
        var recv_stream = try self.recvStreamFlow(stream_id);
        const first_reset = recv_stream.reset == null;
        try validateResetIdentity(recv_stream.reset, .{
            .application_error_code = application_error_code,
            .final_size = final_size,
            .reliable_size = reliable_size,
        });
        const old_highest_received_end = recv_stream.highest_received_end;
        try self.applyFinalSize(recv_stream, final_size, true);
        try recv_stream.flow.receive(final_size);

        const received = recv_stream.recv_state.receivedByteCount();
        if (final_size < received) return error.FinalSizeMismatch;
        const offset_increment = receiveOffsetIncrement(
            old_highest_received_end,
            final_size,
        );
        if (offset_increment != 0) {
            const next_total = std.math.add(u64, self.recv_data_total, offset_increment) catch return error.FlowControlViolation;
            try self.recv_flow.receive(next_total);
            self.recv_data_total = next_total;
        }
        recv_stream.highest_received_end = @max(recv_stream.highest_received_end, final_size);

        if (first_reset) {
            // Snapshot the contiguous prefix at the first reset. STREAM frames
            // can be reordered behind RESET_STREAM and remain useful for
            // protocol validation, but partial delivery is specifically for
            // bytes already available when the reset became observable.
            recv_stream.reset_delivery_end = if (reliable_size != 0)
                std.math.cast(usize, reliable_size) orelse
                    return error.InvalidFrameLength
            else
                recv_stream.recv_state.read_offset +
                    recv_stream.recv_state.available().len;
        } else if (reliable_size < recv_stream.reset.?.reliable_size) {
            recv_stream.reset_delivery_end = @min(
                recv_stream.reset_delivery_end.?,
                std.math.cast(usize, reliable_size) orelse
                    return error.InvalidFrameLength,
            );
        } else if (reliable_size > recv_stream.reset.?.reliable_size) {
            return;
        }
        if (first_reset and recv_stream.fin_reported) {
            // EOF is already an application-visible terminal event. Retain
            // the peer's later reset for final-size validation and diagnostics
            // without making this stream readable again after FIN.
            recv_stream.reset_reported = true;
        }
        recv_stream.reset = .{
            .application_error_code = application_error_code,
            .final_size = final_size,
            .reliable_size = reliable_size,
        };
        if (recv_stream.stop_sending_sent != null) {
            _ = self.consumeAbandonedReceived(recv_stream);
        }
    }

    fn validateResetIdentity(
        existing: ?StreamResetInfo,
        incoming: StreamResetInfo,
    ) Error!void {
        const prior = existing orelse return;
        if (prior.final_size != incoming.final_size) {
            return error.FinalSizeMismatch;
        }
        if (prior.application_error_code != incoming.application_error_code) {
            return error.StreamStateError;
        }
    }

    fn receiveStopSending(self: *Connection, stop: quic.StopSendingFrame) Error!void {
        try self.validateNextPacketNumber();
        const entry = try self.sendStreamEntry(stop.stream_id);
        if (entry.stopped != null) return;
        entry.stopped = .{ .application_error_code = stop.application_error_code };
        if (entry.reset_sent == null) {
            // RFC 9000 requires RESET_STREAM unless the send side is already
            // terminal. Record the obligation first; packet application must
            // not wait for pacing, and the aggregate timer retries it even if
            // no later packet arrives.
            self.pending_stop_sending_resets += 1;
        }
    }

    fn applyFinalSize(_: *Connection, recv_stream: *StreamRecvFlowEntry, final_size: u64, final: bool) Error!void {
        if (final and final_size < recv_stream.highest_received_end) return error.FinalSizeMismatch;
        if (recv_stream.final_size) |known| {
            if (final_size > known) return error.FinalSizeMismatch;
            if (final and final_size != known) return error.FinalSizeMismatch;
            return;
        }
        if (final) recv_stream.final_size = final_size;
    }

    fn receiveOffsetIncrement(old_highest_received_end: u64, end_offset: u64) u64 {
        return end_offset -| old_highest_received_end;
    }

    fn sendResetStream(self: *Connection, stream_id: u64, application_error_code: u64, final_size: u64) Error!void {
        try self.sendResetStreamAt(
            stream_id,
            application_error_code,
            final_size,
            null,
        );
    }

    fn sendResetStreamAt(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        final_size: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        const entry = try self.sendStreamEntry(stream_id);
        if (entry.required_reset_prefix) |prefix| {
            return self.sendResetStreamReliablyAt(stream_id, application_error_code, @max(final_size, prefix.len), prefix.len, sent_time_ns);
        }
        const info: StreamResetInfo = .{
            .application_error_code = application_error_code,
            .final_size = final_size,
        };
        const satisfies_pending_stop = entry.stopped != null and
            entry.reset_sent == null;
        if (entry.reset_sent) |existing| {
            try validateResetIdentity(existing, info);
            if (existing.reliable_size == 0) return;
        }

        const frames = [_]quic.Frame{.{ .reset_stream = .{
            .stream_id = stream_id,
            .application_error_code = application_error_code,
            .final_size = final_size,
        } }};
        if (sent_time_ns) |now_ns|
            try self.sendTrackedFramesEcnAt(&frames, .not_ect, now_ns)
        else
            try self.sendTrackedFrames(&frames);
        _ = self.path0.recovery.abandonStreamData(stream_id);
        _ = self.path0.recovery.abandonStreamResetsAbove(stream_id, 0);
        entry.reset_sent = info;
        if (satisfies_pending_stop) {
            std.debug.assert(self.pending_stop_sending_resets != 0);
            self.pending_stop_sending_resets -= 1;
        }
    }

    fn sendResetStreamReliablyAt(
        self: *Connection,
        stream_id: u64,
        application_error_code: u64,
        final_size: u64,
        reliable_size: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        if (!self.config.reliable_reset.peer or reliable_size > final_size) {
            return error.InvalidFrame;
        }
        const entry = try self.sendStreamEntry(stream_id);
        if (entry.required_reset_prefix) |prefix| {
            if (reliable_size < prefix.len) return error.InvalidFrame;
        }
        const info: StreamResetInfo = .{
            .application_error_code = application_error_code,
            .final_size = final_size,
            .reliable_size = reliable_size,
        };
        const satisfies_pending_stop = entry.stopped != null and
            entry.reset_sent == null;
        if (entry.reset_sent) |existing| {
            try validateResetIdentity(existing, info);
            if (reliable_size == existing.reliable_size) return;
            if (reliable_size > existing.reliable_size) {
                return error.InvalidFrame;
            }
        }

        var frames: [2]quic.Frame = undefined;
        var count: usize = 0;
        if (entry.required_reset_prefix) |*prefix| {
            if (!prefix.submitted and prefix.len != 0) {
                frames[count] = .{ .stream = .{ .stream_id = stream_id, .offset = 0, .data = prefix.bytes(), .fin = false } };
                count += 1;
            }
        }
        frames[count] = .{ .reset_stream_at = .{
            .stream_id = stream_id,
            .application_error_code = application_error_code,
            .final_size = final_size,
            .reliable_size = reliable_size,
        } };
        count += 1;
        if (count == 2) {
            // STREAM prefix bytes need the normal flow-credit transaction.
            try self.sendWithEcnAtImpl(frames[0..count], .not_ect, sent_time_ns, false);
        } else if (sent_time_ns) |now_ns| {
            try self.sendTrackedFramesEcnAt(frames[0..count], .not_ect, now_ns);
        } else {
            try self.sendTrackedFrames(frames[0..count]);
        }
        _ = self.path0.recovery.abandonStreamDataAfter(stream_id, reliable_size);
        _ = self.path0.recovery.abandonStreamResetsAbove(stream_id, reliable_size);
        entry.reset_sent = info;
        if (satisfies_pending_stop) {
            std.debug.assert(self.pending_stop_sending_resets != 0);
            self.pending_stop_sending_resets -= 1;
        }
    }

    /// Close packet sizing is exact for one frame. Do not route this through
    /// automatic HANDSHAKE_DONE or ACK_FREQUENCY augmentation.
    fn sendCloseFrame(self: *Connection, frame: quic.Frame) Error!void {
        if (self.idle_timed_out or self.closed() or self.draining()) return error.ConnectionClosed;
        const frames = [_]quic.Frame{frame};
        const traits = try self.validateOutboundFrames(&frames);
        try self.validateNextPacketNumber();
        try self.sendTrackedFramesEcnAtUncheckedRaw(
            &frames,
            .not_ect,
            self.monotonicNowNs(),
            traits,
            &self.path0,
            self.pmtu_path_epoch,
        );
    }

    fn noteSentStreams(self: *Connection, frames: []const quic.Frame) void {
        for (frames) |frame| {
            if (frame != .stream) continue;
            const entry = self.findSendStreamEntry(frame.stream.stream_id) orelse continue;
            const data_len = std.math.cast(u64, frame.stream.data.len) orelse continue;
            const stream_end = std.math.add(u64, frame.stream.offset, data_len) catch continue;
            entry.highest_sent_end = @max(entry.highest_sent_end, stream_end);
            if (entry.required_reset_prefix) |*prefix| prefix.noteSubmitted(frame.stream.offset, frame.stream.data);
            if (frame.stream.fin) entry.final_size = stream_end;
        }
    }

    fn recordPacketsLost(self: *Connection, packets: usize) void {
        const packets_u64 = std.math.cast(u64, packets) orelse
            std.math.maxInt(u64);
        self.packets_lost_count +|= packets_u64;
    }

    fn closeLocally(self: *Connection, close: struct {
        application: bool,
        error_code: u64,
        frame_type: u64 = 0,
        reason_phrase: []const u8,
        now_ms: ?u64 = null,
        pto_ms: ?u64 = null,
    }) Error!void {
        if (self.close_info != null or self.idle_timed_out) {
            return error.ConnectionClosed;
        }
        const timing = self.closeTiming(close.now_ms, close.pto_ms);

        // Own the diagnostic before attempting irreversible packet emission.
        // After this succeeds, every send outcome must publish the prepared
        // closing state so callers cannot continue using a connection whose
        // peer might already have observed CONNECTION_CLOSE.
        var owned = CloseInfo{
            .application = close.application,
            .error_code = close.error_code,
            .frame_type = close.frame_type,
            .reason_phrase = try self.endpoint.allocator.dupe(
                u8,
                close.reason_phrase,
            ),
            .state = .closing,
            .started_ms = timing.now_ms,
            .expires_ms = closeExpiryMillis(timing.now_ms, timing.pto_ms),
        };
        var owns_reason = true;
        errdefer if (owns_reason) owned.deinit(self.endpoint.allocator);

        const frame = try self.closeFrameForSend(owned);
        const send_error: ?Error = blk: {
            self.sendCloseFrame(frame) catch |err| break :blk err;
            break :blk null;
        };

        // Packet preparation can itself discover an exhausted AEAD limit and
        // install that more fundamental terminal state. Preserve it rather
        // than overwriting its owned reason phrase or emitting a second qlog
        // close event; the errdefer above releases this unused local request.
        if (self.close_info != null) {
            if (send_error) |err| return err;
            return error.ConnectionClosed;
        }

        self.close_info = owned;
        owns_reason = false;
        self.peer_close_frame_received = false;
        const installed = &self.close_info.?;
        self.observeConnectionClosed(
            installed.started_ms,
            installed.application,
            installed.error_code,
            installed.reason_phrase,
            installed.state,
        );
        if (send_error) |err| return err;
    }

    fn closeFrameForSend(
        self: *Connection,
        close: CloseInfo,
    ) Error!quic.Frame {
        const kind: close_packet.Kind = if (close.application)
            .{ .application = close.error_code }
        else
            .{ .transport = .{
                .error_code = close.error_code,
                .frame_type = close.frame_type,
            } };
        const reason_phrase = try close_packet.reasonPrefix(.{
            .kind = kind,
            .reason_phrase = close.reason_phrase,
            .destination_connection_id_len = self.config.peer_connection_id.len,
            .packet_number = self.path0.space.next_packet_number,
            .largest_acknowledged = self.path0.space.sent.largestAcknowledged(),
            .max_datagram_size = self.currentSendDatagramSize(),
        });
        return if (close.application)
            .{ .application_close = .{
                .error_code = close.error_code,
                .reason_phrase = reason_phrase,
            } }
        else
            .{ .connection_close = .{
                .error_code = close.error_code,
                .frame_type = close.frame_type,
                .reason_phrase = reason_phrase,
            } };
    }

    fn setCloseInfo(self: *Connection, close: struct {
        application: bool,
        error_code: u64,
        frame_type: u64 = 0,
        reason_phrase: []const u8,
        peer_close_frame_received: bool = false,
        state: CloseState,
        now_ms: ?u64 = null,
        pto_ms: ?u64 = null,
    }) Error!void {
        const timing = self.closeTiming(close.now_ms, close.pto_ms);
        if (self.close_info) |*existing| {
            // RFC 9000: receipt of CONNECTION_CLOSE moves the endpoint into
            // draining, where no further packets are sent.  A locally initiated
            // close starts in `closing`; if the peer answers with its own close,
            // do not ignore that transition merely because close_info exists.
            if (close.state == .draining and existing.state == .closing) {
                // Allocate before mutating so OOM leaves the locally initiated
                // closing state intact and retransmittable.
                const peer_reason = if (close.peer_close_frame_received)
                    try self.endpoint.allocator.dupe(u8, close.reason_phrase)
                else
                    null;
                if (peer_reason) |reason_phrase| {
                    self.endpoint.allocator.free(existing.reason_phrase);
                    existing.application = close.application;
                    existing.error_code = close.error_code;
                    existing.frame_type = close.frame_type;
                    existing.reason_phrase = reason_phrase;
                    self.peer_close_frame_received = true;
                }
                existing.state = .draining;
                existing.response_deadline_ns = null;
                existing.response_packets = 0;
                existing.started_ms = timing.now_ms;
                existing.expires_ms = closeExpiryMillis(
                    timing.now_ms,
                    timing.pto_ms,
                );
                self.observeConnectionClosed(
                    timing.now_ms,
                    close.application,
                    close.error_code,
                    close.reason_phrase,
                    close.state,
                );
            }
            return;
        }
        const expires_ms = closeExpiryMillis(timing.now_ms, timing.pto_ms);
        self.close_info = .{
            .application = close.application,
            .error_code = close.error_code,
            .frame_type = close.frame_type,
            .reason_phrase = try self.endpoint.allocator.dupe(u8, close.reason_phrase),
            .state = close.state,
            .started_ms = timing.now_ms,
            .expires_ms = expires_ms,
        };
        self.peer_close_frame_received = close.peer_close_frame_received;
        self.observeConnectionClosed(
            timing.now_ms,
            close.application,
            close.error_code,
            close.reason_phrase,
            close.state,
        );
    }

    fn closeTiming(
        self: Connection,
        now_ms: ?u64,
        pto_ms: ?u64,
    ) struct { now_ms: u64, pto_ms: u64 } {
        return .{
            .now_ms = now_ms orelse
                nanosToMillisCeil(self.monotonicNowNs()),
            // Round upward before multiplying so the millisecond deadline can
            // never expire before the three-PTO minimum. RFC 10069 §2.6 uses
            // the largest PTO among all open paths.
            .pto_ms = pto_ms orelse
                nanosToMillisCeil(self.largestPtoNanos()),
        };
    }

    fn noteCloseDatagramAt(self: *Connection, now_ns: u64) void {
        const close_info = if (self.close_info) |*value| value else return;
        if (close_info.state != .closing or
            close_info.response_deadline_ns != null)
        {
            return;
        }
        close_info.response_packets +|= 1;
        if (close_info.response_packets <
            close_info.response_packet_threshold)
        {
            return;
        }
        close_info.response_packets = 0;
        close_info.response_packet_threshold *|= 2;
        self.scheduleCloseResponseAt(now_ns);
    }

    fn scheduleCloseResponseAt(self: *Connection, now_ns: u64) void {
        const close_info = if (self.close_info) |*value| value else return;
        if (close_info.state != .closing) return;
        close_info.response_deadline_ns = std.math.add(
            u64,
            now_ns,
            self.path0.rtt_stats.smoothedOrInitial(),
        ) catch std.math.maxInt(u64);
    }

    fn enterStatelessResetDraining(self: *Connection, now_ms: ?u64, pto_ms: ?u64) Error!void {
        const timing = self.closeTiming(now_ms, pto_ms);
        if (self.close_info) |*close_info| {
            close_info.state = .draining;
            close_info.response_deadline_ns = null;
            close_info.response_packets = 0;
            close_info.started_ms = timing.now_ms;
            close_info.expires_ms = closeExpiryMillis(
                timing.now_ms,
                timing.pto_ms,
            );
            return;
        }
        try self.setCloseInfo(.{
            .application = false,
            .error_code = 0,
            .frame_type = 0,
            .reason_phrase = "stateless reset",
            .state = .draining,
            .now_ms = timing.now_ms,
            .pto_ms = timing.pto_ms,
        });
    }

    fn applyPersistentCongestionIfDetected(self: *Connection) bool {
        const period = self.persistentCongestionPeriod() orelse return false;
        self.path0.congestion.onPersistentCongestion();
        self.path0.pacer.reset();
        self.path0.rtt_stats.onPersistentCongestion();
        self.last_persistent_congestion_packet_number = period.end_packet_number;
        return true;
    }

    fn observePacketSent(
        self: *Connection,
        now_ns: u64,
        packet_number: u64,
        packet_length: usize,
        frames: []const quic.Frame,
        path_id: u32,
    ) void {
        const observer = self.config.qlog_observer orelse return;
        observer.packetSent(
            self.qlogEventTime(now_ns),
            packet_number,
            packet_length,
            frames,
            qlogAckDelayExponent(self.config.local_ack_delay_exponent),
            path_id,
        );
    }

    fn observePacketReceived(
        self: *Connection,
        now_ns: ?u64,
        packet_number: u64,
        packet_length: usize,
        frames: []const quic.Frame,
        path_id: u32,
    ) void {
        self.packets_received_count +|= 1;
        const packet_length_u64 = std.math.cast(u64, packet_length) orelse
            std.math.maxInt(u64);
        self.bytes_received_count +|= packet_length_u64;
        if (self.pathState(path_id)) |path| {
            path.packets_received +|= 1;
            path.bytes_received +|= packet_length_u64;
        }
        const event_time = now_ns orelse self.monotonicNowNs();
        self.markPeerActivity(nanosToMillisFloor(event_time));
        const observer = self.config.qlog_observer orelse return;
        observer.packetReceived(
            self.qlogEventTime(event_time),
            packet_number,
            packet_length,
            frames,
            qlogAckDelayExponent(self.config.peer_ack_delay_exponent),
            path_id,
        );
    }

    fn observeRecoveryMetrics(self: *Connection, now_ns: ?u64) void {
        const observer = self.config.qlog_observer orelse return;
        observer.metricsUpdated(
            self.qlogEventTime(now_ns orelse self.monotonicNowNs()),
            .{
                .min_rtt_ns = if (self.path0.rtt_stats.has_measurement)
                    self.path0.rtt_stats.min_rtt
                else
                    null,
                .smoothed_rtt_ns = if (self.path0.rtt_stats.has_measurement)
                    self.path0.rtt_stats.smoothed_rtt
                else
                    null,
                .latest_rtt_ns = if (self.path0.rtt_stats.has_measurement)
                    self.path0.rtt_stats.latest_rtt
                else
                    null,
                .rtt_variance_ns = if (self.path0.rtt_stats.has_measurement)
                    self.path0.rtt_stats.rtt_var
                else
                    null,
                .congestion_window = self.path0.congestion.congestion_window,
                .bytes_in_flight = self.path0.congestion.bytes_in_flight,
                .pacing_rate_bps = self.pacingRateBytesPerSecond(),
            },
        );
    }

    fn observeLostPackets(self: *Connection, now_ns: ?u64, trigger: []const u8) void {
        const observer = self.config.qlog_observer orelse return;
        const event_time = self.qlogEventTime(now_ns orelse self.monotonicNowNs());
        for (self.path0.space.sent.packets.items) |*packet| {
            if (!packet.lost or packet.loss_reported) continue;
            observer.packetLost(event_time, packet.packet_number, trigger);
            packet.loss_reported = true;
        }
    }

    fn observeKeyDiscarded(self: *Connection, now_nanos: i64, key_type: []const u8, generation: ?u64) void {
        const observer = self.config.qlog_observer orelse return;
        const now_ns = if (now_nanos <= 0)
            0
        else
            (std.math.cast(u64, now_nanos) orelse std.math.maxInt(u64));
        observer.keyDiscarded(self.qlogEventTime(now_ns), key_type, generation);
    }

    fn observeConnectionStarted(self: *Connection, now_ns: ?u64) void {
        const observer = self.config.qlog_observer orelse return;
        observer.connectionStarted(
            // init() has no caller-provided timestamp. Use the trace reference
            // point rather than wall-clock time so deterministic tests and
            // embedders can still inject smaller packet timestamps later.
            self.qlogEventTime(now_ns orelse 0),
        );
    }

    fn observeParametersSet(self: *Connection, now_ns: ?u64) void {
        const observer = self.config.qlog_observer orelse return;
        const event_time = self.qlogEventTime(now_ns orelse 0);
        observer.parametersSet(event_time, .{
            .owner = .local,
            .max_idle_timeout_ms = self.config.local_max_idle_timeout_ms,
            .max_udp_payload_size = std.math.cast(u64, self.endpoint.limits.max_datagram_size) orelse std.math.maxInt(u64),
            .initial_max_data = self.config.initial_receive_max_data,
            .initial_max_streams_bidi = self.config.initial_receive_max_streams_bidi,
            .initial_max_streams_uni = self.config.initial_receive_max_streams_uni,
            .disable_active_migration = self.config.local_disable_active_migration,
        });
        observer.parametersSet(event_time, .{
            .owner = .remote,
            .max_idle_timeout_ms = self.config.peer_max_idle_timeout_ms,
            .max_udp_payload_size = std.math.cast(u64, self.config.max_datagram_size) orelse std.math.maxInt(u64),
            .initial_max_data = self.config.initial_send_max_data,
            .initial_max_streams_bidi = self.config.initial_send_max_streams_bidi,
            .initial_max_streams_uni = self.config.initial_send_max_streams_uni,
            .disable_active_migration = self.config.peer_disable_active_migration,
        });
    }

    fn observeConnectionClosed(
        self: *Connection,
        now_ms: ?u64,
        application: bool,
        error_code: u64,
        reason_phrase: []const u8,
        state: CloseState,
    ) void {
        const observer = self.config.qlog_observer orelse return;
        const event_time = self.qlogEventTime(if (now_ms) |ms|
            millisToNanos(ms)
        else
            self.monotonicNowNs());
        observer.connectionClosed(
            event_time,
            closeQlogTrigger(state, reason_phrase),
            switch (state) {
                .closing => .local,
                .draining, .closed => .remote,
            },
            if (application) .application else .transport,
            error_code,
            reason_phrase,
        );
    }

    fn monotonicNowNs(self: *const Connection) u64 {
        // `awake` is monotonic and excludes suspend time where the platform can
        // distinguish it. Saturating at the u64 range keeps the existing
        // timestamp API stable even though std.Io uses signed i96 timestamps.
        const timestamp = std.Io.Clock.awake.now(self.endpoint.io).nanoseconds;
        if (timestamp <= 0) return 0;
        return std.math.cast(u64, timestamp) orelse std.math.maxInt(u64);
    }

    fn qlogEventTime(self: Connection, now_ns: u64) u64 {
        const observer = self.config.qlog_observer orelse return now_ns;
        const normalized = switch (observer.trace.options.time_format) {
            .relative => @max(now_ns, observer.trace.options.reference_time_ns),
            .absolute => now_ns,
        };
        // Connection APIs accept both exact nanosecond timestamps and coarse
        // millisecond close timestamps, while convenience operations sample
        // the I/O clock internally. Preserve event emission order when those
        // sources round differently; Trace.writeEvent remains strict for
        // direct callers and catches genuinely regressed event streams.
        return @max(normalized, observer.trace.last_time_ns orelse normalized);
    }

    fn waitForPacing(self: Connection, now_ns: u64) Error!void {
        const deadline = self.pacing_blocked_until_ns orelse return error.PacingLimited;
        if (deadline <= now_ns) return;
        const delay_ns = deadline - now_ns;
        const signed_delay = std.math.cast(i64, delay_ns) orelse std.math.maxInt(i64);
        try std.Io.sleep(self.endpoint.io, .fromNanoseconds(signed_delay), .awake);
    }

    fn applyAckWithEcnFailure(
        self: *Connection,
        ack: quic.AckFrame,
        validated: ?quic.packet_space.SentPacketTracker.ValidatedAck,
    ) Error!quic.packet_space.SentPacketTracker.AckResult {
        var plain_ack = ack;
        plain_ack.ecn_counts = null;
        const plain_ack_current_path_failure =
            self.path0.space.sent.plainAckWouldFailForPathEpoch(
                plain_ack,
                self.pmtu_path_epoch,
            );
        if (ack.ecn_counts == null or
            !self.path0.space.sent.validateAckEcnFrameWouldFailForPathEpoch(
                ack,
                self.pmtu_path_epoch,
            ))
        {
            return error.InvalidAckFrame;
        }
        const result = try self.path0.space.sent.applyAckDetailedForProbeValidated(
            plain_ack,
            self.path0.pmtud.active_probe_packet_number,
            self.path0.pmtud.active_probe_epoch,
            self.path0.pmtud.ackedMtu(),
            self.pmtu_path_epoch,
            validated,
        );
        if (plain_ack_current_path_failure) {
            self.path0.ecn_path.onValidationFailure();
        }
        if (result.ect0_packets != 0 or result.ect1_packets != 0) {
            self.ecn_path_baseline_pending = true;
        }
        return result;
    }

    pub fn consumeReceived(self: *Connection, amount: u64) ?quic.Frame {
        if (self.recv_flow.consume(amount)) |_| return self.recv_flow.maxDataFrame();
        return null;
    }

    pub fn consumeStreamReceived(self: *Connection, stream_id: u64, amount: u64) Error!?quic.Frame {
        var recv_stream = try self.recvStreamFlow(stream_id);
        if (recv_stream.flow.consume(amount)) |_| return recv_stream.flow.maxStreamDataFrame(stream_id);
        return null;
    }

    /// Return application-consumed bytes to both QUIC receive windows.
    ///
    /// The connection and stream windows advance as one transaction. If a
    /// generated MAX_DATA/MAX_STREAM_DATA packet cannot be sent, both RecvFlow
    /// snapshots are restored so the caller can retry without losing the
    /// advertisement that unblocks its peer.
    pub fn releaseReceivedCapacity(
        self: *Connection,
        stream_id: u64,
        amount: u64,
    ) Error!void {
        return self.releaseReceivedCapacityAt(stream_id, amount, null);
    }

    pub fn releaseReceivedCapacityWithTimeout(
        self: *Connection,
        stream_id: u64,
        amount: u64,
        timeout: std.Io.Duration,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        if (timeout.nanoseconds <= 0) return error.Timeout;
        return self.releaseReceivedCapacityWithDeadline(
            stream_id,
            amount,
            .fromNow(
                self.endpoint.io,
                .{ .raw = timeout, .clock = .awake },
            ),
        );
    }

    /// Return application-consumed receive credit under one absolute
    /// awake-clock deadline. Congestion and pacing waits preserve the flow
    /// snapshots until the MAX_DATA/MAX_STREAM_DATA packet is socket-visible.
    pub fn releaseReceivedCapacityWithDeadline(
        self: *Connection,
        stream_id: u64,
        amount: u64,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        _ = try deadline_policy.usableAwake(self.endpoint.io, deadline);
        while (true) {
            bounded_send.runVoid(self.endpoint.io, deadline, Connection.releaseReceivedCapacityAt, .{ self, stream_id, amount, self.monotonicNowNs() }) catch |err| switch (err) {
                error.CongestionLimited => {
                    self.servicePacketServicingTimersDeadline(deadline) catch |progress_err|
                        switch (progress_err) {
                            error.CongestionLimited => continue,
                            error.PacingLimited => {
                                try self.waitForPacingAvailabilityWithDeadline(
                                    deadline,
                                );
                                continue;
                            },
                            else => |other| return other,
                        };
                    continue;
                },
                error.PacingLimited => {
                    try self.waitForPacingAvailabilityWithDeadline(deadline);
                    continue;
                },
                else => |other| return other,
            };
            return;
        }
    }

    /// Return application-consumed receive credit without sleeping for
    /// pacing. A failed MAX_DATA/MAX_STREAM_DATA attempt leaves both flow
    /// windows and retained stream bytes unchanged for an event-loop retry.
    pub fn tryReleaseReceivedCapacity(
        self: *Connection,
        stream_id: u64,
        amount: u64,
    ) Error!void {
        return self.releaseReceivedCapacityAt(
            stream_id,
            amount,
            self.monotonicNowNs(),
        );
    }

    /// Commit ownership of received bytes through one absolute stream offset.
    /// Protocol adapters that copy bytes into their own bounded reassembly use
    /// this after parsing succeeds. The receive cursor and both flow windows
    /// advance immediately; MAX_DATA/MAX_STREAM_DATA are sent nonblockingly or
    /// retained for the connection timer to retry.
    pub fn commitReceivedThrough(
        self: *Connection,
        stream_id: u64,
        end_offset: u64,
    ) Error!void {
        const recv_stream = self.findRecvStreamEntry(stream_id) orelse
            return error.StreamStateError;
        const read_offset = std.math.cast(
            u64,
            recv_stream.recv_state.read_offset,
        ) orelse return error.InvalidStreamRange;
        if (end_offset < read_offset) return error.InvalidStreamRange;
        const amount = end_offset - read_offset;
        if (amount == 0) return;
        const consume_len = std.math.cast(usize, amount) orelse
            return error.InvalidFrameLength;
        if (consume_len > recv_stream.recv_state.available().len) {
            return error.InvalidStreamRange;
        }

        if (self.recv_flow.consume(amount) != null) {
            self.pending_max_data = true;
        }
        if (recv_stream.flow.consume(amount) != null and
            !recv_stream.pending_max_stream_data)
        {
            recv_stream.pending_max_stream_data = true;
            self.pending_receive_stream_credits += 1;
        }
        recv_stream.recv_state.consume(consume_len) catch unreachable;

        const now_ns = self.monotonicNowNs();
        self.flushPendingReceiveCreditAt(now_ns) catch |err| {
            self.scheduleReceiveCreditRetry(err, now_ns);
        };
    }

    /// Idempotently settle receive state after STOP_SENDING. The transport does
    /// this automatically when STOP_SENDING reaches the socket and whenever
    /// later STREAM/RESET data arrives; this compatibility hook lets protocol
    /// adapters explicitly confirm the boundary. Only connection-level credit
    /// is replenished: extending this abandoned stream's MAX_STREAM_DATA would
    /// invite more bytes. RESET_STREAM's final size is still charged and then
    /// released while its metadata remains available to the adapter. The return
    /// value is any contiguous buffered prefix removed by this call.
    pub fn discardStoppedReceived(
        self: *Connection,
        stream_id: u64,
    ) Error!usize {
        const recv_stream = self.findRecvStreamEntry(stream_id) orelse
            return error.StreamStateError;
        if (recv_stream.stop_sending_sent == null) {
            return error.StreamStateError;
        }
        return self.discardAbandonedReceived(recv_stream);
    }

    /// Release connection-level credit for a receive direction terminated by
    /// RESET_STREAM while preserving the reset metadata for one application
    /// notification. No MAX_STREAM_DATA is generated for a terminal stream.
    pub fn discardResetReceived(
        self: *Connection,
        stream_id: u64,
    ) Error!usize {
        const recv_stream = self.findRecvStreamEntry(stream_id) orelse
            return error.StreamStateError;
        if (recv_stream.reset == null) return error.StreamStateError;
        return self.discardAbandonedReceived(recv_stream);
    }

    fn discardAbandonedReceived(
        self: *Connection,
        recv_stream: *StreamRecvFlowEntry,
    ) Error!usize {
        return self.discardAbandonedReceivedAt(
            recv_stream,
            self.monotonicNowNs(),
            true,
        );
    }

    fn discardAbandonedReceivedAt(
        self: *Connection,
        recv_stream: *StreamRecvFlowEntry,
        now_ns: u64,
        flush_now: bool,
    ) usize {
        const result = self.consumeAbandonedReceived(recv_stream);
        if (result.discarded == 0 and
            result.released_connection_credit == 0)
        {
            if (!self.hasPendingReceiveCredit()) self.clearReceiveCreditRetry();
            return 0;
        }
        if (flush_now) {
            self.flushPendingReceiveCreditAt(now_ns) catch |err| {
                self.scheduleReceiveCreditRetry(err, now_ns);
            };
        } else {
            self.scheduleReceiveCreditRetry(
                error.CongestionLimited,
                now_ns,
            );
        }
        if (!self.hasPendingReceiveCredit()) self.clearReceiveCreditRetry();
        return result.discarded;
    }

    fn consumeAbandonedReceived(
        self: *Connection,
        recv_stream: *StreamRecvFlowEntry,
    ) AbandonedReceiveResult {
        if (recv_stream.stop_sending_sent != null) {
            recv_stream.stopped_prefix.remember(recv_stream.recv_state.read_offset, recv_stream.recv_state.available());
        }
        const discarded = recv_stream.recv_state.available().len;
        const outstanding_credit = recv_stream.flow.highest_received -|
            recv_stream.flow.consumed;
        if (recv_stream.pending_max_stream_data) {
            recv_stream.pending_max_stream_data = false;
            std.debug.assert(self.pending_receive_stream_credits != 0);
            self.pending_receive_stream_credits -= 1;
        }
        const result: AbandonedReceiveResult = .{
            .discarded = discarded,
            .released_connection_credit = outstanding_credit,
        };
        if (discarded == 0 and outstanding_credit == 0) return result;
        if (self.recv_flow.consume(outstanding_credit) != null) {
            self.pending_max_data = true;
        }
        // The stream-level flow counter can advance across reassembly gaps
        // because the caller has explicitly abandoned this receive direction.
        // Keep the actual reassembly cursor contiguous for overlap and
        // final-size validation of reordered packets.
        recv_stream.flow.consumed = recv_stream.flow.highest_received;
        recv_stream.recv_state.consume(discarded) catch unreachable;
        return result;
    }

    fn releaseReceivedCapacityAt(
        self: *Connection,
        stream_id: u64,
        amount: u64,
        sent_time_ns: ?u64,
    ) Error!void {
        if (amount == 0) return;
        const recv_stream = self.findRecvStreamEntry(stream_id) orelse
            return error.StreamStateError;
        const consume_len = std.math.cast(usize, amount) orelse
            return error.InvalidFrameLength;
        // Preflight before sending an advertisement. Once MAX_* is visible to
        // the peer, consuming the corresponding retained transport bytes must
        // be infallible so local overlap/conflict state cannot diverge from the
        // enlarged window.
        if (consume_len > recv_stream.recv_state.available().len) {
            return error.InvalidStreamRange;
        }
        const previous_connection = self.recv_flow;
        const previous_stream = recv_stream.flow;
        errdefer {
            self.recv_flow = previous_connection;
            recv_stream.flow = previous_stream;
        }

        var frames: [2]quic.Frame = undefined;
        var count: usize = 0;
        if (self.recv_flow.consume(amount) != null) {
            frames[count] = self.recv_flow.maxDataFrame();
            count += 1;
        }
        if (recv_stream.flow.consume(amount) != null) {
            frames[count] = recv_stream.flow.maxStreamDataFrame(stream_id);
            count += 1;
        }
        if (count != 0) {
            if (sent_time_ns) |now_ns|
                try self.sendAutomaticallyAt(frames[0..count], now_ns)
            else
                try self.send(frames[0..count]);
        }
        try recv_stream.recv_state.consume(consume_len);
    }

    /// Submit one application packet while atomically returning consumed
    /// receive credit. This is the event-loop counterpart used when an upper
    /// protocol must not expose its packet before the receive cursor commits.
    /// Pacing, congestion, flow-control, and size failures leave both sides
    /// unchanged for retry.
    pub fn trySendAndReleaseReceivedCapacity(
        self: *Connection,
        stream_id: u64,
        amount: u64,
        application_frame: quic.Frame,
    ) Error!void {
        return self.trySendAndReleaseReceivedCapacityAt(
            stream_id,
            amount,
            application_frame,
            self.monotonicNowNs(),
        );
    }

    pub fn trySendAndReleaseReceivedCapacityAt(
        self: *Connection,
        stream_id: u64,
        amount: u64,
        application_frame: quic.Frame,
        sent_time_ns: u64,
    ) Error!void {
        const recv_stream = self.findRecvStreamEntry(stream_id) orelse
            return error.StreamStateError;
        const consume_len = std.math.cast(usize, amount) orelse
            return error.InvalidFrameLength;
        if (consume_len > recv_stream.recv_state.available().len) {
            return error.InvalidStreamRange;
        }
        var next_connection = self.recv_flow;
        var next_stream = recv_stream.flow;
        var frames: [3]quic.Frame = undefined;
        frames[0] = application_frame;
        var count: usize = 1;
        if (next_connection.consume(amount) != null) {
            frames[count] = next_connection.maxDataFrame();
            count += 1;
        }
        if (next_stream.consume(amount) != null) {
            frames[count] = next_stream.maxStreamDataFrame(stream_id);
            count += 1;
        }
        try self.sendAutomaticallyAt(frames[0..count], sent_time_ns);
        self.recv_flow = next_connection;
        recv_stream.flow = next_stream;
        recv_stream.recv_state.consume(consume_len) catch unreachable;
    }

    fn sendStreamFlow(self: *Connection, stream_id: u64) Error!*quic.flow_control.SendFlow {
        const entry = try self.sendStreamEntry(stream_id);
        return &entry.flow;
    }

    fn sendStreamTerminal(self: *Connection, stream_id: u64) bool {
        const entry = self.findSendStreamEntry(stream_id) orelse return false;
        if (self.path0.recovery.hasPendingStreamData(stream_id)) return false;
        if (entry.reset_sent != null) {
            return !self.path0.recovery.hasPendingResetStream(stream_id);
        }
        return entry.final_size != null;
    }

    pub fn sendStreamEntry(self: *Connection, stream_id: u64) Error!*StreamFlowEntry {
        if (self.findSendStreamEntry(stream_id)) |entry| return entry;
        if (self.isClosedStream(stream_id)) return error.StreamStateError;
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            try self.validateLocalStreamCount(stream_id);
            // Preserve the historical direct-STREAM API: using a local ID can
            // implicitly reserve it and all lower IDs in that stream-number
            // space. Explicit `openStream` calls already advanced `next`, so
            // they do not increment observability a second time here.
            const next = if (streamDirection(stream_id) == .bidirectional)
                &self.next_local_bidi_stream_id
            else
                &self.next_local_uni_stream_id;
            const requested_count = streamCountForId(stream_id);
            const reserved_count = next.* >> 2;
            if (requested_count > reserved_count) {
                next.* = std.math.add(u64, stream_id, 4) catch
                    return error.StreamLimitExceeded;
                self.outgoing_streams_created_count +|=
                    requested_count - reserved_count;
            }
        }
        const slot = try self.stream_send_index.getOrPut(
            self.endpoint.allocator,
            stream_id,
        );
        std.debug.assert(!slot.found_existing);
        errdefer _ = self.stream_send_index.remove(stream_id);

        try self.stream_send_flows.ensureUnusedCapacity(self.endpoint.allocator, 1);
        const index = self.stream_send_flows.items.len;
        self.stream_send_flows.appendAssumeCapacity(.{
            .stream_id = stream_id,
            .flow = .init(self.initialSendStreamDataLimit(stream_id)),
        });
        slot.value_ptr.* = index;
        self.send_stream_cache[streamLookupSlot(stream_id)] = index;
        return &self.stream_send_flows.items[self.stream_send_flows.items.len - 1];
    }

    fn validateStreamFrameForSendAt(
        self: *Connection,
        stream: quic.StreamFrame,
        sent_time_ns: ?u64,
    ) Error!ValidatedStreamSendRange {
        if (self.findSendStreamEntry(stream.stream_id)) |entry| {
            if (entry.stopped != null or entry.reset_sent != null) {
                const prefix = if (entry.required_reset_prefix) |*value| value else return error.StreamStopped;
                if (stream.fin or !prefix.matches(stream.offset, stream.data)) return error.StreamStopped;
            }
        }
        return self.validateStreamRangeForSendAt(
            stream.stream_id,
            stream.offset,
            stream.data.len,
            stream.fin,
            sent_time_ns,
        );
    }

    fn validateStreamRangeForSendAt(
        self: *Connection,
        stream_id: u64,
        offset: u64,
        data_len: usize,
        fin: bool,
        sent_time_ns: ?u64,
    ) Error!ValidatedStreamSendRange {
        const stream_id_len = quic.varint.length(stream_id) catch
            return error.InvalidFrameLength;
        const encoded_offset_len = quic.varint.length(offset) catch
            return error.InvalidFrameLength;
        const data_len_u64 = std.math.cast(u64, data_len) orelse
            return error.InvalidFrameLength;
        const end = std.math.add(u64, offset, data_len_u64) catch
            return error.InvalidFrameLength;
        if (end > quic.varint.max_value) return error.InvalidFrameLength;
        const validated = ValidatedStreamSendRange{
            .end = end,
            .stream_id_len = stream_id_len,
            .offset_len = if (offset == 0) 0 else encoded_offset_len,
        };

        if (self.findSendStreamEntry(stream_id)) |entry| {
            if (entry.stopped != null or entry.reset_sent != null) {
                const allowed_end: u64 = if (entry.required_reset_prefix) |prefix| prefix.len else 0;
                if (fin or end > allowed_end or entry.required_reset_prefix == null) return error.StreamStopped;
            }
            if (fin and end < entry.highest_sent_end) {
                return error.FinalSizeMismatch;
            }
            if (entry.final_size) |final_size| {
                if (end > final_size or
                    (fin and end != final_size))
                {
                    return error.FinalSizeMismatch;
                }
                if (data_len != 0 and
                    end > entry.highest_sent_end)
                {
                    return error.FinalSizeMismatch;
                }
            }
            return validated;
        }
        if (self.isClosedStream(stream_id)) {
            return error.StreamStateError;
        }
        if (!streamHasSendSide(self.config.local_endpoint, stream_id)) return error.StreamStateError;
        if (!streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return validated;
        }

        const count = streamCountForId(stream_id);
        const direction = streamDirection(stream_id);
        const limit = switch (direction) {
            .bidirectional => self.peer_max_streams_bidi,
            .unidirectional => self.peer_max_streams_uni,
        };
        if (count <= limit) return validated;
        if (sent_time_ns) |now_ns|
            try self.sendStreamsBlockedAt(direction, now_ns)
        else
            try self.sendStreamsBlocked(direction);
        return error.StreamLimitExceeded;
    }

    fn validateStreamFrameForBatchSendAt(
        self: *Connection,
        stream: quic.StreamFrame,
        sent_time_ns: ?u64,
        validation: *std.ArrayList(SendStreamPreflightEntry),
        allocated: *bool,
    ) Error!ValidatedStreamSendRange {
        const validated = try self.validateStreamFrameForSendAt(
            stream,
            sent_time_ns,
        );
        const end = validated.end;
        var shadow: *SendStreamPreflightEntry = for (validation.items) |*item| {
            if (item.stream_id == stream.stream_id) break item;
        } else blk: {
            const entry = self.findSendStreamEntry(stream.stream_id);
            try appendSendStreamPreflightEntry(
                validation,
                allocated,
                self.endpoint.allocator,
                .{
                    .stream_id = stream.stream_id,
                    .highest_sent_end = if (entry) |value|
                        value.highest_sent_end
                    else
                        0,
                    .final_size = if (entry) |value| value.final_size else null,
                },
            );
            break :blk &validation.items[validation.items.len - 1];
        };
        if (stream.fin and end < shadow.highest_sent_end) {
            return error.FinalSizeMismatch;
        }
        if (shadow.final_size) |final_size| {
            if (end > final_size or (stream.fin and end != final_size)) {
                return error.FinalSizeMismatch;
            }
            if (stream.data.len != 0 and end > shadow.highest_sent_end) {
                return error.FinalSizeMismatch;
            }
        }
        shadow.highest_sent_end = @max(shadow.highest_sent_end, end);
        if (stream.fin) shadow.final_size = end;
        return validated;
    }

    fn validateLocalStreamCount(self: *Connection, stream_id: u64) Error!void {
        const count = streamCountForId(stream_id);
        if (streamDirection(stream_id) == .bidirectional) {
            if (count <= self.peer_max_streams_bidi) return;
            try self.sendStreamsBlocked(.bidirectional);
            return error.StreamLimitExceeded;
        }
        if (count <= self.peer_max_streams_uni) return;
        try self.sendStreamsBlocked(.unidirectional);
        return error.StreamLimitExceeded;
    }

    fn sendStreamsBlocked(self: *Connection, direction: StreamDirection) Error!void {
        return self.sendStreamsBlockedAt(direction, null);
    }

    fn sendStreamsBlockedAt(
        self: *Connection,
        direction: StreamDirection,
        sent_time_ns: ?u64,
    ) Error!void {
        const frame = self.streamsBlockedFrame(direction) orelse return;
        if (sent_time_ns) |now_ns|
            try self.sendTrackedFramesEcnAt(
                &[_]quic.Frame{frame},
                .not_ect,
                now_ns,
            )
        else
            try self.sendTrackedFrames(&[_]quic.Frame{frame});
        self.markStreamsBlockedSent(direction);
    }

    fn sendStreamsBlockedWithDeadline(
        self: *Connection,
        direction: StreamDirection,
        deadline: std.Io.Clock.Timestamp,
    ) (Error || quic.runtime.ReceiveTimeoutError)!void {
        const frame = self.streamsBlockedFrame(direction) orelse return;
        try self.sendTrackedFramesWithDeadline(
            &[_]quic.Frame{frame},
            deadline,
        );
        self.markStreamsBlockedSent(direction);
    }

    fn streamsBlockedFrame(
        self: Connection,
        direction: StreamDirection,
    ) ?quic.Frame {
        const frame: quic.Frame = switch (direction) {
            .bidirectional => blk: {
                if (self.streams_blocked_bidi_at) |blocked_at| {
                    if (blocked_at == self.peer_max_streams_bidi) return null;
                }
                break :blk .{ .streams_blocked_bidi = .{ .maximum_streams = self.peer_max_streams_bidi } };
            },
            .unidirectional => blk: {
                if (self.streams_blocked_uni_at) |blocked_at| {
                    if (blocked_at == self.peer_max_streams_uni) return null;
                }
                break :blk .{ .streams_blocked_uni = .{ .maximum_streams = self.peer_max_streams_uni } };
            },
        };
        return frame;
    }

    fn markStreamsBlockedSent(
        self: *Connection,
        direction: StreamDirection,
    ) void {
        switch (direction) {
            .bidirectional => self.streams_blocked_bidi_at = self.peer_max_streams_bidi,
            .unidirectional => self.streams_blocked_uni_at = self.peer_max_streams_uni,
        }
    }

    fn findSendStreamEntryConst(self: *const Connection, stream_id: u64) ?*const StreamFlowEntry {
        const index = self.stream_send_index.get(stream_id) orelse return null;
        if (index >= self.stream_send_flows.items.len) return null;
        const entry = &self.stream_send_flows.items[index];
        return if (entry.stream_id == stream_id) entry else null;
    }

    fn streamLookupSlot(stream_id: u64) usize {
        // Keep the low two stream-type bits so the four stream ID spaces
        // (client/server x bidi/uni) land in different slots.
        return @intCast(
            (stream_id ^ (stream_id >> 3)) &
                (stream_lookup_cache_entries - 1),
        );
    }

    pub fn findSendStreamEntry(self: *Connection, stream_id: u64) ?*StreamFlowEntry {
        const slot = streamLookupSlot(stream_id);
        if (self.send_stream_cache[slot]) |index| {
            if (index < self.stream_send_flows.items.len and
                self.stream_send_flows.items[index].stream_id == stream_id)
            {
                return &self.stream_send_flows.items[index];
            }
        }
        if (self.stream_send_index.count() == 0) return null;
        const index = self.stream_send_index.get(stream_id) orelse return null;
        if (index >= self.stream_send_flows.items.len) return null;
        if (self.stream_send_flows.items[index].stream_id != stream_id) return null;
        self.send_stream_cache[slot] = index;
        return &self.stream_send_flows.items[index];
    }

    fn recvStreamFlow(self: *Connection, stream_id: u64) Error!*StreamRecvFlowEntry {
        if (self.findRecvStreamEntry(stream_id)) |entry| return entry;
        if (self.isClosedStream(stream_id)) return error.StreamStateError;
        try self.validateStreamReceiveFrameId(stream_id);
        try self.validatePeerStreamCount(stream_id);
        const initial_limit = self.initialReceiveStreamDataLimit(stream_id);
        const max_buffered = @max(
            initial_limit,
            self.config.max_stream_receive_window orelse
                self.config.stream_receive_window,
        );
        const slot = try self.stream_recv_index.getOrPut(
            self.endpoint.allocator,
            stream_id,
        );
        std.debug.assert(!slot.found_existing);
        errdefer _ = self.stream_recv_index.remove(stream_id);

        try self.stream_recv_flows.ensureUnusedCapacity(self.endpoint.allocator, 1);
        const index = self.stream_recv_flows.items.len;
        self.stream_recv_flows.appendAssumeCapacity(.{
            .stream_id = stream_id,
            .flow = try .initWithMaxWindow(
                initial_limit,
                self.config.stream_receive_window,
                self.config.max_stream_receive_window orelse self.config.stream_receive_window,
            ),
            .recv_state = quic.stream_state.RecvState.init(
                self.endpoint.allocator,
                stream_id,
                maxBufferedForLimit(max_buffered),
            ),
        });
        slot.value_ptr.* = index;
        self.recv_stream_cache[streamLookupSlot(stream_id)] = index;
        if (!streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            self.incoming_streams_created_count +|= 1;
        }
        return &self.stream_recv_flows.items[self.stream_recv_flows.items.len - 1];
    }

    pub fn findRecvStreamEntry(self: *Connection, stream_id: u64) ?*StreamRecvFlowEntry {
        const slot = streamLookupSlot(stream_id);
        if (self.recv_stream_cache[slot]) |index| {
            if (index < self.stream_recv_flows.items.len and
                self.stream_recv_flows.items[index].stream_id == stream_id)
            {
                return &self.stream_recv_flows.items[index];
            }
        }
        if (self.stream_recv_index.count() == 0) return null;
        const index = self.stream_recv_index.get(stream_id) orelse return null;
        if (index >= self.stream_recv_flows.items.len) return null;
        if (self.stream_recv_flows.items[index].stream_id != stream_id) return null;
        self.recv_stream_cache[slot] = index;
        return &self.stream_recv_flows.items[index];
    }

    fn validateStreamReceiveFrameId(self: *Connection, stream_id: u64) Error!void {
        if (!streamHasReceiveSide(self.config.local_endpoint, stream_id)) return error.StreamStateError;
        if (self.isClosedStream(stream_id)) return;
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            // STREAM/RESET/STREAM_DATA_BLOCKED on a locally initiated
            // bidirectional stream is valid after that stream number has been
            // opened. Opening a higher stream implicitly opens every lower
            // stream of the same type even when lazy transport state does not
            // exist yet (RFC 9000 section 2.1).
            if (!self.localStreamOpened(stream_id)) {
                return error.StreamStateError;
            }
            return;
        }
        try self.validatePeerStreamCount(stream_id);
    }

    fn validateStreamSendControlId(self: *Connection, stream_id: u64) Error!void {
        if (!streamHasSendSide(self.config.local_endpoint, stream_id)) return error.StreamStateError;
        if (self.isClosedStream(stream_id)) return;
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            if (!self.localStreamOpened(stream_id)) {
                return error.StreamStateError;
            }
            return;
        }
        try self.validatePeerStreamCount(stream_id);
    }

    fn localStreamOpened(
        self: *const Connection,
        stream_id: u64,
    ) bool {
        if (stream_id > quic.varint.max_value or
            !streamInitiatedByLocal(self.config.local_endpoint, stream_id))
        {
            return false;
        }
        const next = switch (streamDirection(stream_id)) {
            .bidirectional => self.next_local_bidi_stream_id,
            .unidirectional => self.next_local_uni_stream_id,
        };
        return stream_id < next;
    }

    fn validatePeerStreamCount(self: Connection, stream_id: u64) Error!void {
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) return;
        const count = streamCountForId(stream_id);
        if (streamDirection(stream_id) == .bidirectional) {
            if (count > self.recv_max_streams_bidi) return error.StreamLimitExceeded;
            return;
        }
        if (count > self.recv_max_streams_uni) return error.StreamLimitExceeded;
    }

    /// Whether `stream_id` belongs to a peer-initiated stream-number space and
    /// falls within the current receive-side MAX_STREAMS limit. This does not
    /// inspect opened/closed state or mutate stream bookkeeping, which lets
    /// upper protocols validate references to idle streams.
    pub fn isPeerInitiatedStreamIdWithinLimit(
        self: Connection,
        stream_id: u64,
    ) bool {
        if (stream_id > quic.varint.max_value) return false;
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return false;
        }
        const count = streamCountForId(stream_id);
        return if (streamDirection(stream_id) == .bidirectional)
            count <= self.recv_max_streams_bidi
        else
            count <= self.recv_max_streams_uni;
    }

    /// Specialized form for protocols whose identifiers can only refer to a
    /// peer-created bidirectional stream, such as an HTTP/3 request stream.
    pub fn isPeerInitiatedBidirectionalStreamIdWithinLimit(
        self: Connection,
        stream_id: u64,
    ) bool {
        return streamDirection(stream_id) == .bidirectional and
            self.isPeerInitiatedStreamIdWithinLimit(stream_id);
    }

    fn initialSendStreamDataLimit(
        self: *const Connection,
        stream_id: u64,
    ) u64 {
        if (streamDirection(stream_id) == .unidirectional) {
            if (!streamInitiatedByLocal(self.config.local_endpoint, stream_id)) return 0;
            return self.config.initial_send_max_stream_data_uni orelse self.config.initial_send_max_stream_data;
        }
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return self.config.initial_send_max_stream_data_bidi_remote orelse self.config.initial_send_max_stream_data;
        }
        return self.config.initial_send_max_stream_data_bidi_local orelse self.config.initial_send_max_stream_data;
    }

    fn initialReceiveStreamDataLimit(self: Connection, stream_id: u64) u64 {
        if (streamDirection(stream_id) == .unidirectional) {
            if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) return 0;
            return self.config.initial_receive_max_stream_data_uni orelse self.config.initial_receive_max_stream_data;
        }
        if (streamInitiatedByLocal(self.config.local_endpoint, stream_id)) {
            return self.config.initial_receive_max_stream_data_bidi_local orelse self.config.initial_receive_max_stream_data;
        }
        return self.config.initial_receive_max_stream_data_bidi_remote orelse self.config.initial_receive_max_stream_data;
    }
};
