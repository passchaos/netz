// Byte-verified application workload over the pinned, unmodified kcp-go UDP API.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/juju/ratelimit"
	kcp "github.com/xtaci/kcp-go/v5"
)

type oobResult struct {
	Count             int    `json:"count"`
	PayloadBytes      int    `json:"payload_bytes"`
	MaxPayloadBytes   int    `json:"max_payload_bytes"`
	Delivered         int    `json:"delivered"`
	Duplicates        int    `json:"duplicates"`
	Bitmap            string `json:"bitmap"`
	DeliveredChecksum uint64 `json:"delivered_checksum"`
	QuietWindowMS     int    `json:"quiet_window_ms"`
	SendNS            int64  `json:"send_ns"`
}

const (
	oobMagic         = 0x4f4f4231
	oobQuietMS       = 20
	oobMaxCount      = 2048
	oobReceiptHeader = 24
)

func oobFillPayload(buf []byte, index int) {
	binary.LittleEndian.PutUint64(buf[:8], uint64(index))
	for j := 8; j < len(buf); j++ {
		buf[j] = byte(j*17 + 3)
	}
}

func oobPayloadMatches(buf []byte, index int) bool {
	if len(buf) < 8 || binary.LittleEndian.Uint64(buf[:8]) != uint64(index) {
		return false
	}
	for j := 8; j < len(buf); j++ {
		if buf[j] != byte(j*17+3) {
			return false
		}
	}
	return true
}

func oobPayloadChecksum(index, size int) uint64 {
	var sum uint64
	value := uint64(index)
	for j := 0; j < size; j++ {
		if j < 8 {
			sum += value & 0xff
			value >>= 8
		} else {
			sum += uint64(byte(j*17 + 3))
		}
	}
	return sum
}

func oobTotalChecksum(count, size int) uint64 {
	var sum uint64
	for index := 0; index < count; index++ {
		sum += oobPayloadChecksum(index, size)
	}
	return sum
}

type oobCollector struct {
	mu          sync.Mutex
	count       int
	payloadSize int
	bitmap      []byte
	delivered   int
	duplicates  int
	checksum    uint64
	lastRx      time.Time
	err         error
	done        chan struct{}
	doneOnce    sync.Once
}

func newOobCollector(count, size int) *oobCollector {
	return &oobCollector{count: count, payloadSize: size, bitmap: make([]byte, (count+7)/8), done: make(chan struct{})}
}

func (c *oobCollector) accept(buf []byte) error {
	if len(buf) != c.payloadSize {
		return fmt.Errorf("OOB length mismatch")
	}
	if len(buf) < 8 {
		return fmt.Errorf("OOB too short")
	}
	index := int(binary.LittleEndian.Uint64(buf[:8]))
	if index < 0 || index >= c.count {
		return fmt.Errorf("OOB index out of range")
	}
	if !oobPayloadMatches(buf, index) {
		return fmt.Errorf("OOB payload mismatch")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastRx = time.Now()
	slot := index / 8
	mask := byte(1 << uint(index%8))
	if c.bitmap[slot]&mask == 0 {
		c.bitmap[slot] |= mask
		c.delivered++
		c.checksum += oobPayloadChecksum(index, c.payloadSize)
		if c.delivered == c.count {
			c.doneOnce.Do(func() { close(c.done) })
		}
	} else {
		c.duplicates++
	}
	return nil
}

func (c *oobCollector) setErr(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
	c.doneOnce.Do(func() { close(c.done) })
}

type result struct {
	Protocol          string `json:"protocol"`
	Role              string `json:"role"`
	Mode              string `json:"mode"`
	Iterations        int    `json:"iterations"`
	Warmup            int    `json:"warmup"`
	PayloadBytes      int    `json:"payload_bytes"`
	TotalBytes        int    `json:"total_bytes"`
	Checksum          uint64 `json:"checksum"`
	ElapsedNS         int64  `json:"elapsed_ns"`
	P50NS             int64  `json:"p50_ns"`
	P99NS             int64  `json:"p99_ns"`
	SentBytes         uint64 `json:"sent_bytes"`
	SentDatagrams     uint64 `json:"sent_datagrams"`
	ReceivedBytes     uint64 `json:"received_bytes"`
	ReceivedDatagrams uint64 `json:"received_datagrams"`
	Retransmits       uint64 `json:"kcp_retransmits"`
	ReceivedBytesKind string     `json:"received_bytes_kind"`
	Allocations       uint64     `json:"go_allocations_workload_and_drain"`
	AllocatedBytes    uint64     `json:"go_allocated_bytes_workload_and_drain"`
	HeapBytes         uint64     `json:"go_heap_bytes_after_drain"`
	OOB               *oobResult `json:"oob,omitempty"`
}

type peer struct{ conn *kcp.UDPSession }

func (p peer) read(out []byte) error {
	if err := p.conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	_, err := io.ReadFull(p.conn, out)
	return err
}
func (p peer) write(data []byte) error {
	if err := p.conn.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	for len(data) > 0 {
		n, err := p.conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
func byteExchange(p peer, server bool, value byte) error {
	buf := []byte{value}
	if server {
		if err := p.read(buf); err != nil {
			return err
		}
		if buf[0] != value {
			return fmt.Errorf("invalid barrier %d", buf[0])
		}
		return p.write(buf)
	}
	if err := p.write(buf); err != nil {
		return err
	}
	if err := p.read(buf); err != nil {
		return err
	}
	if buf[0] != value {
		return fmt.Errorf("invalid barrier %d", buf[0])
	}
	return nil
}
func run() error {
	if len(os.Args) != 10 {
		return fmt.Errorf("expected role protocol ports mode iterations warmup payload total")
	}
	role, protocol, mode := os.Args[1], os.Args[2], os.Args[5]
	if role != "server" && role != "client" {
		return fmt.Errorf("invalid role")
	}
	if protocol != "go" && protocol != "go_fec" && protocol != "go_cc" && protocol != "go_fec_cc" {
		return fmt.Errorf("invalid protocol")
	}
	if mode != "echo" && mode != "bulk" && mode != "oob" {
		return fmt.Errorf("invalid mode")
	}
	numbers := make([]int, 0, 6)
	for _, index := range []int{3, 4, 6, 7, 8, 9} {
		n, err := strconv.Atoi(os.Args[index])
		if err != nil {
			return err
		}
		numbers = append(numbers, n)
	}
	own, remote, iterations, warmup, size, total := numbers[0], numbers[1], numbers[2], numbers[3], numbers[4], numbers[5]
	if own <= 0 || own > 65535 || remote <= 0 || remote > 65535 || iterations < 1 || iterations > 100000 || warmup < 0 || warmup > 10000 || size < 1 || size > 32768 || total < 1 || total > 1073741824 {
		return fmt.Errorf("invalid parameters")
	}
	runtime.GOMAXPROCS(1)
	key := bytes.Repeat([]byte{0x42}, 32)
	block, err := kcp.NewAESGCMCrypt(key)
	if err != nil {
		return err
	}
	data, parity := 0, 0
	if strings.Contains(protocol, "fec") {
		data, parity = 10, 3
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: own})
	if err != nil {
		return err
	}
	defer udp.Close()
	if err := udp.SetReadBuffer(4 * 1024 * 1024); err != nil {
		return err
	}
	var conn *kcp.UDPSession
	server := role == "server"
	if server {
		listener, err := kcp.ServeConn(block, data, parity, udp)
		if err != nil {
			return err
		}
		defer listener.Close()
		if err := listener.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return err
		}
		conn, err = listener.AcceptKCP()
		if err != nil {
			return err
		}
	} else {
		conn, err = kcp.NewConn4(42, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: remote}, block, data, parity, false, udp)
		if err != nil {
			return err
		}
	}
	defer conn.Close()
	conn.SetStreamMode(true)
	conn.SetWindowSize(256, 256)
	nc := 1
	if strings.HasSuffix(protocol, "_cc") {
		nc = 0
	}
	conn.SetNoDelay(1, 10, 2, nc)
	conn.SetACKNoDelay(true)
	conn.SetWriteDelay(false)
	if !conn.SetMtu(1280) {
		return fmt.Errorf("MTU rejected")
	}
	var rate, burst uint64
	if value := os.Getenv("NETZ_KCP_WRITE_RATE"); value != "" {
		rate, err = strconv.ParseUint(value, 10, 32)
		if err != nil {
			return err
		}
	}
	if value := os.Getenv("NETZ_KCP_WRITE_BURST"); value != "" {
		burst, err = strconv.ParseUint(value, 10, 63)
		if err != nil {
			return err
		}
	}
	if rate == 0 && burst != 0 {
		return fmt.Errorf("invalid zero rate with burst")
	}
	if rate > 0 {
		if burst == 0 {
			burst = rate
		}
		conn.SetBucket(ratelimit.NewBucketWithRate(float64(rate), int64(burst)))
		fmt.Fprintf(os.Stderr, "{\"write_rate\":{\"bytes_per_second\":%d,\"burst_bytes\":%d,\"policy\":\"after_arq\"}}\n", rate, burst)
	}
	var oobMax int
	var collector *oobCollector
	if mode == "oob" {
		if !strings.Contains(protocol, "fec") {
			return fmt.Errorf("OOB requires FEC protocol")
		}
		if warmup != 0 || iterations > oobMaxCount || size < 8 || total != iterations*size {
			return fmt.Errorf("invalid OOB parameters")
		}
		oobMax = conn.GetOOBMaxSize()
		if oobMax <= 0 {
			return fmt.Errorf("OOB unsupported")
		}
		if size > oobMax {
			return fmt.Errorf("OOB payload too large")
		}
		collector = newOobCollector(iterations, size)
		if err := conn.SetOOBHandler(func(buf []byte) {
			if err := collector.accept(buf); err != nil {
				collector.setErr(err)
			}
		}); err != nil {
			return err
		}
	}
	p := peer{conn}
	if err := byteExchange(p, server, 0x55); err != nil {
		return err
	}
	payload, out := make([]byte, size), make([]byte, size)
	for i := range payload {
		payload[i] = byte(i*17 + 3)
	}
	samples := make([]int64, iterations)
	r := result{Protocol: protocol, Role: role, Mode: mode, Iterations: iterations, Warmup: warmup, PayloadBytes: size, TotalBytes: iterations * size, ReceivedBytesKind: "inferred authenticated packets: SNMP plaintext plus 28 bytes per packet"}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if mode == "echo" {
		for i := 0; i < iterations+warmup; i++ {
			if size >= 8 {
				binary.LittleEndian.PutUint64(payload[:8], uint64(i))
			}
			started := time.Now()
			if server {
				if err := p.read(out); err != nil {
					return err
				}
				if !bytes.Equal(payload, out) {
					return fmt.Errorf("echo payload mismatch")
				}
				if err := p.write(out); err != nil {
					return err
				}
			} else {
				if err := p.write(payload); err != nil {
					return err
				}
				if err := p.read(out); err != nil {
					return err
				}
				if !bytes.Equal(payload, out) {
					return fmt.Errorf("echo payload mismatch")
				}
			}
			elapsed := time.Since(started).Nanoseconds()
			if i >= warmup {
				samples[i-warmup] = elapsed
				r.ElapsedNS += elapsed
				for _, b := range out {
					r.Checksum += uint64(b)
				}
			}
		}
		if server {
			done := []byte{0}
			if err := p.read(done); err != nil {
				return err
			}
			if done[0] != 0x7f {
				return fmt.Errorf("invalid done")
			}
		} else if err := p.write([]byte{0x7f}); err != nil {
			return err
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		r.P50NS, r.P99NS = samples[(iterations-1)/2], samples[(iterations*99+99)/100-1]
	} else if mode == "bulk" {
		r.TotalBytes = total
		started := time.Now()
		for offset := 0; offset < total; {
			if size >= 8 {
				binary.LittleEndian.PutUint64(payload[:8], uint64(offset))
			}
			n := min(size, total-offset)
			if server {
				if err := p.read(out[:n]); err != nil {
					return err
				}
				if !bytes.Equal(payload[:n], out[:n]) {
					return fmt.Errorf("bulk payload mismatch at %d", offset)
				}
			} else if err := p.write(payload[:n]); err != nil {
				return err
			}
			for _, b := range payload[:n] {
				r.Checksum += uint64(b)
			}
			offset += n
		}
		receipt := make([]byte, 16)
		if server {
			binary.LittleEndian.PutUint64(receipt[:8], uint64(total))
			binary.LittleEndian.PutUint64(receipt[8:], r.Checksum)
			if err := p.write(receipt); err != nil {
				return err
			}
			ack := []byte{0}
			if err := p.read(ack); err != nil {
				return err
			}
			if ack[0] != 0x7f {
				return fmt.Errorf("invalid done")
			}
		} else {
			if err := p.read(receipt); err != nil {
				return err
			}
			if binary.LittleEndian.Uint64(receipt[:8]) != uint64(total) || binary.LittleEndian.Uint64(receipt[8:]) != r.Checksum {
				return fmt.Errorf("invalid receipt")
			}
			r.ElapsedNS = time.Since(started).Nanoseconds()
			if err := p.write([]byte{0x7f}); err != nil {
				return err
			}
		}
	} else {
		bitmapLen := (iterations + 7) / 8
		r.Checksum = oobTotalChecksum(iterations, size)
		if server {
			done := []byte{0}
			if err := p.read(done); err != nil {
				return err
			}
			if done[0] != 0x7d {
				return fmt.Errorf("invalid OOB done")
			}
			doneAt := time.Now()
			for {
				collector.mu.Lock()
				delivered := collector.delivered
				lastRx := collector.lastRx
				acceptErr := collector.err
				collector.mu.Unlock()
				if acceptErr != nil {
					return acceptErr
				}
				if delivered == iterations {
					break
				}
				anchor := doneAt
				if lastRx.After(anchor) {
					anchor = lastRx
				}
				remaining := oobQuietMS*time.Millisecond - time.Since(anchor)
				if remaining <= 0 {
					break
				}
				timer := time.NewTimer(remaining)
				select {
				case <-collector.done:
					timer.Stop()
				case <-timer.C:
				}
			}
			collector.mu.Lock()
			delivered, duplicates, deliveredChecksum := collector.delivered, collector.duplicates, collector.checksum
			bitmap := append([]byte(nil), collector.bitmap...)
			acceptErr := collector.err
			collector.mu.Unlock()
			if acceptErr != nil {
				return acceptErr
			}
			receipt := make([]byte, oobReceiptHeader+bitmapLen)
			binary.LittleEndian.PutUint32(receipt[0:4], oobMagic)
			binary.LittleEndian.PutUint32(receipt[4:8], uint32(iterations))
			binary.LittleEndian.PutUint32(receipt[8:12], uint32(delivered))
			binary.LittleEndian.PutUint32(receipt[12:16], uint32(duplicates))
			binary.LittleEndian.PutUint64(receipt[16:24], deliveredChecksum)
			copy(receipt[24:], bitmap)
			if err := p.write(receipt); err != nil {
				return err
			}
			ack := []byte{0}
			if err := p.read(ack); err != nil {
				return err
			}
			if ack[0] != 0x7f {
				return fmt.Errorf("invalid OOB ack")
			}
			r.OOB = &oobResult{
				Count: iterations, PayloadBytes: size, MaxPayloadBytes: oobMax,
				Delivered: delivered, Duplicates: duplicates, Bitmap: hex.EncodeToString(bitmap),
				DeliveredChecksum: deliveredChecksum, QuietWindowMS: oobQuietMS, SendNS: 0,
			}
		} else {
			started := time.Now()
			sendStarted := started
			for i := 0; i < iterations; i++ {
				oobFillPayload(payload, i)
				if err := conn.SendOOB(payload); err != nil {
					return err
				}
			}
			sendNS := time.Since(sendStarted).Nanoseconds()
			if err := p.write([]byte{0x7d}); err != nil {
				return err
			}
			receipt := make([]byte, oobReceiptHeader+bitmapLen)
			if err := p.read(receipt); err != nil {
				return err
			}
			elapsed := time.Since(started).Nanoseconds()
			if binary.LittleEndian.Uint32(receipt[0:4]) != oobMagic {
				return fmt.Errorf("invalid OOB receipt magic")
			}
			if binary.LittleEndian.Uint32(receipt[4:8]) != uint32(iterations) {
				return fmt.Errorf("invalid OOB receipt count")
			}
			delivered := int(binary.LittleEndian.Uint32(receipt[8:12]))
			duplicates := int(binary.LittleEndian.Uint32(receipt[12:16]))
			deliveredChecksum := binary.LittleEndian.Uint64(receipt[16:24])
			bitmap := append([]byte(nil), receipt[24:]...)
			if delivered < 0 || delivered > iterations {
				return fmt.Errorf("invalid OOB delivered")
			}
			countBits := 0
			for _, b := range bitmap {
				countBits += bits.OnesCount8(b)
			}
			if countBits != delivered {
				return fmt.Errorf("invalid OOB bitmap count")
			}
			if iterations%8 != 0 {
				usedMask := byte((1 << uint(iterations%8)) - 1)
				if bitmap[len(bitmap)-1]&^usedMask != 0 {
					return fmt.Errorf("invalid OOB bitmap tail")
				}
			}
			var expectedChecksum uint64
			for index := 0; index < iterations; index++ {
				if bitmap[index/8]&(1<<uint(index%8)) != 0 {
					expectedChecksum += oobPayloadChecksum(index, size)
				}
			}
			if deliveredChecksum != expectedChecksum {
				return fmt.Errorf("invalid OOB receipt checksum")
			}
			r.ElapsedNS = elapsed
			r.OOB = &oobResult{
				Count: iterations, PayloadBytes: size, MaxPayloadBytes: oobMax,
				Delivered: delivered, Duplicates: duplicates, Bitmap: hex.EncodeToString(bitmap),
				DeliveredChecksum: deliveredChecksum, QuietWindowMS: oobQuietMS, SendNS: sendNS,
			}
			if err := p.write([]byte{0x7f}); err != nil {
				return err
			}
		}
	}
	// Explicit application barrier substitutes for native authenticated close.
	// It is untimed; keep both endpoints alive for the same 500 ms drain period.
	if err := byteExchange(p, !server, 0x6f); err != nil {
		return err
	}
	time.Sleep(500 * time.Millisecond)
	runtime.ReadMemStats(&after)
	stats := kcp.DefaultSnmp.Copy()
	r.SentBytes, r.SentDatagrams = stats.OutBytes, stats.OutPkts
	r.ReceivedBytes, r.ReceivedDatagrams = stats.InBytes+28*stats.InPkts, stats.InPkts
	r.Retransmits = stats.RetransSegs
	r.Allocations, r.AllocatedBytes, r.HeapBytes = after.Mallocs-before.Mallocs, after.TotalAlloc-before.TotalAlloc, after.HeapAlloc
	return json.NewEncoder(os.Stdout).Encode(r)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
