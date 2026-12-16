// Byte-verified application workload over the pinned, unmodified kcp-go UDP API.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/juju/ratelimit"
	kcp "github.com/xtaci/kcp-go/v5"
)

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
	ReceivedBytesKind string `json:"received_bytes_kind"`
	Allocations       uint64 `json:"go_allocations_workload_and_drain"`
	AllocatedBytes    uint64 `json:"go_allocated_bytes_workload_and_drain"`
	HeapBytes         uint64 `json:"go_heap_bytes_after_drain"`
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
	if mode != "echo" && mode != "bulk" {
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
	} else {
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
