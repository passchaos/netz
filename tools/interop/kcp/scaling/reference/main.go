// Concurrent byte-verified echo over the unmodified pinned kcp-go public API.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	kcp "github.com/xtaci/kcp-go/v5"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"time"
)

func write(c *kcp.UDPSession, data []byte) error {
	if err := c.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	for len(data) > 0 {
		n, err := c.Write(data)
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
func read(c *kcp.UDPSession, data []byte) error {
	if err := c.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	_, err := io.ReadFull(c, data)
	return err
}
func configure(c *kcp.UDPSession) error {
	c.SetStreamMode(true)
	c.SetWindowSize(256, 256)
	c.SetNoDelay(1, 10, 2, 0)
	c.SetACKNoDelay(true)
	c.SetWriteDelay(false)
	if !c.SetMtu(1280) {
		return fmt.Errorf("MTU rejected")
	}
	return nil
}
func fill(data []byte, id, sequence int) {
	for index := range data {
		data[index] = byte(index*17 + id*13 + 3)
	}
	binary.LittleEndian.PutUint64(data[:8], uint64(sequence))
}

type result struct {
	Protocol    string `json:"protocol"`
	Role        string `json:"role"`
	Connections int    `json:"connections"`
	Iterations  int    `json:"iterations"`
	Payload     int    `json:"payload_bytes"`
	Total       int    `json:"total_bytes"`
	Checksum    uint64 `json:"checksum"`
	Elapsed     int64  `json:"elapsed_ns"`
	P50         int64  `json:"p50_ns"`
	P99         int64  `json:"p99_ns"`
	Sent        uint64 `json:"sent_bytes"`
	Received    uint64 `json:"received_bytes"`
}

func run() error {
	if len(os.Args) != 9 {
		return fmt.Errorf("role port count iterations payload fec shared executors required")
	}
	role := os.Args[1]
	if role != "server" && role != "client" {
		return fmt.Errorf("invalid role")
	}
	values := make([]int, 7)
	for i := range values {
		n, err := strconv.Atoi(os.Args[i+2])
		if err != nil {
			return err
		}
		values[i] = n
	}
	port, count, iterations, payload, fec, executors := values[0], values[1], values[2], values[3], values[4], values[6]
	if port < 1 || port > 65535 || count < 1 || count > 1024 || iterations < 1 || iterations > 10000 || payload < 8 || payload > 32768 || fec < 0 || fec > 1 || executors < 1 || executors > 16 {
		return fmt.Errorf("invalid parameters")
	}
	runtime.GOMAXPROCS(executors)
	block, err := kcp.NewAESGCMCrypt(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		return err
	}
	data, parity := 0, 0
	if fec == 1 {
		data, parity = 10, 3
	}
	samples := make([]int64, count*iterations)
	sums := make([]uint64, count)
	ready := make(chan struct{}, count)
	completed := make(chan struct{}, count)
	start := make(chan struct{})
	errors := make(chan error, count)
	var workers sync.WaitGroup
	serverWorker := func(c *kcp.UDPSession) error {
		defer c.Close()
		if err := configure(c); err != nil {
			return err
		}
		descriptor := make([]byte, 16)
		if err := read(c, descriptor); err != nil {
			return err
		}
		id := int(binary.LittleEndian.Uint32(descriptor[:4]))
		if id >= count || int(binary.LittleEndian.Uint32(descriptor[4:8])) != iterations || int(binary.LittleEndian.Uint32(descriptor[8:12])) != payload || binary.LittleEndian.Uint32(descriptor[12:]) != 0x4b435053 {
			return fmt.Errorf("invalid descriptor")
		}
		if err := write(c, descriptor); err != nil {
			return err
		}
		goByte := make([]byte, 1)
		if err := read(c, goByte); err != nil {
			return err
		}
		if goByte[0] != 0x56 {
			return fmt.Errorf("invalid start")
		}
		buffer, expected := make([]byte, payload), make([]byte, payload)
		for sequence := 0; sequence < iterations; sequence++ {
			fill(expected, id, sequence)
			if err := read(c, buffer); err != nil {
				return err
			}
			if !bytes.Equal(buffer, expected) {
				return fmt.Errorf("payload mismatch")
			}
			for _, b := range buffer {
				sums[id] += uint64(b)
			}
			if err := write(c, buffer); err != nil {
				return err
			}
		}
		if err := read(c, goByte); err != nil {
			return err
		}
		if goByte[0] != 0x7f {
			return fmt.Errorf("invalid done")
		}
		receipt := make([]byte, 16)
		binary.LittleEndian.PutUint64(receipt[:8], uint64(iterations*payload))
		binary.LittleEndian.PutUint64(receipt[8:], sums[id])
		if err := write(c, receipt); err != nil {
			return err
		}
		if err := read(c, goByte); err != nil {
			return err
		}
		if goByte[0] != 0x6f {
			return fmt.Errorf("invalid receipt ack")
		}
		time.Sleep(500 * time.Millisecond)
		return nil
	}
	clientWorker := func(id int) error {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return err
		}
		defer udp.Close()
		if err := udp.SetReadBuffer(4 * 1024 * 1024); err != nil {
			return err
		}
		c, err := kcp.NewConn4(uint32(id+1), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, block, data, parity, false, udp)
		if err != nil {
			return err
		}
		defer c.Close()
		if err := configure(c); err != nil {
			return err
		}
		descriptor := make([]byte, 16)
		binary.LittleEndian.PutUint32(descriptor[:4], uint32(id))
		binary.LittleEndian.PutUint32(descriptor[4:8], uint32(iterations))
		binary.LittleEndian.PutUint32(descriptor[8:12], uint32(payload))
		binary.LittleEndian.PutUint32(descriptor[12:], 0x4b435053)
		if err := write(c, descriptor); err != nil {
			return err
		}
		ack := make([]byte, 16)
		if err := read(c, ack); err != nil {
			return err
		}
		if !bytes.Equal(descriptor, ack) {
			return fmt.Errorf("ready mismatch")
		}
		ready <- struct{}{}
		<-start
		buffer, out := make([]byte, payload), make([]byte, payload)
		if err := write(c, []byte{0x56}); err != nil {
			return err
		}
		for sequence := 0; sequence < iterations; sequence++ {
			fill(buffer, id, sequence)
			started := time.Now()
			if err := write(c, buffer); err != nil {
				return err
			}
			if err := read(c, out); err != nil {
				return err
			}
			if !bytes.Equal(buffer, out) {
				return fmt.Errorf("payload mismatch")
			}
			samples[id*iterations+sequence] = time.Since(started).Nanoseconds()
			for _, b := range out {
				sums[id] += uint64(b)
			}
		}
		if err := write(c, []byte{0x7f}); err != nil {
			return err
		}
		receipt := make([]byte, 16)
		if err := read(c, receipt); err != nil {
			return err
		}
		if binary.LittleEndian.Uint64(receipt[:8]) != uint64(iterations*payload) || binary.LittleEndian.Uint64(receipt[8:]) != sums[id] {
			return fmt.Errorf("receipt mismatch")
		}
		completed <- struct{}{}
		if err := write(c, []byte{0x6f}); err != nil {
			return err
		}
		time.Sleep(500 * time.Millisecond)
		return nil
	}
	elapsed := int64(0)
	if role == "server" {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			return err
		}
		defer udp.Close()
		if err := udp.SetReadBuffer(4 * 1024 * 1024); err != nil {
			return err
		}
		listener, err := kcp.ServeConn(block, data, parity, udp)
		if err != nil {
			return err
		}
		defer listener.Close()
		listener.SetReadDeadline(time.Now().Add(30 * time.Second))
		for i := 0; i < count; i++ {
			c, err := listener.AcceptKCP()
			if err != nil {
				return err
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				if err := serverWorker(c); err != nil {
					errors <- err
				}
			}()
		}
	} else {
		for id := 0; id < count; id++ {
			workers.Add(1)
			go func() {
				defer workers.Done()
				if err := clientWorker(id); err != nil {
					errors <- err
				}
			}()
		}
		for i := 0; i < count; i++ {
			select {
			case <-ready:
			case err := <-errors:
				return err
			case <-time.After(30 * time.Second):
				return fmt.Errorf("ready timeout")
			}
		}
		started := time.Now()
		close(start)
		for i := 0; i < count; i++ {
			select {
			case <-completed:
			case err := <-errors:
				return err
			case <-time.After(120 * time.Second):
				return fmt.Errorf("completion timeout")
			}
		}
		elapsed = time.Since(started).Nanoseconds()
	}
	workers.Wait()
	select {
	case err := <-errors:
		return err
	default:
	}
	var checksum uint64
	for _, sum := range sums {
		checksum += sum
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	stats := kcp.DefaultSnmp.Copy()
	r := result{Protocol: "go", Role: role, Connections: count, Iterations: iterations, Payload: payload, Total: count * iterations * payload, Checksum: checksum, Elapsed: elapsed, Sent: stats.OutBytes, Received: stats.InBytes + 28*stats.InPkts}
	if role == "client" {
		r.P50, r.P99 = samples[(len(samples)-1)/2], samples[(len(samples)*99+99)/100-1]
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
