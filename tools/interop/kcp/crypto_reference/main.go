package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/crypto/chacha20poly1305"
	"os"
)

type Vector struct {
	Suite       int    `json:"suite"`
	Compact     bool   `json:"compact,omitempty"`
	MtuCapacity bool   `json:"mtu_capacity,omitempty"`
	Client      string `json:"client"`
	Server      string `json:"server"`
	Packet      string `json:"packet"`
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "handshake" {
		generateHandshake()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "handshake_cases" {
		generateHandshakeCases()
		return
	}
	psk := make([]byte, 32)
	salt := make([]byte, 64)
	for i := range psk {
		psk[i] = 0x42
		salt[i] = 0x11
		salt[i+32] = 0x22
	}
	vectors := []Vector{}
	for suite := 1; suite <= 3; suite++ {
		info := make([]byte, 32)
		copy(info, "netz kcp traffic v1")
		binary.LittleEndian.PutUint64(info[20:28], 42)
		info[28] = byte(suite)
		client, err := hkdf.Key(sha256.New, psk, salt, string(info), 32)
		if err != nil {
			panic(err)
		}
		info[19] = 1
		server, err := hkdf.Key(sha256.New, psk, salt, string(info), 32)
		if err != nil {
			panic(err)
		}
		var aead cipher.AEAD
		if suite == 3 {
			aead, err = chacha20poly1305.New(client)
		} else {
			key := client
			if suite == 1 {
				key = key[:16]
			}
			var block cipher.Block
			block, err = aes.NewCipher(key)
			if err == nil {
				aead, err = cipher.NewGCM(block)
			}
		}
		if err != nil {
			panic(err)
		}
		for layout := 0; layout < 4; layout++ {
			compact := layout == 1 || layout == 3
			mtuCapacity := layout >= 2
			var header []byte
			if compact {
				header = make([]byte, 17)
				header[0] = 0x21
				if mtuCapacity {
					header[0] |= 0x40
				}
				header[1] = 42
			} else {
				header = make([]byte, 28)
				copy(header, []byte{'N', 'K', 1, 1})
				binary.LittleEndian.PutUint64(header[4:12], 42)
				if mtuCapacity {
					header[3] = 5
					binary.LittleEndian.PutUint32(header[24:28], 0x4d540000)
				}
			}
			plaintext := []byte("packet fixture")
			if mtuCapacity && !compact {
				plaintext = []byte{'N', 'K', 'C', 'A', 'P', 0, 2, 0}
			}
			packet := aead.Seal(header, make([]byte, 12), plaintext, header)
			vectors = append(vectors, Vector{Suite: suite, Compact: compact, MtuCapacity: mtuCapacity, Client: hex.EncodeToString(client), Server: hex.EncodeToString(server), Packet: hex.EncodeToString(packet)})
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(vectors); err != nil {
		panic(err)
	}
}
