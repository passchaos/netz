package main

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
)

func repeat(value byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = value
	}
	return out
}
func signHandshake(packet, psk []byte) {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("netz kcp handshake v1"))
	mac.Write(packet[:len(packet)-32])
	copy(packet[len(packet)-32:], mac.Sum(nil))
}
func generateHandshake() {
	psk := repeat(0x42)
	client, err := ecdh.X25519().NewPrivateKey(repeat(0x11))
	if err != nil {
		panic(err)
	}
	server, err := ecdh.X25519().NewPrivateKey(repeat(0x34))
	if err != nil {
		panic(err)
	}
	hello := make([]byte, 124)
	copy(hello, []byte{'N', 'K', 1, 0x80})
	binary.LittleEndian.PutUint64(hello[4:12], 42)
	binary.LittleEndian.PutUint32(hello[12:16], 7)
	copy(hello[16:48], repeat(0x12))
	copy(hello[48:80], client.PublicKey().Bytes())
	params := make([]byte, 12)
	binary.LittleEndian.PutUint16(params[0:2], 1280)
	binary.LittleEndian.PutUint16(params[2:4], 256)
	params[4] = 2
	params[7] = 1
	binary.LittleEndian.PutUint16(params[8:10], 16)
	binary.LittleEndian.PutUint16(params[10:12], 1)
	copy(hello[80:92], params)
	signHandshake(hello, psk)
	cookie := make([]byte, 172)
	copy(cookie, hello[:92])
	cookie[3] = 0x81
	copy(cookie[92:104], params)
	binary.LittleEndian.PutUint32(cookie[104:108], 10)
	mac := hmac.New(sha256.New, repeat(0x23))
	mac.Write([]byte("netz kcp return address v1"))
	mac.Write(cookie[4:108])
	mac.Write([]byte{4, 127, 0, 0, 1, 0x30, 0x39})
	copy(cookie[108:140], mac.Sum(nil))
	signHandshake(cookie, psk)
	finish := append([]byte(nil), cookie...)
	finish[3] = 0x82
	signHandshake(finish, psk)
	accepted := make([]byte, 200)
	copy(accepted, finish[:104])
	accepted[3] = 0x83
	copy(accepted[104:136], repeat(0x35))
	copy(accepted[136:168], server.PublicKey().Bytes())
	signHandshake(accepted, psk)
	shared, err := server.ECDH(client.PublicKey())
	if err != nil {
		panic(err)
	}
	salt := sha256.Sum256(accepted[:168])
	input := append(append([]byte(nil), psk...), shared...)
	master, err := hkdf.Key(sha256.New, input, salt[:], "netz kcp connection master v1", 32)
	if err != nil {
		panic(err)
	}
	values := map[string]string{"hello": hex.EncodeToString(hello), "cookie": hex.EncodeToString(cookie), "finish": hex.EncodeToString(finish), "accepted": hex.EncodeToString(accepted), "master": hex.EncodeToString(master)}
	if err := json.NewEncoder(os.Stdout).Encode(values); err != nil {
		panic(err)
	}
}
