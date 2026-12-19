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

type HandshakeCase struct {
	Suite            int    `json:"suite"`
	ClientParameters string `json:"client_parameters"`
	ServerParameters string `json:"server_parameters"`
	Hello            string `json:"hello"`
	Cookie           string `json:"cookie"`
	Finish           string `json:"finish"`
	Accepted         string `json:"accepted"`
	Master           string `json:"master"`
}

func parameters(mtu, window uint16, suite, fecData, fecParity byte, stream, datagrams bool, ackThreshold, ackDelay uint16) []byte {
	out := make([]byte, 12)
	binary.LittleEndian.PutUint16(out[0:2], mtu)
	binary.LittleEndian.PutUint16(out[2:4], window)
	out[4] = suite
	out[5] = fecData
	out[6] = fecParity
	if stream {
		out[7] |= 1
	}
	if datagrams {
		out[7] |= 2
	}
	binary.LittleEndian.PutUint16(out[8:10], ackThreshold)
	binary.LittleEndian.PutUint16(out[10:12], ackDelay)
	return out
}

func makeHandshakeCase(suite int, clientParams, serverParams []byte) HandshakeCase {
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
	copy(hello[80:92], clientParams)
	signHandshake(hello, psk)
	cookie := make([]byte, 172)
	copy(cookie, hello[:92])
	cookie[3] = 0x81
	copy(cookie[92:104], serverParams)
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
	return HandshakeCase{
		Suite:            suite,
		ClientParameters: hex.EncodeToString(clientParams),
		ServerParameters: hex.EncodeToString(serverParams),
		Hello:            hex.EncodeToString(hello),
		Cookie:           hex.EncodeToString(cookie),
		Finish:           hex.EncodeToString(finish),
		Accepted:         hex.EncodeToString(accepted),
		Master:           hex.EncodeToString(master),
	}
}

func generateHandshakeCases() {
	cases := []HandshakeCase{}
	base1 := parameters(1280, 256, 1, 0, 0, true, false, 16, 1)
	cases = append(cases, makeHandshakeCase(1, base1, base1))
	base2 := parameters(1200, 128, 2, 10, 3, false, true, 1, 0)
	cases = append(cases, makeHandshakeCase(2, base2, base2))
	base3 := parameters(900, 512, 3, 0, 0, true, false, 8192, 5000)
	cases = append(cases, makeHandshakeCase(3, base3, base3))
	client4 := parameters(1280, 256, 2, 10, 3, true, true, 16, 1)
	server4 := parameters(1100, 128, 2, 10, 3, true, true, 1, 0)
	cases = append(cases, makeHandshakeCase(2, client4, server4))
	if err := json.NewEncoder(os.Stdout).Encode(cases); err != nil {
		panic(err)
	}
}
