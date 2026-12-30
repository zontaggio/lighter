package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The server sends back what it gets, in frames of all three length forms, with a ping between them.
func TestTunnel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" || len(r.Header.Get("Sec-WebSocket-Key")) != 24 {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		conn, in, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		for {
			head := make([]byte, 2)
			if _, err := io.ReadFull(in, head); err != nil {
				return
			}
			size := int(head[1] & 0x7f)
			if size == 126 {
				var n uint16
				binary.Read(in, binary.BigEndian, &n)
				size = int(n)
			}
			data := make([]byte, 4+size)
			io.ReadFull(in, data)
			for i := range data[4:] {
				data[4+i] ^= data[i%4]
			}
			if head[0] != 0x82 { // the answer to the ping, or the end
				continue
			}
			conn.Write([]byte{0x89, 2, 'h', 'i'})
			data = data[4:]
			switch {
			case size < 126:
				conn.Write(append([]byte{0x82, byte(size)}, data...))
			case size < 30000:
				conn.Write(append(binary.BigEndian.AppendUint16([]byte{0x82, 126}, uint16(size)), data...))
			default:
				conn.Write(append(binary.BigEndian.AppendUint64([]byte{0x82, 127}, uint64(size)), data...))
			}
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := tunnel(ctx, server.URL)
	cancel() // the end of the time limit must not close the connection
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 125, 126, 5000, 32000, 200000} {
		sent, got := make([]byte, size), make([]byte, size)
		rand.Read(sent)
		go conn.Write(sent)
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(sent, got) {
			t.Fatal(size, "bytes came back wrong", err)
		}
	}
	conn.Close()
	if _, err := tunnel(context.Background(), server.URL+"/%zz"); err == nil {
		t.Error("a wrong address gave no error")
	}
	refused := httptest.NewServer(http.NotFoundHandler())
	defer refused.Close()
	if _, err := tunnel(context.Background(), refused.URL); err == nil || err.Error() != "the Cloudflare tunnel answered 404 Not Found" {
		t.Error(err)
	}
}
