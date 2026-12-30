package remote

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// tunnel connects through a Cloudflare tunnel, as "cloudflared access ssh" does: the bytes of SSH go in the binary
// messages of a WebSocket at the host name of the tunnel.
func tunnel(ctx context.Context, url string) (net.Conn, error) {
	key := make([]byte, 16)
	rand.Read(key)
	long, cancel := context.WithCancel(context.Background()) // the time limit of ctx is only for the connection
	stop := context.AfterFunc(ctx, cancel)
	r, err := http.NewRequestWithContext(long, "GET", url, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	for k, v := range map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": base64.StdEncoding.EncodeToString(key)} {
		r.Header.Set(k, v)
	}
	res, err := tunnels.RoundTrip(r)
	stop()
	if err != nil {
		cancel()
		return nil, err
	}
	body, ok := res.Body.(io.ReadWriteCloser)
	if res.StatusCode != http.StatusSwitchingProtocols || !ok {
		res.Body.Close()
		cancel()
		return nil, fmt.Errorf("the Cloudflare tunnel answered %s", res.Status)
	}
	socket := &socket{conn: body, in: bufio.NewReader(body)}
	ours, theirs := net.Pipe()
	go func() { io.Copy(theirs, socket); theirs.Close(); cancel() }()
	go func() { io.Copy(socket, theirs); socket.frame(8, nil); body.Close(); cancel() }()
	return ours, nil
}

// WebSocket needs HTTP/1.1.
var tunnels = &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second, Protocols: func() *http.Protocols { p := new(http.Protocols); p.SetHTTP1(true); return p }()}

// socket is the client side of a WebSocket as a stream of bytes.
type socket struct {
	conn io.Writer
	in   *bufio.Reader
	left int64 // of the message that is read now
	mu   sync.Mutex
}

func (s *socket) Read(b []byte) (int, error) {
	for s.left == 0 {
		var head [2]byte
		if _, err := io.ReadFull(s.in, head[:]); err != nil {
			return 0, err
		}
		size := int64(head[1] & 0x7f)
		switch size {
		case 126:
			var n uint16
			if err := binary.Read(s.in, binary.BigEndian, &n); err != nil {
				return 0, err
			}
			size = int64(n)
		case 127:
			if err := binary.Read(s.in, binary.BigEndian, &size); err != nil {
				return 0, err
			}
		}
		if head[1]&0x80 != 0 || size < 0 {
			return 0, errors.New("the Cloudflare tunnel sent a wrong frame")
		}
		if op := head[0] & 0xf; op < 8 {
			s.left = size
			continue
		} else if op == 8 {
			return 0, io.EOF
		} else if payload := make([]byte, min(size, 125)); size > 125 {
			return 0, errors.New("the Cloudflare tunnel sent a wrong frame")
		} else if _, err := io.ReadFull(s.in, payload); err != nil {
			return 0, err
		} else if op == 9 {
			if err := s.frame(10, payload); err != nil {
				return 0, err
			}
		}
	}
	n, err := s.in.Read(b[:min(int64(len(b)), s.left)])
	s.left -= int64(n)
	return n, err
}

func (s *socket) Write(b []byte) (int, error) { return len(b), s.frame(2, b) }

func (s *socket) frame(op byte, payload []byte) error {
	b := []byte{0x80 | op}
	switch n := len(payload); {
	case n < 126:
		b = append(b, 0x80|byte(n))
	case n < 1<<16:
		b = binary.BigEndian.AppendUint16(append(b, 0x80|126), uint16(n))
	default:
		b = binary.BigEndian.AppendUint64(append(b, 0x80|127), uint64(n))
	}
	mask := make([]byte, 4)
	rand.Read(mask)
	b = append(b, mask...)
	for i, c := range payload {
		b = append(b, c^mask[i%4])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.conn.Write(b)
	return err
}
