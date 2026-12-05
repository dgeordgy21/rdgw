package main

import (
	"errors"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const maxWebSocketMessageSize = 16 * 1024 * 1024 // 16 MiB

type websock struct {
	Conn         *websocket.Conn
	Buffer       []byte
	lastResponse atomic.Int64
	writeMu      sync.Mutex
	done         chan struct{}
	closeOnce    sync.Once
}

func (sock *websock) writeMessage(msgType int, data []byte) error {
	sock.writeMu.Lock()
	defer sock.writeMu.Unlock()

	select {
	case <-sock.done:
		return errors.New("websocket closed")
	default:
	}

	_ = sock.Conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return sock.Conn.WriteMessage(msgType, data)
}

func (sock *websock) keepAlive(timeout time.Duration) {
	sock.lastResponse.Store(time.Now().UnixNano())
	sock.Conn.SetPongHandler(func(msg string) error {
		sock.lastResponse.Store(time.Now().UnixNano())
		return nil
	})

	go func() {
		ticker := time.NewTicker(timeout / 3)
		defer ticker.Stop()

		for {
			select {
			case <-sock.done:
				return
			case <-ticker.C:
				if err := sock.writeMessage(websocket.PingMessage, []byte("keepalive")); err != nil {
					_ = sock.Close()
					return
				}
				last := time.Unix(0, sock.lastResponse.Load())
				if time.Since(last) > timeout {
					log.Println("websocket keepalive timeout")
					_ = sock.Close()
					return
				}
			}
		}
	}()
}

func newWebSock(w http.ResponseWriter, r *http.Request) *websock {
	upgrader := websocket.Upgrader{}
	r.Method = http.MethodGet
	c, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("websocket upgrade error: %v", err)
		return nil
	}
	c.SetReadLimit(maxWebSocketMessageSize)

	sock := &websock{
		Conn: c,
		done: make(chan struct{}),
	}
	sock.lastResponse.Store(time.Now().UnixNano())

	c.SetPingHandler(func(msg string) error {
		return sock.writeMessage(websocket.PongMessage, []byte(msg))
	})
	sock.keepAlive(60 * time.Second)
	return sock
}

func (sock *websock) Read(p []byte) (int, error) {
	if len(sock.Buffer) == 0 {
		_, message, err := sock.Conn.ReadMessage()
		if err != nil {
			return 0, err
		}
		sock.lastResponse.Store(time.Now().UnixNano())
		sock.Buffer = message
	}
	n := copy(p, sock.Buffer)
	if n == len(sock.Buffer) {
		sock.Buffer = nil
	} else {
		sock.Buffer = sock.Buffer[n:]
	}
	return n, nil
}

func (sock *websock) Write(b []byte) (int, error) {
	if err := sock.writeMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (sock *websock) Close() error {
	var err error
	sock.closeOnce.Do(func() {
		close(sock.done)
		err = sock.Conn.Close()
	})
	return err
}
