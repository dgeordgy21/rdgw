package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidConnID      = errors.New("invalid Rdg-Connection-Id")
	ErrSessionNotFound    = errors.New("session not found")
	ErrSessionAlreadyUsed = errors.New("inbound stream already attached to session")
	ErrSessionOwner       = errors.New("session owner mismatch")
)

type httpsock struct {
	ID        string
	Owner     string
	IN        io.ReadCloser
	OUT       http.ResponseWriter
	inClaimed bool
	writeMu   sync.Mutex
	done      chan struct{}
	once      sync.Once
}

func newHttpSock(id, owner string, out http.ResponseWriter) *httpsock {
	return &httpsock{
		ID:    id,
		Owner: owner,
		OUT:   out,
		done:  make(chan struct{}),
	}
}

func isValidConnID(id string) bool {
	if len(id) < 16 || len(id) > 128 {
		return false
	}
	return !strings.ContainsAny(id, " \t\r\n\x00")
}

func (sock *httpsock) Write(b []byte) (int, error) {
	sock.writeMu.Lock()
	defer sock.writeMu.Unlock()

	select {
	case <-sock.done:
		return 0, errors.New("http socket closed")
	default:
	}

	size, err := sock.OUT.Write(b)
	if err == nil {
		if flusher, ok := sock.OUT.(http.Flusher); ok {
			flusher.Flush()
		}
	}
	return size, err
}

func (sock *httpsock) Close() error {
	var closeErr error
	sock.once.Do(func() {
		if sock.IN != nil {
			closeErr = sock.IN.Close()
		}
		close(sock.done)
	})
	return closeErr
}

func (sock *httpsock) Done() <-chan struct{} {
	return sock.done
}

type sessionWaiter struct {
	ch   chan struct{}
	refs int
}

type SessionManager struct {
	mu       sync.Mutex
	sessions map[string]*httpsock
	waiters  map[string]*sessionWaiter
}

func NewSessionManager() *SessionManager {
	return &SessionManager{
		sessions: make(map[string]*httpsock),
		waiters:  make(map[string]*sessionWaiter),
	}
}

func (sm *SessionManager) Register(sock *httpsock) error {
	if !isValidConnID(sock.ID) {
		return ErrInvalidConnID
	}

	sm.mu.Lock()
	defer sm.mu.Unlock()

	if _, exists := sm.sessions[sock.ID]; exists {
		return errors.New("session already exists")
	}
	sm.sessions[sock.ID] = sock
	if w, ok := sm.waiters[sock.ID]; ok {
		close(w.ch)
		delete(sm.waiters, sock.ID)
	}
	return nil
}

func (sm *SessionManager) Remove(id string) {
	sm.mu.Lock()
	sock, ok := sm.sessions[id]
	if ok {
		delete(sm.sessions, id)
	}
	sm.mu.Unlock()

	if ok {
		_ = sock.Close()
	}
}

func (sm *SessionManager) releaseWaiter(id string, w *sessionWaiter) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	w.refs--
	if w.refs <= 0 {
		if cur, ok := sm.waiters[id]; ok && cur == w {
			delete(sm.waiters, id)
		}
	}
}

// ClaimIn atomically binds a single RDG_IN_DATA stream to an authenticated RDG_OUT_DATA session.
// If owner is non-empty, it must match the RDG_OUT_DATA session owner.
func (sm *SessionManager) ClaimIn(ctx context.Context, id, owner string, timeout time.Duration) (*httpsock, error) {
	if !isValidConnID(id) {
		return nil, ErrInvalidConnID
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	for {
		sm.mu.Lock()
		if sock, ok := sm.sessions[id]; ok {
			if owner != "" && sock.Owner != owner {
				sm.mu.Unlock()
				return nil, ErrSessionOwner
			}
			if sock.inClaimed {
				sm.mu.Unlock()
				return nil, ErrSessionAlreadyUsed
			}
			sock.inClaimed = true
			sm.mu.Unlock()
			return sock, nil
		}
		w, ok := sm.waiters[id]
		if !ok {
			w = &sessionWaiter{ch: make(chan struct{})}
			sm.waiters[id] = w
		}
		w.refs++
		sm.mu.Unlock()

		select {
		case <-w.ch:
			sm.releaseWaiter(id, w)
			continue
		case <-deadline.C:
			sm.releaseWaiter(id, w)
			return nil, ErrSessionNotFound
		case <-ctx.Done():
			sm.releaseWaiter(id, w)
			return nil, ctx.Err()
		}
	}
}
