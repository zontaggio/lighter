package app

import (
	"runtime/debug"
	"sync"
	"time"
)

func stack() string { return string(debug.Stack()) }

// Message tells the open pages of a team that something changed.
type Message struct {
	User *int64 `json:"-"`
	Team int64  `json:"-"`
	Type string `json:"type"`
	UUID string `json:"uuid,omitempty"`
	Data any    `json:"data,omitempty"`
}

type subscriber struct {
	team int64
	user *int64
}

// Hub sends live messages inside the process. It replaces Redis pub/sub and the WebSocket server.
type Hub struct {
	mu   sync.RWMutex
	subs map[chan Message]subscriber
}

func NewHub() *Hub { return &Hub{subs: map[chan Message]subscriber{}} }

// Subscribe returns the messages of one team. Call the function to stop.
func (h *Hub) Subscribe(team int64) (<-chan Message, func()) {
	return h.subscribe(subscriber{team: team})
}

func (h *Hub) SubscribeUser(team, user int64) (<-chan Message, func()) {
	return h.subscribe(subscriber{team: team, user: &user})
}

func (h *Hub) subscribe(who subscriber) (<-chan Message, func()) {
	ch := make(chan Message, 32)
	h.mu.Lock()
	h.subs[ch] = who
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}

// Send never blocks: a page that does not keep up misses messages and loads the state again on the next one.
func (h *Hub) Send(m Message) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for ch, who := range h.subs {
		if m.User == nil && who.team == m.Team || m.User != nil && who.user != nil && *who.user == *m.User {
			select {
			case ch <- m:
			default:
			}
		}
	}
}

// Limiter counts events in fixed windows and keeps short-lived marks. It replaces the cache store.
type Limiter struct {
	mu   sync.Mutex
	hits map[string]*window
	next time.Time
}

type window struct {
	count int
	until time.Time
}

func NewLimiter() *Limiter { return &Limiter{hits: map[string]*window{}} }

// Hit counts one event and returns the count in the window and the time until the window ends.
func (l *Limiter) Hit(key string, period time.Duration) (int, time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.After(l.next) {
		for k, w := range l.hits {
			if now.After(w.until) {
				delete(l.hits, k)
			}
		}
		l.next = now.Add(time.Minute)
	}
	w := l.hits[key]
	if w == nil || !now.Before(w.until) {
		w = &window{until: now.Add(period)}
		l.hits[key] = w
	}
	w.count++
	return w.count, w.until.Sub(now)
}

// Once is true for the first call with the key in the period.
func (l *Limiter) Once(key string, period time.Duration) bool {
	n, _ := l.Hit(key, period)
	return n == 1
}

// Left returns the time until the window of the key ends, or zero.
func (l *Limiter) Left(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.hits[key]; w != nil {
		return max(0, time.Until(w.until))
	}
	return 0
}

func (l *Limiter) Clear(key string) { l.mu.Lock(); delete(l.hits, key); l.mu.Unlock() }
