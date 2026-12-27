package main

import (
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

type clientBucket struct {
	last   time.Time
	debt   time.Duration
	active int
}

type apacheShield struct {
	mu          sync.Mutex
	clients     map[netip.Addr]clientBucket
	active      int
	nextCleanup time.Time
}

func (s *apacheShield) begin(ip netip.Addr, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !now.Before(s.nextCleanup) {
		for key, client := range s.clients {
			if client.active == 0 && now.Sub(client.last) >= time.Minute {
				delete(s.clients, key)
			}
		}
		s.nextCleanup = now.Add(time.Minute)
	}

	client, known := s.clients[ip]
	if s.active >= 12 || client.active >= 4 || (!known && len(s.clients) >= 16384) {
		return false
	}
	client.debt = max(0, client.debt-now.Sub(client.last))
	if client.debt >= 9*500*time.Millisecond {
		return false
	}
	client.debt += 500 * time.Millisecond
	client.last = now
	client.active++
	s.clients[ip] = client
	s.active++
	return true
}

func (s *apacheShield) end(ip netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	client := s.clients[ip]
	client.active--
	s.clients[ip] = client
	s.active--
}

func (d *dashboardWeb) authFailure(w http.ResponseWriter, r *http.Request) {
	if d.apache == nil {
		w.Header().Set("X-Dashboard-Auth-Failure", "1")
		return
	}
	ip, _ := netip.ParseAddr(r.Header.Get("X-Dashboard-Client"))
	fmt.Print(authFailureLine(ip.Unmap(), r.Method, r.URL.EscapedPath(), time.Now()))
}

func authFailureLine(ip netip.Addr, method, route string, now time.Time) string {
	return fmt.Sprintf("%s - - [%s] \"%s %s\" 401 0\n", ip, now.Format("02/Jan/2006:15:04:05 -0700"), method, route)
}
