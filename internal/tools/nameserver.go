package tools

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// AnswersForZone reports whether the DNS server at addr ("ip:port") answers authoritatively for
// zone: it is asked for the zone's SOA record without recursion and must return it with the
// "authoritative answer" flag set. A scan only sends a domain's queries to servers that pass, so a
// name server that is listed but broken, or one that merely forwards, is never relied on.
func AnswersForZone(ctx context.Context, addr, zone string, timeout time.Duration) bool {
	name, err := dnsmessage.NewName(zone + ".")
	if err != nil {
		return false
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: false},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET}},
	}
	query, err := msg.Pack()
	if err != nil {
		return false
	}
	for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
		if askSOA(ctx, addr, query, id, timeout) {
			return true
		}
	}
	return false
}

func askSOA(ctx context.Context, addr string, query []byte, id uint16, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return false
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return false
	}
	var p dnsmessage.Parser
	h, err := p.Start(buf[:n])
	if err != nil || h.ID != id || !h.Response || !h.Authoritative || h.RCode != dnsmessage.RCodeSuccess {
		return false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return false
	}
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			return false // no SOA among the answers
		}
		if ah.Type == dnsmessage.TypeSOA {
			return true
		}
		if err := p.SkipAnswer(); err != nil {
			return false
		}
	}
}
