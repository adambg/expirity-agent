package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
)

// turn is one step of a scripted server: wait for a line or a number of bytes,
// then answer.
type turn struct {
	expect string // a command line; "" = nothing (greeting)
	binary []byte
	send   string
}

// serveStartTLS plays the script and, if it is followed, completes a TLS handshake.
func serveStartTLS(t *testing.T, c issued, script []turn) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				for _, step := range script {
					if step.expect != "" {
						line, err := r.ReadString('\n')
						if err != nil || strings.TrimRight(line, "\r\n") != step.expect {
							return
						}
					}
					if step.binary != nil {
						got := make([]byte, len(step.binary))
						if _, err := io.ReadFull(r, got); err != nil || string(got) != string(step.binary) {
							return
						}
					}
					io.WriteString(conn, step.send)
				}
				_ = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{c.cert.Raw}, PrivateKey: c.key}}}).Handshake()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func ldapAnswer(code byte, longForm bool) string {
	body := []byte{0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00}
	response := append([]byte{0x78, byte(len(body))}, body...)
	message := append([]byte{0x02, 0x01, 0x01}, response...)
	head := []byte{0x30, byte(len(message))}
	if longForm {
		head = []byte{0x30, 0x84, 0x00, 0x00, 0x00, byte(len(message))}
	}
	return string(append(head, message...))
}

func scripts() map[string][]turn {
	return map[string][]turn{
		"smtp": {
			{send: "220-mail.corp.test\r\n220 ready\r\n"},
			{expect: "EHLO expirity-agent", send: "250-mail.corp.test\r\n250-SIZE 1000\r\n250 STARTTLS\r\n"},
			{expect: "STARTTLS", send: "220 go ahead\r\n"},
		},
		"ftp": {
			{send: "220-Welcome\r\n to the server\r\n220 ready\r\n"},
			{expect: "AUTH TLS", send: "234 go ahead\r\n"},
		},
		"pop3": {
			{send: "+OK ready\r\n"},
			{expect: "STLS", send: "+OK go ahead\r\n"},
		},
		"imap": {
			{send: "* OK ready\r\n"},
			{expect: "a1 STARTTLS", send: "* CAPABILITY IMAP4rev1\r\na1 OK go ahead\r\n"},
		},
		"ldap": {{binary: ldapStartTLSRequest, send: ldapAnswer(0, false)}},
	}
}

func checkOne(t *testing.T, port int, protocol string) item {
	t.Helper()
	a := agentWith(t, "targets:\n  - {host: 127.0.0.1, port: "+strconv.Itoa(port)+", starttls: "+protocol+"}\n")
	return a.checkNetwork(context.Background())[0]
}

func TestStartTLS(t *testing.T) {
	c := issue(t, nil, "mail", false, -day, 90*day, "127.0.0.1")
	cases := scripts()
	cases["ldap long form"] = []turn{{binary: ldapStartTLSRequest, send: ldapAnswer(0, true)}}
	for name, script := range cases {
		protocol := strings.Fields(name)[0]
		got := checkOne(t, serveStartTLS(t, c, script), protocol)
		if got.Failed || got.Certificate == nil || got.Source.StartTLS != protocol {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestStartTLSRefused(t *testing.T) {
	c := issue(t, nil, "mail", false, -day, 90*day, "127.0.0.1")
	cases := map[string]struct {
		protocol string
		script   []turn
	}{
		"smtp says no":  {"smtp", []turn{{send: "220 ready\r\n"}, {expect: "EHLO expirity-agent", send: "250 ok\r\n"}, {expect: "STARTTLS", send: "454 not now\r\n"}}},
		"imap says no":  {"imap", []turn{{send: "* OK\r\n"}, {expect: "a1 STARTTLS", send: "a1 BAD unknown\r\n"}}},
		"pop3 says no":  {"pop3", []turn{{send: "+OK\r\n"}, {expect: "STLS", send: "-ERR no\r\n"}}},
		"ftp says no":   {"ftp", []turn{{send: "220 ready\r\n"}, {expect: "AUTH TLS", send: "502 no\r\n"}}},
		"ldap says no":  {"ldap", []turn{{binary: ldapStartTLSRequest, send: ldapAnswer(2, false)}}},
		"injected data": {"smtp", []turn{{send: "220 ready\r\n"}, {expect: "EHLO expirity-agent", send: "250 ok\r\n"}, {expect: "STARTTLS", send: "220 go\r\nextra\r\n"}}},
		"endless line":  {"pop3", []turn{{send: strings.Repeat("x", 2*maxLineBytes)}}},
		"not ldap":      {"ldap", []turn{{binary: ldapStartTLSRequest, send: "HTTP/1.1 400 Bad Request\r\n\r\n"}}},
	}
	for name, tc := range cases {
		got := checkOne(t, serveStartTLS(t, c, tc.script), tc.protocol)
		if !got.Failed || got.Certificate != nil || got.FailureReason == "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestStartTLSDefaultPorts(t *testing.T) {
	a := agentWith(t, "targets:\n  - {host: a.test, starttls: smtp}\n  - {host: b.test, starttls: ldap}\n  - {host: c.test}\n")
	got := a.networkTargets()
	if got[0].Port != 25 || got[1].Port != 389 || got[2].Port != 443 {
		t.Fatalf("%+v", got)
	}
}
