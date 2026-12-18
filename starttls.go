package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// startTLSPorts lists the supported protocols and their usual ports.
var startTLSPorts = map[string]int{"smtp": 25, "imap": 143, "pop3": 110, "ldap": 389, "ftp": 21}

const (
	maxLineBytes = 4096
	maxLines     = 100
	maxLDAPBytes = 64 << 10
)

var errNoStartTLS = errors.New("the server did not accept STARTTLS")

// startTLS speaks just enough of a plain-text protocol to ask for TLS. It logs
// in nowhere and sends nothing but fixed commands. The connection's deadline
// must already be set.
func startTLS(conn net.Conn, protocol string) error {
	r := bufio.NewReaderSize(conn, maxLineBytes)
	var err error
	switch protocol {
	case "smtp":
		err = dialogue(conn, r, "220", "EHLO expirity-agent", "250", "STARTTLS", "220")
	case "ftp":
		err = dialogue(conn, r, "220", "AUTH TLS", "234")
	case "pop3":
		err = dialogue(conn, r, "+OK", "STLS", "+OK")
	case "imap":
		err = imapStartTLS(conn, r)
	case "ldap":
		err = ldapStartTLS(conn, r)
	default:
		err = fmt.Errorf("unsupported protocol %q", protocol)
	}
	if err != nil {
		return err
	}
	// Plain-text data after the go-ahead would be mistaken for part of the
	// handshake, or was injected by someone in between.
	if r.Buffered() > 0 {
		return errors.New("unexpected data before the TLS handshake")
	}
	return nil
}

// dialogue reads the greeting, then sends each command and checks its reply.
// steps alternates: greeting code, command, code, command, code...
func dialogue(conn net.Conn, r *bufio.Reader, steps ...string) error {
	for i := 0; i < len(steps); i += 2 {
		if i > 0 {
			if _, err := io.WriteString(conn, steps[i-1]+"\r\n"); err != nil {
				return err
			}
		}
		line, err := reply(r)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, steps[i]) {
			return errNoStartTLS
		}
	}
	return nil
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errors.New("answer is too long")
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// reply returns the last line of one answer. SMTP and FTP continue an answer
// with "250-..." lines and end it with "250 ...".
func reply(r *bufio.Reader) (string, error) {
	code := ""
	for range maxLines {
		line, err := readLine(r)
		if err != nil {
			return "", err
		}
		if code == "" {
			if len(line) < 4 || line[3] != '-' || strings.HasPrefix(line, "+OK") {
				return line, nil
			}
			code = line[:3]
			continue
		}
		// FTP allows any text in between; only "code " ends the answer.
		if line == code || strings.HasPrefix(line, code+" ") {
			return line, nil
		}
	}
	return "", errors.New("answer is too long")
}

func imapStartTLS(conn net.Conn, r *bufio.Reader) error {
	greeting, err := readLine(r)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToUpper(greeting), "* OK") {
		return errNoStartTLS
	}
	if _, err := io.WriteString(conn, "a1 STARTTLS\r\n"); err != nil {
		return err
	}
	for range maxLines {
		line, err := readLine(r)
		if err != nil {
			return err
		}
		if strings.HasPrefix(line, "*") {
			continue // untagged notices
		}
		if strings.HasPrefix(strings.ToUpper(line), "A1 OK") {
			return nil
		}
		return errNoStartTLS
	}
	return errNoStartTLS
}

// ldapStartTLSRequest is the StartTLS extended operation (RFC 4511): message 1,
// ExtendedRequest [APPLICATION 23], requestName 1.3.6.1.4.1.1466.20037.
var ldapStartTLSRequest = append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}, "1.3.6.1.4.1.1466.20037"...)

func ldapStartTLS(conn net.Conn, r *bufio.Reader) error {
	if _, err := conn.Write(ldapStartTLSRequest); err != nil {
		return err
	}
	// LDAPMessage { messageID, ExtendedResponse [APPLICATION 24] { resultCode, ... } }
	message, err := readBER(r, 0x30)
	if err != nil {
		return err
	}
	m := bytes.NewReader(message)
	if _, err := readBER(m, 0x02); err != nil {
		return err
	}
	response, err := readBER(m, 0x78)
	if err != nil {
		return err
	}
	code, err := readBER(bytes.NewReader(response), 0x0a)
	if err != nil {
		return err
	}
	if len(code) != 1 || code[0] != 0 {
		return errNoStartTLS
	}
	return nil
}

type byteReader interface {
	io.Reader
	io.ByteReader
}

// readBER reads one element with the given tag and returns its contents. Active
// Directory writes lengths in the long form, so both forms are read.
func readBER(r byteReader, tag byte) ([]byte, error) {
	bad := errors.New("not an LDAP StartTLS answer")
	got, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	first, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	n := int(first)
	if first&0x80 != 0 {
		count := int(first & 0x7f)
		if count == 0 || count > 4 {
			return nil, bad
		}
		n = 0
		for range count {
			b, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			n = n<<8 | int(b)
		}
	}
	if got != tag || n < 0 || n > maxLDAPBytes {
		return nil, bad
	}
	body := make([]byte, n)
	_, err = io.ReadFull(r, body)
	return body, err
}
