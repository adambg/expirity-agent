package main

import "time"

// Wire types of the v1 protocol, see docs/protocol.md. The server rejects
// unknown fields, so optional ones are omitted when empty.

type report struct {
	Agent        agentInfo `json:"agent"`
	Certificates []item    `json:"certificates"`
}

type agentInfo struct {
	Version         string `json:"version"`
	Hostname        string `json:"hostname"`
	IntervalSeconds int    `json:"intervalSeconds"`
}

type source struct {
	Kind     string `json:"kind"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	SNI      string `json:"sni,omitempty"`
	StartTLS string `json:"starttls,omitempty"`
	Location string `json:"location,omitempty"`
}

// leaf describes a public certificate. It has no field for a private key.
type leaf struct {
	Fingerprint string    `json:"fingerprint"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	Issuer      string    `json:"issuer"`
	IssuerOrg   string    `json:"issuerOrg"`
	SANs        []string  `json:"sans"`
	KeyAlgo     string    `json:"keyAlgo"`
	KeyBits     int       `json:"keyBits"`
	Trusted     bool      `json:"trusted"`
	TrustReason string    `json:"trustReason,omitempty"`
}

// item is one source: either its certificate, or why it could not be read.
type item struct {
	Source        source `json:"source"`
	Failed        bool   `json:"failed,omitempty"`
	FailureReason string `json:"failureReason,omitempty"`
	Certificate   *leaf  `json:"certificate,omitempty"`
}

type target struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	SNI      string `json:"sni"`
	StartTLS string `json:"starttls"`
}

type response struct {
	OK       bool `json:"ok"`
	Accepted int  `json:"accepted"`
	Rejected []struct {
		Index int    `json:"index"`
		Code  string `json:"code"`
	} `json:"rejected"`
	Warnings  []string `json:"warnings"`
	Monitored int      `json:"monitored"`
	Allowance int      `json:"allowance"`
	Config    struct {
		IntervalSeconds int      `json:"intervalSeconds"`
		Targets         []target `json:"targets"`
	} `json:"config"`
}
