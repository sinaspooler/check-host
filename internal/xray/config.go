package xray

import (
	"encoding/json"
	"os"
)

// runConfig is the minimal Xray-core config the probe needs: a throwaway
// local SOCKS inbound plus the share-link outbound. The first outbound is
// Xray's default route, so tunneled traffic wins; the tagged "direct"
// freedom outbound stays available for future use.
type runConfig struct {
	Log       runLog            `json:"log"`
	Inbounds  []runInbound      `json:"inbounds"`
	Outbounds []json.RawMessage `json:"outbounds"`
}

type runLog struct {
	Loglevel string `json:"loglevel"`
}

type runInbound struct {
	Listen   string          `json:"listen"`
	Port     int             `json:"port"`
	Protocol string          `json:"protocol"`
	Settings runInboundSetup `json:"settings"`
}

type runInboundSetup struct {
	UDP bool `json:"udp"`
}

// WriteRunConfig builds the run config for link and writes it to CoreDir as
// run-<random>.json. The caller is responsible for removing the file when the
// Xray-core process is done.
func WriteRunConfig(link string, socksPort int) (string, error) {
	outbound, err := BuildOutbound(link)
	if err != nil {
		return "", err
	}
	dir := CoreDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}

	cfg := runConfig{
		Log:      runLog{Loglevel: "warning"},
		Inbounds: []runInbound{{Listen: "127.0.0.1", Port: socksPort, Protocol: "socks"}},
		Outbounds: []json.RawMessage{
			outbound,
			json.RawMessage(`{"protocol":"freedom","tag":"direct"}`),
		},
	}
	buf, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}

	f, err := os.CreateTemp(dir, "run-*.json")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if _, err := f.Write(buf); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}
