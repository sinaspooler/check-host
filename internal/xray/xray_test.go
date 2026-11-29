package xray

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// vlessPQLink mirrors the field sample that motivated this probe: a
// post-quantum vless config whose encryption parameter must survive parsing
// and outbound building byte-for-byte, with an emoji remark. The fragment is
// percent-encoded, the way client apps emit it; url.Parse decodes it.
const vlessPQLink = "vless://0386324c-ece3-4e31-8ec0-c71fe7da791c@sg1.best-antiaging-reviews.com:2142?" +
	"type=tcp&security=tls&fp=chrome&headerType=none" +
	"&encryption=mlkem768x25519plus.native.0rtt.CZBEeO15IRI-nEjmQBmWakpfs3gC4tbVRexiPXO7nTs" +
	"#%E2%9A%A1%20%F0%9F%87%A9%F0%9F%87%AA%20Germany%201"

const vlessPQEncryption = "mlkem768x25519plus.native.0rtt.CZBEeO15IRI-nEjmQBmWakpfs3gC4tbVRexiPXO7nTs"
const vlessPQRemark = "⚡ 🇩🇪 Germany 1"

func mustParse(t *testing.T, link string) *Config {
	t.Helper()
	cfg, err := ParseShareLink(link)
	if err != nil {
		t.Fatalf("ParseShareLink(%q) failed: %v", link, err)
	}
	return cfg
}

// TestParseVLESSPostQuantum pins the exact parse of the field sample.
func TestParseVLESSPostQuantum(t *testing.T) {
	cfg := mustParse(t, vlessPQLink)

	if cfg.Protocol != "vless" {
		t.Errorf("Protocol = %q, want vless", cfg.Protocol)
	}
	if cfg.UUID != "0386324c-ece3-4e31-8ec0-c71fe7da791c" {
		t.Errorf("UUID = %q", cfg.UUID)
	}
	if cfg.Host != "sg1.best-antiaging-reviews.com" {
		t.Errorf("Host = %q", cfg.Host)
	}
	if cfg.Port != 2142 {
		t.Errorf("Port = %d, want 2142", cfg.Port)
	}
	if cfg.Security != "tls" {
		t.Errorf("Security = %q, want tls", cfg.Security)
	}
	if cfg.Fingerprint != "chrome" {
		t.Errorf("Fingerprint = %q, want chrome", cfg.Fingerprint)
	}
	if cfg.Network != "tcp" {
		t.Errorf("Network = %q, want tcp", cfg.Network)
	}
	if cfg.HeaderType != "none" {
		t.Errorf("HeaderType = %q, want none", cfg.HeaderType)
	}
	if cfg.Encryption != vlessPQEncryption {
		t.Errorf("Encryption = %q, want verbatim %q", cfg.Encryption, vlessPQEncryption)
	}
	if cfg.Remark != vlessPQRemark {
		t.Errorf("Remark = %q, want %q (URL-decoded fragment)", cfg.Remark, vlessPQRemark)
	}
	if cfg.Raw != vlessPQLink {
		t.Errorf("Raw should echo the original link verbatim")
	}
}

// TestBuildOutboundVLESSPQ checks the generated outbound JSON of the sample.
func TestBuildOutboundVLESSPQ(t *testing.T) {
	raw, err := BuildOutbound(vlessPQLink)
	if err != nil {
		t.Fatalf("BuildOutbound failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("outbound is not valid json: %v", err)
	}

	if m["protocol"] != "vless" {
		t.Errorf("protocol = %v, want vless", m["protocol"])
	}
	settings := m["settings"].(map[string]any)
	vnext := settings["vnext"].([]any)[0].(map[string]any)
	if vnext["address"] != "sg1.best-antiaging-reviews.com" {
		t.Errorf("address = %v", vnext["address"])
	}
	if vnext["port"] != float64(2142) {
		t.Errorf("port = %v, want 2142", vnext["port"])
	}
	user := vnext["users"].([]any)[0].(map[string]any)
	if user["id"] != "0386324c-ece3-4e31-8ec0-c71fe7da791c" {
		t.Errorf("users[0].id = %v", user["id"])
	}
	if user["encryption"] != vlessPQEncryption {
		t.Errorf("users[0].encryption = %v, want verbatim %q", user["encryption"], vlessPQEncryption)
	}

	stream := m["streamSettings"].(map[string]any)
	if stream["network"] != "tcp" {
		t.Errorf("streamSettings.network = %v, want tcp", stream["network"])
	}
	if stream["security"] != "tls" {
		t.Errorf("streamSettings.security = %v, want tls", stream["security"])
	}
	tls := stream["tlsSettings"].(map[string]any)
	if tls["fingerprint"] != "chrome" {
		t.Errorf("tlsSettings.fingerprint = %v, want chrome", tls["fingerprint"])
	}
	if tls["serverName"] != "sg1.best-antiaging-reviews.com" {
		t.Errorf("tlsSettings.serverName = %v, want host fallback", tls["serverName"])
	}
}

// vmessLink builds a vmess:// link from a raw JSON map, encoded with the
// given base64 scheme.
func vmessLink(t *testing.T, payload map[string]any, encode func([]byte) string) string {
	t.Helper()
	buf, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal vmess payload: %v", err)
	}
	return "vmess://" + encode(buf)
}

func TestParseVmessBase64(t *testing.T) {
	const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	payload := map[string]any{
		"v": "2", "ps": "سرور آلمان 🇩🇪", "add": "vm.example.com", "port": "443",
		"id": uuid, "aid": "0", "scy": "auto", "net": "ws", "type": "none",
		"host": "cdn.example.com", "path": "/wspath", "tls": "tls",
		"sni": "sni.example.com", "fp": "chrome", "alpn": "h2,http/1.1",
	}
	// std alphabet with padding and raw url alphabet without padding must
	// both decode (the in-the-wild chain).
	for name, enc := range map[string]func([]byte) string{
		"std-padded":   func(b []byte) string { return base64.StdEncoding.EncodeToString(b) },
		"rawurl-nopad": func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) },
		"url-padded":   func(b []byte) string { return base64.URLEncoding.EncodeToString(b) },
		"rawstd-nopad": func(b []byte) string { return base64.RawStdEncoding.EncodeToString(b) },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := mustParse(t, vmessLink(t, payload, enc))
			if cfg.Protocol != "vmess" {
				t.Errorf("Protocol = %q", cfg.Protocol)
			}
			if cfg.Host != "vm.example.com" || cfg.Port != 443 {
				t.Errorf("Host/Port = %q:%d, want vm.example.com:443", cfg.Host, cfg.Port)
			}
			if cfg.UUID != uuid {
				t.Errorf("UUID = %q", cfg.UUID)
			}
			if cfg.AlterID != 0 {
				t.Errorf("AlterID = %d, want 0", cfg.AlterID)
			}
			if cfg.Encryption != "auto" {
				t.Errorf("Encryption = %q, want auto (scy)", cfg.Encryption)
			}
			if cfg.Network != "ws" || cfg.HeaderType != "none" {
				t.Errorf("Network/HeaderType = %q/%q, want ws/none", cfg.Network, cfg.HeaderType)
			}
			if cfg.WSHost != "cdn.example.com" || cfg.Path != "/wspath" {
				t.Errorf("WSHost/Path = %q/%q", cfg.WSHost, cfg.Path)
			}
			if cfg.Security != "tls" || cfg.SNI != "sni.example.com" || cfg.Fingerprint != "chrome" {
				t.Errorf("Security/SNI/FP = %q/%q/%q", cfg.Security, cfg.SNI, cfg.Fingerprint)
			}
			if len(cfg.ALPN) != 2 || cfg.ALPN[0] != "h2" || cfg.ALPN[1] != "http/1.1" {
				t.Errorf("ALPN = %v, want [h2 http/1.1]", cfg.ALPN)
			}
			if cfg.Remark != "سرور آلمان 🇩🇪" {
				t.Errorf("Remark = %q (persian/emoji ps must survive)", cfg.Remark)
			}

			// outbound shape for vmess
			raw, err := BuildOutboundFromConfig(cfg)
			if err != nil {
				t.Fatalf("BuildOutboundFromConfig: %v", err)
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatalf("outbound json: %v", err)
			}
			if m["protocol"] != "vmess" {
				t.Errorf("protocol = %v", m["protocol"])
			}
			vnext := m["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
			user := vnext["users"].([]any)[0].(map[string]any)
			if user["alterId"] != float64(0) || user["security"] != "auto" {
				t.Errorf("alterId/security = %v/%v, want 0/auto", user["alterId"], user["security"])
			}
			ws := m["streamSettings"].(map[string]any)["wsSettings"].(map[string]any)
			if ws["path"] != "/wspath" {
				t.Errorf("wsSettings.path = %v", ws["path"])
			}
			if ws["headers"].(map[string]any)["Host"] != "cdn.example.com" {
				t.Errorf("wsSettings.headers.Host = %v", ws["headers"])
			}
		})
	}
}

// TestParseVmessRealityAndNumericFields covers tls=reality from the JSON body
// (pbk/sid) and numeric port/aid values some clients emit.
func TestParseVmessRealityAndNumericFields(t *testing.T) {
	payload := map[string]any{
		"v": "2", "ps": "RL", "add": "9.8.7.6", "port": 8388,
		"id": "23d6f4d6-9b8e-4d0a-9e5e-1f2e3d4c5b6a", "aid": 0, "scy": "none",
		"net": "tcp", "type": "none", "tls": "reality",
		"sni": "www.microsoft.com", "fp": "firefox", "pbk": "PBKpbkPBKpbkPBKpbkPBKpbkPBKpbkPBKpbkPBKpBk", "sid": "0123abcd",
	}
	link := "vmess://" + base64.StdEncoding.EncodeToString(mustJSON(t, payload))
	cfg := mustParse(t, link)

	if cfg.Security != "reality" {
		t.Errorf("Security = %q, want reality", cfg.Security)
	}
	if cfg.PublicKey != payload["pbk"] || cfg.ShortID != "0123abcd" {
		t.Errorf("PublicKey/ShortID = %q/%q", cfg.PublicKey, cfg.ShortID)
	}
	if cfg.Port != 8388 || cfg.AlterID != 0 {
		t.Errorf("Port/AlterID = %d/%d, want 8388/0 (numeric json)", cfg.Port, cfg.AlterID)
	}
	if cfg.Encryption != "none" {
		t.Errorf("Encryption = %q, want none (scy verbatim)", cfg.Encryption)
	}

	raw, err := BuildOutboundFromConfig(cfg)
	if err != nil {
		t.Fatalf("BuildOutboundFromConfig: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	stream := m["streamSettings"].(map[string]any)
	reality := stream["realitySettings"].(map[string]any)
	if reality["publicKey"] != payload["pbk"] || reality["shortId"] != "0123abcd" {
		t.Errorf("realitySettings pbk/sid = %v/%v", reality["publicKey"], reality["shortId"])
	}
	if reality["serverName"] != "www.microsoft.com" || reality["fingerprint"] != "firefox" {
		t.Errorf("realitySettings serverName/fingerprint = %v/%v", reality["serverName"], reality["fingerprint"])
	}
}

// TestParseTrojanRealityWS checks a trojan link with reality + websocket
// transport, both parse and outbound shape.
func TestParseTrojanRealityWS(t *testing.T) {
	link := "trojan://tr-pass@203.0.113.9:443?security=reality&type=ws" +
		"&path=%2Ftrojan&host=ws.example.com&pbk=TRpbkTRpbkTRpbkTRpbkTRpbkTRpbkTRpbkTRpbkT0" +
		"&sid=deadbeef&sni=real.example.com&fp=safari#ტროjan"
	cfg := mustParse(t, link)

	if cfg.Protocol != "trojan" {
		t.Errorf("Protocol = %q", cfg.Protocol)
	}
	if cfg.Password != "tr-pass" {
		t.Errorf("Password = %q", cfg.Password)
	}
	if cfg.Host != "203.0.113.9" || cfg.Port != 443 {
		t.Errorf("Host/Port = %q:%d", cfg.Host, cfg.Port)
	}
	if cfg.Security != "reality" || cfg.SNI != "real.example.com" || cfg.Fingerprint != "safari" {
		t.Errorf("Security/SNI/FP = %q/%q/%q", cfg.Security, cfg.SNI, cfg.Fingerprint)
	}
	if cfg.Network != "ws" || cfg.Path != "/trojan" || cfg.WSHost != "ws.example.com" {
		t.Errorf("Network/Path/WSHost = %q/%q/%q", cfg.Network, cfg.Path, cfg.WSHost)
	}
	if cfg.PublicKey != "TRpbkTRpbkTRpbkTRpbkTRpbkTRpbkTRpbkTRpbkT0" || cfg.ShortID != "deadbeef" {
		t.Errorf("pbk/sid mismatch")
	}

	raw, err := BuildOutboundFromConfig(cfg)
	if err != nil {
		t.Fatalf("BuildOutboundFromConfig: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	server := m["settings"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	if server["password"] != "tr-pass" || server["address"] != "203.0.113.9" || server["port"] != float64(443) {
		t.Errorf("trojan server = %v", server)
	}
	stream := m["streamSettings"].(map[string]any)
	reality := stream["realitySettings"].(map[string]any)
	if reality["serverName"] != "real.example.com" || reality["fingerprint"] != "safari" ||
		reality["publicKey"] != "TRpbkTRpbkTRpbkTRpbkTRpbkTRpbkTRpbkTRpbkT0" || reality["shortId"] != "deadbeef" {
		t.Errorf("realitySettings = %v", reality)
	}
	ws := stream["wsSettings"].(map[string]any)
	if ws["path"] != "/trojan" {
		t.Errorf("wsSettings.path = %v", ws["path"])
	}
	if ws["headers"].(map[string]any)["Host"] != "ws.example.com" {
		t.Errorf("wsSettings.headers = %v", ws["headers"])
	}
}

func TestParseShadowsocksSIP002(t *testing.T) {
	secret := "aes-256-gcm:s3cr3t-pass"
	link := "ss://" + base64.RawURLEncoding.EncodeToString([]byte(secret)) + "@198.51.100.7:8388#ss-node"
	cfg := mustParse(t, link)

	if cfg.Protocol != "shadowsocks" {
		t.Errorf("Protocol = %q", cfg.Protocol)
	}
	if cfg.Method != "aes-256-gcm" || cfg.Password != "s3cr3t-pass" {
		t.Errorf("Method/Password = %q/%q", cfg.Method, cfg.Password)
	}
	if cfg.Host != "198.51.100.7" || cfg.Port != 8388 {
		t.Errorf("Host/Port = %q:%d", cfg.Host, cfg.Port)
	}
	if cfg.Remark != "ss-node" {
		t.Errorf("Remark = %q", cfg.Remark)
	}

	raw, err := BuildOutboundFromConfig(cfg)
	if err != nil {
		t.Fatalf("BuildOutboundFromConfig: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	server := m["settings"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	if server["method"] != "aes-256-gcm" || server["password"] != "s3cr3t-pass" {
		t.Errorf("ss server = %v", server)
	}
	if _, has := m["streamSettings"]; has {
		t.Errorf("ss outbound should carry no streamSettings")
	}
}

// TestParseShadowsocksPlaintextUserinfo covers links that ship the cipher and
// password unencoded in the userinfo.
func TestParseShadowsocksPlaintextUserinfo(t *testing.T) {
	link := "ss://chacha20-ietf-poly1305:plain-pw@203.0.113.20:443"
	cfg := mustParse(t, link)
	if cfg.Method != "chacha20-ietf-poly1305" || cfg.Password != "plain-pw" {
		t.Errorf("Method/Password = %q/%q", cfg.Method, cfg.Password)
	}
}

func TestParseShadowsocksLegacy(t *testing.T) {
	inner := "aes-128-gcm:legacy-pw@192.0.2.66:9051"
	// std alphabet (may contain '+'/') with padding, and unpadded variants
	for name, blob := range map[string]string{
		"std-padded": base64.StdEncoding.EncodeToString([]byte(inner)),
		"rawstd":     base64.RawStdEncoding.EncodeToString([]byte(inner)),
		"rawurl":     base64.RawURLEncoding.EncodeToString([]byte(inner)),
		"url-padded": base64.URLEncoding.EncodeToString([]byte(inner)),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := mustParse(t, "ss://"+blob)
			if cfg.Method != "aes-128-gcm" || cfg.Password != "legacy-pw" {
				t.Errorf("Method/Password = %q/%q", cfg.Method, cfg.Password)
			}
			if cfg.Host != "192.0.2.66" || cfg.Port != 9051 {
				t.Errorf("Host/Port = %q:%d, want 192.0.2.66:9051", cfg.Host, cfg.Port)
			}
		})
	}
}

func TestParseShadowsocksLegacyWithRemark(t *testing.T) {
	blob := base64.RawURLEncoding.EncodeToString([]byte("rc4-md5:pw@10.1.2.3:1234"))
	cfg := mustParse(t, "ss://"+blob+"#legacy%E2%9C%93")
	if cfg.Host != "10.1.2.3" || cfg.Port != 1234 {
		t.Errorf("Host/Port = %q:%d", cfg.Host, cfg.Port)
	}
	if cfg.Remark != "legacy✓" {
		t.Errorf("Remark = %q, want legacy✓", cfg.Remark)
	}
}

func TestParseShadowsocksPluginRejected(t *testing.T) {
	secret := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw"))
	link := "ss://" + secret + "@198.51.100.7:8388?plugin=obfs-local%3Bobfs%3Dhttp#x"
	_, err := ParseShareLink(link)
	if !errors.Is(err, ErrUnsupportedPlugin) {
		t.Fatalf("err = %v, want ErrUnsupportedPlugin", err)
	}
}

func TestUnsupportedSchemeRejected(t *testing.T) {
	for _, link := range []string{
		"https://example.com",
		"socks5://1.2.3.4:1080",
		"wireguard://peer.example.com:51820",
	} {
		_, err := ParseShareLink(link)
		if !errors.Is(err, ErrUnsupportedScheme) {
			t.Errorf("ParseShareLink(%q) err = %v, want ErrUnsupportedScheme", link, err)
			continue
		}
		scheme := strings.SplitN(link, ":", 2)[0]
		if !strings.Contains(err.Error(), `"`+scheme+`"`) {
			t.Errorf("error %q should name the scheme with %%q", err)
		}
	}
}

func TestEmptyLinkRejected(t *testing.T) {
	for _, link := range []string{"", "   ", "\t\n"} {
		if _, err := ParseShareLink(link); !errors.Is(err, ErrEmptyLink) {
			t.Errorf("ParseShareLink(%q) err = %v, want ErrEmptyLink", link, err)
		}
	}
}

func TestMissingHostRejected(t *testing.T) {
	if _, err := ParseShareLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@:443#nohost"); !errors.Is(err, ErrMissingHost) {
		t.Errorf("vless without host: err = %v, want ErrMissingHost", err)
	}
	payload := map[string]any{"v": "2", "add": "", "port": "443", "id": "b831381d-6324-4d53-ad4f-8cda48b30811"}
	link := "vmess://" + base64.StdEncoding.EncodeToString(mustJSON(t, payload))
	if _, err := ParseShareLink(link); !errors.Is(err, ErrMissingHost) {
		t.Errorf("vmess with empty add: err = %v, want ErrMissingHost", err)
	}
}

func TestInvalidPortRejected(t *testing.T) {
	for _, link := range []string{
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:0",
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:70000",
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com",
	} {
		if _, err := ParseShareLink(link); !errors.Is(err, ErrInvalidPort) {
			t.Errorf("ParseShareLink(%q) err = %v, want ErrInvalidPort", link, err)
		}
	}
	payload := map[string]any{"v": "2", "add": "ok.example.com", "port": "not-a-port", "id": "b831381d-6324-4d53-ad4f-8cda48b30811"}
	link := "vmess://" + base64.StdEncoding.EncodeToString(mustJSON(t, payload))
	if _, err := ParseShareLink(link); !errors.Is(err, ErrInvalidPort) {
		t.Errorf("vmess with bad port: err = %v, want ErrInvalidPort", err)
	}
}

func TestBadBase64Rejected(t *testing.T) {
	// '!' parses as a valid host character but is base64-invalid everywhere
	if _, err := ParseShareLink("vmess://!!not-base64!!"); !errors.Is(err, ErrBadBase64) {
		t.Errorf("vmess garbage: err = %v, want ErrBadBase64", err)
	}
	// legacy ss blob that does not decode
	if _, err := ParseShareLink("ss://!!not-base64!!"); !errors.Is(err, ErrBadBase64) {
		t.Errorf("legacy ss garbage: err = %v, want ErrBadBase64", err)
	}
	// SIP002 userinfo that neither decodes to method:password nor contains ':'
	if _, err := ParseShareLink("ss://not!valid!b64@203.0.113.5:8388"); !errors.Is(err, ErrBadBase64) {
		t.Errorf("ss userinfo garbage: err = %v, want ErrBadBase64", err)
	}
}

// TestWriteRunConfig checks the generated run config shape (hermetic: the
// config dir is redirected into the test's temp dir via CH_CONFIG_DIR).
func TestWriteRunConfig(t *testing.T) {
	t.Setenv("CH_CONFIG_DIR", t.TempDir())

	path, err := WriteRunConfig(vlessPQLink, 18081)
	if err != nil {
		t.Fatalf("WriteRunConfig failed: %v", err)
	}
	defer os.Remove(path)

	if base := filepath.Base(path); !strings.HasPrefix(base, "run-") || !strings.HasSuffix(base, ".json") {
		t.Errorf("config file name = %q, want run-<random>.json", base)
	}
	buf, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(buf, &m); err != nil {
		t.Fatalf("config is not valid json: %v", err)
	}

	inbound := m["inbounds"].([]any)[0].(map[string]any)
	if inbound["listen"] != "127.0.0.1" || inbound["port"] != float64(18081) || inbound["protocol"] != "socks" {
		t.Errorf("inbound = %v", inbound)
	}
	if inbound["settings"].(map[string]any)["udp"] != false {
		t.Errorf("inbound settings = %v, want udp:false", inbound["settings"])
	}

	outbounds := m["outbounds"].([]any)
	if len(outbounds) != 2 {
		t.Fatalf("outbounds length = %d, want 2", len(outbounds))
	}
	first := outbounds[0].(map[string]any)
	if first["protocol"] != "vless" {
		t.Errorf("outbounds[0].protocol = %v, want vless", first["protocol"])
	}
	vnext := first["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
	if vnext["address"] != "sg1.best-antiaging-reviews.com" {
		t.Errorf("outbounds[0] address = %v", vnext["address"])
	}
	direct := outbounds[1].(map[string]any)
	if direct["protocol"] != "freedom" || direct["tag"] != "direct" {
		t.Errorf("outbounds[1] = %v, want freedom/direct", direct)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	buf, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return buf
}
