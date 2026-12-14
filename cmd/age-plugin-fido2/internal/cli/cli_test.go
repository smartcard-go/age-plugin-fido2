package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/age"
	"filippo.io/age/tag"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"
	"github.com/smartcard-go/pcsc/pcsctest"

	"github.com/smartcard-go/age-plugin-fido2/internal/identity"
	"github.com/smartcard-go/age-plugin-fido2/internal/token"
)

func isolateEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("AGE_PLUGIN_FIDO2_CONFIG", "")
	t.Setenv("AGE_PLUGIN_FIDO2_DEVICE", "")
	t.Setenv("AGE_PLUGIN_FIDO2_TRANSPORT", "")
	t.Setenv("AGE_PLUGIN_FIDO2_RP", "")
	t.Setenv("AGE_PLUGIN_FIDO2_AGE_PLUGIN", "")
}

func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code = Execute(t.Context(), args, strings.NewReader(""), &outBuf, &errBuf)
	return outBuf.String(), errBuf.String(), code
}

func addHIDToken(t *testing.T, svc *hidtest.Service, path, product string, auth *ctaptest.Authenticator, counter *atomic.Int64) {
	t.Helper()
	h := auth.HIDHandler()
	svc.AddDevice(hid.DeviceInfo{
		Path:      path,
		VendorID:  0x1234,
		ProductID: 0x5678,
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   product,
	}, func(report []byte) ([][]byte, error) {
		if counter != nil {
			counter.Add(1)
		}
		return h(report)
	})
}

func parseGeneratedFile(t *testing.T, body string) (recipient string, idStr string) {
	t.Helper()
	for line := range strings.Lines(body) {
		trimmed := strings.TrimSpace(line)
		if rec, ok := strings.CutPrefix(trimmed, "# public key: "); ok {
			recipient = strings.TrimSpace(rec)
		} else if strings.HasPrefix(trimmed, "AGE-PLUGIN-FIDO2-1") {
			idStr = trimmed
		}
	}
	if recipient == "" || idStr == "" {
		t.Fatalf("failed to parse recipient/identity from:\n%s", body)
	}
	return recipient, idStr
}

func encryptToHybrid(t *testing.T, recStr string, plaintext []byte) bytes.Buffer {
	t.Helper()
	rec, err := tag.ParseHybridRecipient(recStr)
	if err != nil {
		t.Fatalf("ParseHybridRecipient(%q): %v", recStr, err)
	}
	var ct bytes.Buffer
	w, err := age.Encrypt(&ct, rec)
	if err != nil {
		t.Fatalf("age.Encrypt: %v", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return ct
}

func runPluginIdentityV1(t *testing.T, idStr string, ctStr string, pin string) (gotKey []byte, stderr string, exitCode int) {
	t.Helper()
	var stanzaLines []string
	inHeader := true
	for line := range strings.Lines(ctStr) {
		if strings.HasPrefix(line, "---") {
			break
		}
		if strings.HasPrefix(line, "-> "+identity.StanzaType) {
			stanzaLines = append(stanzaLines, strings.TrimRight(line, "\r\n"))
			inHeader = false
			continue
		}
		if !inHeader {
			stanzaLines = append(stanzaLines, strings.TrimRight(line, "\r\n"))
		}
	}
	if len(stanzaLines) < 2 {
		t.Fatalf("missing %s stanza in ciphertext:\n%s", identity.StanzaType, ctStr)
	}
	stanzaHeader := strings.TrimPrefix(stanzaLines[0], "-> ")
	stanzaBody := strings.Join(stanzaLines[1:], "\n")

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Execute(t.Context(), []string{"--age-plugin=identity-v1"}, inR, outW, &errBuf)
		_ = outW.Close()
	}()

	_, _ = io.WriteString(inW, "-> add-identity "+idStr+"\n\n")
	_, _ = io.WriteString(inW, "-> recipient-stanza 0 "+stanzaHeader+"\n"+stanzaBody+"\n")
	_, _ = io.WriteString(inW, "-> done\n\n")

	sc := bufio.NewScanner(outR)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "-> request-secret"):
			for sc.Scan() {
				if len(sc.Text()) < 64 {
					break
				}
			}
			_, _ = io.WriteString(inW, "-> ok\n"+base64.RawStdEncoding.EncodeToString([]byte(pin))+"\n")
		case strings.HasPrefix(line, "-> confirm"):
			for sc.Scan() {
				if len(sc.Text()) < 64 {
					break
				}
			}
			// Skip if prompted (used in wrong-token test).
			_, _ = io.WriteString(inW, "-> ok\n"+base64.RawStdEncoding.EncodeToString([]byte("no"))+"\n")
		case strings.HasPrefix(line, "-> file-key 0"):
			var bodyLines []string
			for sc.Scan() {
				l := sc.Text()
				bodyLines = append(bodyLines, l)
				if len(l) < 64 {
					break
				}
			}
			rawKey, err := base64.RawStdEncoding.DecodeString(strings.Join(bodyLines, ""))
			if err == nil {
				gotKey = rawKey
			}
			_, _ = io.WriteString(inW, "-> ok\n\n")
		case line == "-> done":
			_ = inW.Close()
		case strings.HasPrefix(line, "-> msg"):
			for sc.Scan() {
				if len(sc.Text()) < 64 {
					break
				}
			}
			_, _ = io.WriteString(inW, "-> ok\n\n")
		case strings.HasPrefix(line, "-> "):
			// Unknown or GREASE stanza: drain body and reply unsupported per age-plugin v1.
			for sc.Scan() {
				if len(sc.Text()) < 64 {
					break
				}
			}
			_, _ = io.WriteString(inW, "-> unsupported\n\n")
		}
	}
	return gotKey, errBuf.String(), <-done
}

func TestListHIDAndNFCAndKeygenRoundTrip(t *testing.T) {
	isolateEnv(t)
	hidSvc := hidtest.Use(t)
	pcscSvc := pcsctest.Use(t)

	// Empty bus -> ExitNoCard.
	_, errOut, code := runCLI(t, "list")
	if code != clierr.ExitNoCard || !strings.Contains(errOut, "no FIDO2 authenticators found") {
		t.Fatalf("empty list = code %d, stderr %q", code, errOut)
	}

	// Attach one USB HID CTAP 2.3 authenticator and one NFC CCID authenticator.
	authUSB := ctaptest.New()
	var usbPackets atomic.Int64
	addHIDToken(t, hidSvc, "/dev/hidraw0", "Vendor-Neutral Token USB", authUSB, &usbPackets)

	authNFC := ctaptest.New()
	pcscSvc.AddReader("Generic NFC Reader 00 00", &pcsctest.Card{Respond: authNFC.ISO7816Responder()})

	stdout, stderr, code := runCLI(t, "list")
	if code != 0 || stderr != "" {
		t.Fatalf("list failed: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "Vendor-Neutral Token USB") ||
		!strings.Contains(stdout, "Generic NFC Reader 00 00") ||
		!strings.Contains(stdout, "single-touch mc") {
		t.Fatalf("unexpected list output:\n%s", stdout)
	}

	// Generate identity using single-touch CTAP 2.3 hmac-secret-mc written to 0600 file.
	idFile := filepath.Join(t.TempDir(), "fido2.key")
	out, errOut, code := runCLI(t, "keygen", "-t", "hid", "-d", "0", "--rp", "example.org", "-o", idFile)
	if code != 0 || out != "" || !strings.Contains(errOut, "Public key: age1tagpq1") {
		t.Fatalf("keygen -o = code %d out=%q err=%q", code, out, errOut)
	}
	info, err := os.Stat(idFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("identity file permissions = %v, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(idFile)
	if err != nil {
		t.Fatal(err)
	}
	recStr, idStr := parseGeneratedFile(t, string(data))

	// Encrypt plaintext and decrypt via --age-plugin=identity-v1 protocol.
	const plaintext = "vendor-neutral post-quantum age-plugin-fido2 test"
	ct := encryptToHybrid(t, recStr, []byte(plaintext))

	fk, pluginErr, pluginCode := runPluginIdentityV1(t, idStr, ct.String(), "")
	if pluginCode != 0 || pluginErr != "" || len(fk) != 16 {
		t.Fatalf("plugin identity-v1: code=%d err=%q fk=%x", pluginCode, pluginErr, fk)
	}

	// Verify via parsed identity.Unwrapper hooked to token.DeriveSecret too.
	parsedID, err := identity.Parse(idStr)
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(ct.Bytes()), parsedID.Unwrapper(func(id *identity.Identity) ([]byte, error) {
		return token.DeriveSecret(t.Context(), id, token.DeriveOptions{Transport: ctap.TransportHID})
	}))
	if err != nil {
		t.Fatalf("age.Decrypt: %v", err)
	}
	gotPlain, err := io.ReadAll(r)
	if err != nil || string(gotPlain) != plaintext {
		t.Fatalf("decrypted = (%q, %v), want %q", gotPlain, err, plaintext)
	}

	// Offline tag filter: encrypt for a completely unrelated key, run plugin mode,
	// and verify ZERO HID packets hit the USB token.
	var otherSalt, otherSecret [32]byte
	_, _ = rand.Read(otherSalt[:])
	_, _ = rand.Read(otherSecret[:])
	otherRec, _, err := identity.RecipientFromSecret(otherSecret[:], otherSalt)
	if err != nil {
		t.Fatal(err)
	}
	otherCT := encryptToHybrid(t, otherRec.String(), []byte("other"))

	usbPackets.Store(0)
	fkOther, _, otherCode := runPluginIdentityV1(t, idStr, otherCT.String(), "")
	if len(fkOther) != 0 || otherCode == 0 && len(fkOther) > 0 {
		t.Fatalf("unexpected unwrap for non-matching tag: fk=%x code=%d", fkOther, otherCode)
	}
	if usbPackets.Load() != 0 {
		t.Fatalf("sent %d HID packets for non-matching stanza tag, want 0 (offline filter)", usbPackets.Load())
	}
}

func TestTwoTouchFallbackAndPINAndNFC(t *testing.T) {
	isolateEnv(t)
	hidSvc := hidtest.Use(t)
	pcscSvc := pcsctest.Use(t)

	// Token 1: USB HID authenticator without hmac-secret-mc (CTAP 2.0/2.1 fallback) and PIN configured.
	authPIN := ctaptest.New()
	authPIN.SetVersions(ctap.VersionFIDO20, ctap.VersionFIDO21)
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      "/dev/hidraw-pin",
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
		Product:   "CTAP 2.1 Token",
	}, authPIN.HIDHandler())

	// Set a FIDO2 PIN on authPIN via ctap.Client.
	devs, err := ctap.Discover(t.Context(), ctap.DiscoverOptions{Transport: ctap.TransportHID})
	if err != nil || len(devs) != 1 {
		t.Fatalf("Discover = (%v, %v)", devs, err)
	}
	if err := ctap.WithDescriptor(t.Context(), devs[0], func(c *ctap.Client) error {
		return c.SetPIN(t.Context(), []byte("246810"))
	}); err != nil {
		t.Fatalf("SetPIN: %v", err)
	}

	app := &App{
		In:  strings.NewReader(""),
		Out: new(bytes.Buffer),
		Err: new(bytes.Buffer),
		AskSecret: func(string) ([]byte, error) {
			return []byte("246810"), nil
		},
	}
	root := app.NewRootCmd()
	if err := cobrax.Execute(t.Context(), root, []string{"keygen", "--uv", "--discoverable", "-t", "hid"}, app.Err); err != nil {
		t.Fatalf("keygen with PIN & UV failed: %v", err)
	}
	recStr, idStr := parseGeneratedFile(t, app.Out.(*bytes.Buffer).String())

	parsedID, err := identity.Parse(idStr)
	if err != nil || !parsedID.RequireUV || !parsedID.Discoverable {
		t.Fatalf("parsed flags wrong: %+v err=%v", parsedID, err)
	}

	ct := encryptToHybrid(t, recStr, []byte("pin protected payload"))
	t.Setenv("AGE_PLUGIN_FIDO2_TRANSPORT", "hid")
	fk, errOut, code := runPluginIdentityV1(t, idStr, ct.String(), "246810")
	if code != 0 || errOut != "" || len(fk) != 16 {
		t.Fatalf("PIN plugin identity-v1: code=%d err=%q fk=%x", code, errOut, fk)
	}

	// Token 2: NFC keygen + derive over PC/SC CCID.
	authNFC := ctaptest.New()
	pcscSvc.AddReader("ACR1252U NFC Reader", &pcsctest.Card{Respond: authNFC.ISO7816Responder()})
	resNFC, err := token.Generate(t.Context(), token.GenerateOptions{
		Transport:     ctap.TransportNFC,
		ForceTwoTouch: true,
	})
	if err != nil {
		t.Fatalf("NFC two-touch Generate: %v", err)
	}
	if resNFC.SingleTouch {
		t.Fatal("expected ForceTwoTouch to use two-touch flow")
	}
	nfcCT := encryptToHybrid(t, resNFC.Recipient, []byte("nfc payload"))
	rNFC, err := age.Decrypt(bytes.NewReader(nfcCT.Bytes()), resNFC.Identity.Unwrapper(func(id *identity.Identity) ([]byte, error) {
		return token.DeriveSecret(t.Context(), id, token.DeriveOptions{Transport: ctap.TransportNFC})
	}))
	if err != nil {
		t.Fatalf("NFC decrypt: %v", err)
	}
	plainNFC, _ := io.ReadAll(rNFC)
	if string(plainNFC) != "nfc payload" {
		t.Fatalf("NFC plaintext = %q", plainNFC)
	}
}

func TestConfigAndCompletions(t *testing.T) {
	isolateEnv(t)
	hidSvc := hidtest.Use(t)
	addHIDToken(t, hidSvc, "/dev/hidraw0", "Completions FIDO Key", ctaptest.New(), nil)

	// Config show respects env variables.
	t.Setenv("AGE_PLUGIN_FIDO2_TRANSPORT", "nfc")
	t.Setenv("AGE_PLUGIN_FIDO2_RP", "corp.example")
	out, errOut, code := runCLI(t, "config", "show")
	if code != 0 || errOut != "" || !strings.Contains(out, "nfc") || !strings.Contains(out, "corp.example") {
		t.Fatalf("config show = code %d out=%q err=%q", code, out, errOut)
	}

	// Shell completion for --transport and --device.
	trOut, _, trCode := runCLI(t, "__complete", "list", "--transport", "")
	if trCode != 0 || !strings.Contains(trOut, "hid") || !strings.Contains(trOut, "nfc") {
		t.Fatalf("__complete transport = code %d out=%q", trCode, trOut)
	}

	devOut, _, devCode := runCLI(t, "__complete", "keygen", "-d", "")
	if devCode != 0 || !strings.Contains(devOut, "Completions FIDO Key") {
		t.Fatalf("__complete device = code %d out=%q", devCode, devOut)
	}

	// Unsupported --json flag must be rejected cleanly.
	_, _, jsonCode := runCLI(t, "list", "--json")
	if jsonCode != clierr.ExitUsage {
		t.Fatalf("expected ExitUsage for removed --json flag, got %d", jsonCode)
	}

	_ = context.Background()
}
