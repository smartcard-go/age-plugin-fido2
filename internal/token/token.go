// Package token performs vendor-neutral CTAP2 discovery, credential
// generation, and hmac-secret key derivation over USB HID and NFC/CCID.
package token

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/smartcard-go/ctap"

	"github.com/smartcard-go/age-plugin-fido2/internal/identity"
)

// ErrNotFound is returned when no connected FIDO2 authenticator holds the
// requested credential or no authenticator is attached.
var ErrNotFound = errors.New("no matching FIDO2 authenticator found")

// ErrPINMissing is returned when user verification or a FIDO2 PIN is required
// but cannot be satisfied (for example, no PromptPIN callback was provided or
// the authenticator has neither UV nor a client PIN configured).
var ErrPINMissing = errors.New("FIDO2 user verification or PIN required")

// DeviceInfo summarizes a discovered FIDO2 authenticator and its capabilities.
type DeviceInfo struct {
	Descriptor      ctap.DeviceDescriptor
	Info            *ctap.AuthenticatorInfo
	InfoErr         error
	HasHMACSecret   bool
	HasHMACSecretMC bool
	HasPIN          bool
	HasUV           bool
	AlwaysUV        bool
}

// PINPrompter requests the authenticator's FIDO2 PIN from the user.
type PINPrompter func(desc ctap.DeviceDescriptor, retries int) ([]byte, error)

// GenerateOptions configures credential creation and initial secret derivation.
type GenerateOptions struct {
	Device        string
	Transport     ctap.TransportKind
	RPID          string
	UserName      string
	RequireUV     bool
	Discoverable  bool
	PromptPIN     PINPrompter
	OnKeepAlive   func(ctap.KeepAliveStatus)
	ForceTwoTouch bool // forces MakeCredential + GetAssertion fallback (for tests)
}

// GeneratedResult holds a newly generated identity and its age1tagpq1... recipient.
type GeneratedResult struct {
	Identity    *identity.Identity
	Recipient   string
	Device      ctap.DeviceDescriptor
	SingleTouch bool
}

// DeriveOptions configures hmac-secret assertion on an attached FIDO2 token.
type DeriveOptions struct {
	Device      string
	Transport   ctap.TransportKind
	PromptPIN   PINPrompter
	OnKeepAlive func(ctap.KeepAliveStatus)
}

// Discover lists attached FIDO2 authenticators filtered by transport.
func Discover(ctx context.Context, transport ctap.TransportKind) ([]ctap.DeviceDescriptor, error) {
	if transport == "" {
		transport = ctap.TransportAuto
	}
	return ctap.Discover(ctx, ctap.DiscoverOptions{Transport: transport})
}

// List inspects all attached FIDO2 authenticators and retrieves CTAP2 GetInfo metadata.
func List(ctx context.Context, transport ctap.TransportKind) ([]DeviceInfo, error) {
	devs, err := Discover(ctx, transport)
	if err != nil {
		return nil, err
	}
	out := make([]DeviceInfo, 0, len(devs))
	for _, desc := range devs {
		di := DeviceInfo{Descriptor: desc}
		var hidOpts []ctap.HIDOption
		_ = ctap.WithDescriptor(ctx, desc, func(c *ctap.Client) error {
			info, err := c.GetInfo(ctx)
			if err != nil {
				di.InfoErr = err
				return nil
			}
			di.Info = info
			di.HasHMACSecret = info.SupportsExtension("hmac-secret")
			di.HasHMACSecretMC = info.SupportsExtension("hmac-secret-mc")
			di.HasPIN = info.Options["clientPin"]
			di.HasUV = info.Options["uv"]
			di.AlwaysUV = info.Options["alwaysUV"]
			return nil
		}, hidOpts...)
		out = append(out, di)
	}
	return out, nil
}

// Generate creates a new FIDO2 credential with hmac-secret enabled and derives
// the corresponding age-plugin-fido2 [identity.Identity] and recipient string.
func Generate(ctx context.Context, opts GenerateOptions) (*GeneratedResult, error) {
	devs, err := Discover(ctx, opts.Transport)
	if err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, ErrNotFound
	}
	desc, err := ctap.SelectDevice(devs, opts.Device)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotFound, err)
	}

	rpID := cmp.Or(strings.TrimSpace(opts.RPID), identity.DefaultRPID)
	userName := cmp.Or(strings.TrimSpace(opts.UserName), identity.DefaultRPID)

	var res *GeneratedResult
	err = ctap.WithDescriptor(ctx, desc, func(c *ctap.Client) error {
		info, err := c.GetInfo(ctx)
		if err != nil {
			return err
		}
		if !info.SupportsExtension("hmac-secret") {
			return fmt.Errorf("authenticator %q does not support the CTAP2 hmac-secret extension", desc.Name)
		}

		needAuth := opts.RequireUV || info.Options["alwaysUV"] || info.Options["clientPin"]
		var pinToken *ctap.PINToken
		if needAuth {
			var tokErr error
			pinToken, tokErr = obtainToken(ctx, c, desc, info, ctap.PermMakeCredential|ctap.PermGetAssertion, rpID, opts.RequireUV, opts.PromptPIN)
			if tokErr != nil {
				return tokErr
			}
			if pinToken != nil {
				defer pinToken.Clear()
			}
		}

		var salt, cdh [32]byte
		var userID [16]byte
		if _, err := rand.Read(salt[:]); err != nil {
			return err
		}
		if _, err := rand.Read(cdh[:]); err != nil {
			return err
		}
		if _, err := rand.Read(userID[:]); err != nil {
			return err
		}

		mcReq := ctap.MakeCredentialRequest{
			ClientDataHash: cdh[:],
			RP: ctap.RelyingParty{
				ID:   rpID,
				Name: rpID,
			},
			User: ctap.UserEntity{
				ID:          userID[:],
				Name:        userName,
				DisplayName: userName,
			},
			PubKeyCredParams: supportedCredParams(info),
			Extensions:       map[string]any{"hmac-secret": true},
			Options: map[string]bool{
				"rk": opts.Discoverable,
			},
			PinToken: pinToken,
		}
		useMC := !opts.ForceTwoTouch && info.SupportsExtension("hmac-secret-mc")
		if useMC {
			mcReq.HMACSecret = &ctap.HMACSecretInput{Salt1: salt[:]}
		}

		mcResp, err := c.MakeCredential(ctx, mcReq)
		if err != nil {
			// Retry once if the authenticator demands PIN/UV authentication.
			if se, ok := errors.AsType[ctap.StatusError](err); ok && (byte(se) == ctap.StatusPINRequired || byte(se) == ctap.StatusPINAuthInvalid) && pinToken == nil {
				pinToken, err = obtainToken(ctx, c, desc, info, ctap.PermMakeCredential|ctap.PermGetAssertion, rpID, true, opts.PromptPIN)
				if err != nil {
					return err
				}
				if pinToken != nil {
					defer pinToken.Clear()
				}
				mcReq.PinToken = pinToken
				mcResp, err = c.MakeCredential(ctx, mcReq)
			}
			if err != nil {
				return err
			}
		}

		authData, err := ctap.ParseAuthData(mcResp.AuthData)
		if err != nil {
			return fmt.Errorf("parse authenticatorData: %w", err)
		}
		if len(authData.CredentialID) == 0 {
			return errors.New("authenticator returned empty credential ID")
		}

		var (
			secret      []byte
			singleTouch bool
		)
		if useMC && mcResp.HMACSecret != nil && len(mcResp.HMACSecret.Output1) == 32 {
			secret = bytes.Clone(mcResp.HMACSecret.Output1)
			mcResp.HMACSecret.Clear()
			singleTouch = true
		} else {
			if mcResp.HMACSecret != nil {
				mcResp.HMACSecret.Clear()
			}
			var cdh2 [32]byte
			if _, err := rand.Read(cdh2[:]); err != nil {
				return err
			}
			assertions, err := c.GetAssertion(ctx, ctap.GetAssertionRequest{
				RPID:           rpID,
				ClientDataHash: cdh2[:],
				AllowList: []ctap.CredentialDescriptor{{
					Type: "public-key",
					ID:   authData.CredentialID,
				}},
				Options:    map[string]bool{"up": true},
				PinToken:   pinToken,
				HMACSecret: &ctap.HMACSecretInput{Salt1: salt[:]},
			})
			if err != nil {
				return err
			}
			if len(assertions) == 0 || assertions[0].HMACSecret == nil || len(assertions[0].HMACSecret.Output1) != 32 {
				return errors.New("authenticator did not return hmac-secret output")
			}
			secret = bytes.Clone(assertions[0].HMACSecret.Output1)
			assertions[0].HMACSecret.Clear()
		}
		defer clear(secret)

		rec, pubHash, err := identity.RecipientFromSecret(secret, salt)
		if err != nil {
			return err
		}

		id := &identity.Identity{
			RequireUV:    opts.RequireUV,
			Discoverable: opts.Discoverable,
			Salt:         salt,
			PubKeyHash:   pubHash,
			RPID:         rpID,
			CredID:       slices.Clone(authData.CredentialID),
		}
		res = &GeneratedResult{
			Identity:    id,
			Recipient:   rec.String(),
			Device:      desc,
			SingleTouch: singleTouch,
		}
		return nil
	}, keepAliveOpt(opts.OnKeepAlive)...)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// DeriveSecret evaluates the CTAP2 hmac-secret PRF for id on a matching
// connected authenticator and returns the raw 32-byte secret (caller must clear).
func DeriveSecret(ctx context.Context, id *identity.Identity, opts DeriveOptions) ([]byte, error) {
	if id == nil {
		return nil, errors.New("nil identity")
	}
	devs, err := Discover(ctx, opts.Transport)
	if err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, ErrNotFound
	}

	candidates := devs
	if strings.TrimSpace(opts.Device) != "" {
		chosen, err := ctap.SelectDevice(devs, opts.Device)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNotFound, err)
		}
		candidates = []ctap.DeviceDescriptor{chosen}
	}

	for _, desc := range candidates {
		secret, err := deriveOnDevice(ctx, desc, id, opts)
		if err == nil {
			return secret, nil
		}
		if errors.Is(err, errNotOnDevice) {
			continue
		}
		return nil, err
	}
	return nil, ErrNotFound
}

var errNotOnDevice = errors.New("credential absent on authenticator")

func deriveOnDevice(ctx context.Context, desc ctap.DeviceDescriptor, id *identity.Identity, opts DeriveOptions) ([]byte, error) {
	var secret []byte
	err := ctap.WithDescriptor(ctx, desc, func(c *ctap.Client) error {
		info, err := c.GetInfo(ctx)
		if err != nil {
			return err
		}
		if !info.SupportsExtension("hmac-secret") {
			return errNotOnDevice
		}

		needAuth := id.RequireUV || info.Options["alwaysUV"] || info.Options["clientPin"]
		var pinToken *ctap.PINToken
		if needAuth {
			var tokErr error
			pinToken, tokErr = obtainToken(ctx, c, desc, info, ctap.PermGetAssertion, id.RPID, id.RequireUV, opts.PromptPIN)
			if tokErr != nil {
				return tokErr
			}
			if pinToken != nil {
				defer pinToken.Clear()
			}
		}

		var cdh [32]byte
		if _, err := rand.Read(cdh[:]); err != nil {
			return err
		}
		req := ctap.GetAssertionRequest{
			RPID:           id.RPID,
			ClientDataHash: cdh[:],
			AllowList: []ctap.CredentialDescriptor{{
				Type: "public-key",
				ID:   id.CredID,
			}},
			Options:    map[string]bool{"up": true},
			PinToken:   pinToken,
			HMACSecret: &ctap.HMACSecretInput{Salt1: id.Salt[:]},
		}

		assertions, err := c.GetAssertion(ctx, req)
		if err != nil {
			if se, ok := errors.AsType[ctap.StatusError](err); ok {
				switch byte(se) {
				case ctap.StatusNoCredentials, ctap.StatusInvalidCredential:
					return errNotOnDevice
				case ctap.StatusPINRequired, ctap.StatusPINAuthInvalid:
					if pinToken == nil {
						pinToken, tokErr := obtainToken(ctx, c, desc, info, ctap.PermGetAssertion, id.RPID, true, opts.PromptPIN)
						if tokErr != nil {
							return tokErr
						}
						if pinToken != nil {
							defer pinToken.Clear()
						}
						req.PinToken = pinToken
						assertions, err = c.GetAssertion(ctx, req)
						if se2, ok2 := errors.AsType[ctap.StatusError](err); ok2 && (byte(se2) == ctap.StatusNoCredentials || byte(se2) == ctap.StatusInvalidCredential) {
							return errNotOnDevice
						}
					}
				}
			}
			if err != nil {
				return err
			}
		}

		if len(assertions) == 0 || assertions[0].HMACSecret == nil || len(assertions[0].HMACSecret.Output1) != 32 {
			return errors.New("authenticator did not return hmac-secret output")
		}
		secret = bytes.Clone(assertions[0].HMACSecret.Output1)
		assertions[0].HMACSecret.Clear()
		return nil
	}, keepAliveOpt(opts.OnKeepAlive)...)
	if err != nil {
		return nil, err
	}
	return secret, nil
}

func obtainToken(ctx context.Context, c *ctap.Client, desc ctap.DeviceDescriptor, info *ctap.AuthenticatorInfo, perms uint8, rpID string, force bool, prompt PINPrompter) (*ctap.PINToken, error) {
	if info.Options["uv"] {
		tok, err := c.GetUVToken(ctx, perms, rpID)
		if err == nil {
			return tok, nil
		}
		if se, ok := errors.AsType[ctap.StatusError](err); ok && byte(se) == ctap.StatusUVBlocked && !info.Options["clientPin"] {
			return nil, err
		}
		if !info.Options["clientPin"] {
			if force {
				return nil, fmt.Errorf("%w: built-in UV failed: %v", ErrPINMissing, err)
			}
			return nil, nil
		}
	}

	if info.Options["clientPin"] {
		if prompt == nil {
			return nil, fmt.Errorf("%w: no PIN prompter available", ErrPINMissing)
		}
		retries, _, _ := c.GetPINRetries(ctx)
		pin, err := prompt(desc, retries)
		if err != nil {
			return nil, err
		}
		defer clear(pin)
		if len(pin) == 0 {
			return nil, fmt.Errorf("%w: empty PIN", ErrPINMissing)
		}
		return c.GetPINToken(ctx, pin, perms, rpID)
	}

	if force {
		return nil, fmt.Errorf("%w: authenticator has neither built-in UV nor a FIDO2 PIN set", ErrPINMissing)
	}
	return nil, nil
}

func supportedCredParams(info *ctap.AuthenticatorInfo) []ctap.PubKeyCredParam {
	if info != nil && len(info.Algorithms) > 0 {
		return info.Algorithms
	}
	return []ctap.PubKeyCredParam{
		{Type: "public-key", Alg: ctap.COSEAlgES256},
		{Type: "public-key", Alg: ctap.COSEAlgEdDSA},
		{Type: "public-key", Alg: ctap.COSEAlgES384},
	}
}

func keepAliveOpt(fn func(ctap.KeepAliveStatus)) []ctap.HIDOption {
	if fn == nil {
		return nil
	}
	return []ctap.HIDOption{ctap.WithKeepAlive(fn)}
}
