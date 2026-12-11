package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/ctap"

	"github.com/smartcard-go/age-plugin-fido2/internal/identity"
	"github.com/smartcard-go/age-plugin-fido2/internal/token"
)

// runPlugin speaks the age plugin v1 state machine on stdin/stdout.
func (a *App) runPlugin(ctx context.Context) error {
	tr, err := a.parseTransport()
	if err != nil {
		return err
	}
	p, err := plugin.New(identity.Name)
	if err != nil {
		return err
	}
	p.SetIO(a.In, a.Out, a.Err)

	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		var id identity.Identity
		if err := id.UnmarshalBinary(data); err != nil {
			return nil, err
		}
		return id.Unwrapper(deriveOnToken(ctx, p, a.device, tr)), nil
	})
	p.HandleIdentityAsRecipient(func(data []byte) (age.Recipient, error) {
		var id identity.Identity
		if err := id.UnmarshalBinary(data); err != nil {
			return nil, err
		}
		secret, err := deriveOnToken(ctx, p, a.device, tr)(&id)
		if err != nil {
			return nil, err
		}
		defer clear(secret)
		rec, _, err := identity.RecipientFromSecret(secret, id.Salt)
		return rec, err
	})

	var code int
	switch a.pluginMode {
	case "identity-v1":
		code = p.IdentityV1()
	case "recipient-v1":
		code = p.RecipientV1()
	default:
		return clierr.Usage("unsupported age plugin mode %q", a.pluginMode)
	}
	if code != 0 {
		return ExitStatusError(code)
	}
	return nil
}

type ui interface {
	RequestValue(prompt string, secret bool) (string, error)
	Confirm(prompt, yes, no string) (bool, error)
	DisplayMessage(message string) error
}

func deriveOnToken(ctx context.Context, u ui, device string, transport ctap.TransportKind) func(*identity.Identity) ([]byte, error) {
	return func(id *identity.Identity) ([]byte, error) {
		for {
			var touchOnce sync.Once
			secret, err := token.DeriveSecret(ctx, id, token.DeriveOptions{
				Device:    device,
				Transport: transport,
				PromptPIN: func(desc ctap.DeviceDescriptor, retries int) ([]byte, error) {
					prompt := fmt.Sprintf("FIDO2 PIN for %s:", sanitizeLine(desc.Name))
					if retries > 0 {
						prompt = fmt.Sprintf("FIDO2 PIN for %s (%d tries left):", sanitizeLine(desc.Name), retries)
					}
					val, perr := u.RequestValue(prompt, true)
					return []byte(val), perr
				},
				OnKeepAlive: func(status ctap.KeepAliveStatus) {
					if status == ctap.KeepAliveUPNeeded {
						touchOnce.Do(func() {
							_ = u.DisplayMessage(fmt.Sprintf("Touch your FIDO2 authenticator for %s...", sanitizeLine(id.RPID)))
						})
					}
				},
			})
			if err == nil {
				return secret, nil
			}
			if !errors.Is(err, token.ErrNotFound) {
				return nil, friendlyTokenError(err)
			}

			shortID := hex.EncodeToString(id.CredID)
			if len(shortID) > 12 {
				shortID = shortID[:12]
			}
			again, cerr := u.Confirm(
				fmt.Sprintf("Insert FIDO2 authenticator holding credential %s for %s.", shortID, sanitizeLine(id.RPID)),
				"Try again",
				"Skip",
			)
			if cerr != nil {
				return nil, cerr
			}
			if !again {
				return nil, age.ErrIncorrectIdentity
			}
		}
	}
}

func friendlyTokenError(err error) error {
	if se, ok := errors.AsType[ctap.StatusError](err); ok {
		switch byte(se) {
		case ctap.StatusPINInvalid:
			return errors.New("FIDO2 PIN is incorrect")
		case ctap.StatusPINBlocked:
			return errors.New("FIDO2 PIN is blocked (reset authenticator required)")
		case ctap.StatusPINAuthBlocked:
			return errors.New("FIDO2 PIN authentication temporarily blocked (re-insert authenticator)")
		case ctap.StatusPINRequired:
			return fmt.Errorf("%w: authenticator requires PIN", token.ErrPINMissing)
		case ctap.StatusUVInvalid:
			return errors.New("FIDO2 user verification failed")
		case ctap.StatusUVBlocked:
			return errors.New("FIDO2 user verification is blocked")
		}
	}
	return err
}

func sanitizeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return ' '
		}
		return r
	}, s)
}
