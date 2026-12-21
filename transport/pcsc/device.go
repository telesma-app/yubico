// Package pcsc provides access to Yubico devices over PC/SC.
package pcsc

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/telesma-app/iso7816"
	nativepcsc "github.com/telesma-app/pcsc"
	"github.com/telesma-app/yubico"
)

// ErrManagementApplicationNotAvailable reports that the selected card does
// not expose Yubico's management application.
var ErrManagementApplicationNotAvailable = errors.New(
	"yubico pcsc: management application not available",
)

var managementAID = []byte{
	0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17,
}

type card interface {
	iso7816.Card
	BeginTransaction(context.Context) error
	EndTransaction(nativepcsc.Disposition) error
	Close() error
}

// Device is a Yubico device connected through a PC/SC reader.
type Device struct {
	mu   sync.Mutex
	card card
}

// Open connects to the Yubico device in reader and returns a caller-owned device.
// Options are passed to the native PC/SC connection; Close leaves the card
// powered by default. Use nativepcsc.WithDisconnectDisposition to request a reset.
func Open(reader string, opts ...nativepcsc.OpenOption) (*Device, error) {
	card, err := nativepcsc.Open(reader, opts...)
	if err != nil {
		return nil, err
	}

	return &Device{card: card}, nil
}

// Close closes the PC/SC connection, canceling an active card operation when
// supported by the native implementation.
func (d *Device) Close() error {
	return d.card.Close()
}

// DeviceInfo reads Yubico device information.
func (d *Device) DeviceInfo(
	ctx context.Context,
) (info yubico.DeviceInfo, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.card.BeginTransaction(ctx); err != nil {
		return yubico.DeviceInfo{}, err
	}
	defer func() {
		err = errors.Join(
			err,
			d.card.EndTransaction(nativepcsc.DispositionLeaveCard),
		)
	}()

	return ReadDeviceInfo(ctx, d.card)
}

// ReadDeviceInfo selects management on a borrowed card and leaves it selected.
// The caller serializes access, manages the transaction and subsequent applet
// selection, and retains ownership of the card.
func ReadDeviceInfo(ctx context.Context, card iso7816.Card) (yubico.DeviceInfo, error) {
	response, err := iso7816.Exchange(ctx, card, iso7816.Command{
		CLA:      0x00,
		INS:      0xa4,
		P1:       0x04,
		Data:     managementAID,
		Encoding: iso7816.EncodingShort,
	})
	if err != nil {
		return yubico.DeviceInfo{}, err
	}

	switch response.Status {
	case 0x6999, 0x6a82, 0x6b00, 0x6d00:
		return yubico.DeviceInfo{}, fmt.Errorf(
			"%w: %w",
			ErrManagementApplicationNotAvailable,
			response.APDUError(),
		)
	}

	if err := response.APDUError(); err != nil {
		return yubico.DeviceInfo{}, err
	}

	var (
		pages     [][]byte
		remaining int
	)

	for page := 0; ; page++ {
		response, err := iso7816.Exchange(ctx, card, iso7816.Command{
			CLA:      0x00,
			INS:      0x1d,
			P1:       byte(page),
			Le:       256,
			Encoding: iso7816.EncodingShort,
		})
		if err != nil {
			return yubico.DeviceInfo{}, err
		}

		if err := response.APDUError(); err != nil {
			if response.Status == 0x6d00 {
				err = fmt.Errorf("%w: %w", yubico.ErrDeviceInfoNotSupported, err)
			}

			return yubico.DeviceInfo{}, err
		}

		pages = append(pages, response.Data)

		count, reported, err := remainingDeviceInfoPages(response.Data)
		if err != nil {
			return yubico.DeviceInfo{}, err
		}

		// A page without a count continues the one reported earlier.
		if reported {
			remaining = count
		} else if remaining > 0 {
			remaining--
		}

		if remaining == 0 {
			break
		}

		if page+remaining > 255 {
			return yubico.DeviceInfo{}, fmt.Errorf("%w: pagination exceeds page 255", yubico.ErrInvalidDeviceInfo)
		}
	}

	return yubico.ParseDeviceInfoPages(pages...)
}

// remainingDeviceInfoPages returns the number of pages that follow data and
// whether data reports it. Firmware 5.8 has two pages and reports 1 on the first;
// firmware 6 reports a larger count once, on the first page. The count also
// covers the older reading of the field as a flag on every nonfinal page.
func remainingDeviceInfoPages(data []byte) (int, bool, error) {
	if len(data) == 0 || int(data[0]) != len(data)-1 {
		return 0, false, yubico.ErrInvalidDeviceInfo
	}

	var (
		remaining int
		reported  bool
	)

	for fields := data[1:]; len(fields) > 0; {
		if len(fields) < 2 || int(fields[1]) > len(fields)-2 {
			return 0, false, yubico.ErrInvalidDeviceInfo
		}

		tag, length := fields[0], int(fields[1])
		value := fields[2 : 2+length]
		fields = fields[2+length:]

		if tag == 0x10 {
			if len(value) != 1 {
				return 0, false, yubico.ErrInvalidDeviceInfo
			}

			remaining, reported = int(value[0]), true
		}
	}

	return remaining, reported, nil
}
