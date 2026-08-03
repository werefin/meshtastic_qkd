//go:build linux

// Serial port handling for the Wio Tracker L1 Pro's USB-CDC virtual serial
// port. Uses only the Go standard library (syscall termios ioctls) so this
// builds with zero external dependencies on a Raspberry Pi with no package
// proxy access.
//
// Note: the Wio Tracker L1 Pro (nRF52840) exposes a USB-CDC ACM port, so the
// baud rate set here is mostly a formality (USB CDC ignores real baud), but
// we set 115200 8N1 for compatibility with anything expecting a real UART.
package meshtastic

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// OpenSerial opens a serial device (e.g. /dev/ttyACM0) and puts it into raw
// 8N1 mode with no flow control, suitable for the Meshtastic stream API.
func OpenSerial(devicePath string) (*os.File, error) {
	f, err := os.OpenFile(devicePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("meshtastic: opening %s: %w", devicePath, err)
	}

	fd := f.Fd()

	var term syscall.Termios
	if err := ioctl(fd, syscall.TCGETS, uintptr(unsafe.Pointer(&term))); err != nil {
		f.Close()
		return nil, fmt.Errorf("meshtastic: TCGETS on %s: %w", devicePath, err)
	}

	// Raw mode: no canonical processing, no echo, no signal chars.
	term.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	term.Oflag &^= syscall.OPOST
	term.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	term.Cflag &^= syscall.CSIZE | syscall.PARENB
	term.Cflag |= syscall.CS8 | syscall.CLOCAL | syscall.CREAD

	// VMIN/VTIME: return as soon as >=1 byte is available.
	term.Cc[syscall.VMIN] = 1
	term.Cc[syscall.VTIME] = 0

	term.Ispeed = syscall.B115200
	term.Ospeed = syscall.B115200

	if err := ioctl(fd, syscall.TCSETS, uintptr(unsafe.Pointer(&term))); err != nil {
		f.Close()
		return nil, fmt.Errorf("meshtastic: TCSETS on %s: %w", devicePath, err)
	}

	return f, nil
}

func ioctl(fd uintptr, req uint, arg uintptr) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(req), arg)
	if errno != 0 {
		return errno
	}
	return nil
}
