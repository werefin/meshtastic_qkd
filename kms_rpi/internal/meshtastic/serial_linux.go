//go:build linux

// Serial handling for the Wio Tracker's USB-CDC port, standard library only
// so it builds on a Pi with no module proxy access
package meshtastic

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// OpenSerial opens a serial device (e.g. /dev/ttyACM0) and puts it into raw
// 8N1 mode with no flow control, suitable for the Meshtastic stream API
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

	// Raw mode: no canonical processing, no echo, no signal chars
	term.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	term.Oflag &^= syscall.OPOST
	term.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	term.Cflag &^= syscall.CSIZE | syscall.PARENB
	term.Cflag |= syscall.CS8 | syscall.CLOCAL | syscall.CREAD

	// VMIN/VTIME: return as soon as >=1 byte is available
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
