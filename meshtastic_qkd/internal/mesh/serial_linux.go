//go:build linux

package mesh

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// OpenSerial opens the Wio Tracker's USB-CDC port and puts it in raw 8N1
// mode. The baud rate is a formality over USB CDC - the firmware ignores it -
// but 115200 is set anyway for anything expecting a real UART.
//
// Only one process may hold the port: close the Meshtastic CLI or app first.
func OpenSerial(devicePath string) (*os.File, error) {
	f, err := os.OpenFile(devicePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("mesh: opening %s (is another Meshtastic client holding it, "+
			"and are you in the dialout group?): %w", devicePath, err)
	}

	fd := f.Fd()

	var term syscall.Termios
	if err := ioctl(fd, syscall.TCGETS, uintptr(unsafe.Pointer(&term))); err != nil {
		f.Close()
		return nil, fmt.Errorf("mesh: TCGETS on %s: %w", devicePath, err)
	}

	// Raw mode: no canonical line processing, no echo, no signal characters.
	term.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	term.Oflag &^= syscall.OPOST
	term.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	term.Cflag &^= syscall.CSIZE | syscall.PARENB
	term.Cflag |= syscall.CS8 | syscall.CLOCAL | syscall.CREAD

	term.Cc[syscall.VMIN] = 1 // return as soon as one byte is available
	term.Cc[syscall.VTIME] = 0

	term.Ispeed = syscall.B115200
	term.Ospeed = syscall.B115200

	if err := ioctl(fd, syscall.TCSETS, uintptr(unsafe.Pointer(&term))); err != nil {
		f.Close()
		return nil, fmt.Errorf("mesh: TCSETS on %s: %w", devicePath, err)
	}

	return f, nil
}

func ioctl(fd uintptr, req uint, arg uintptr) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(req), arg); errno != 0 {
		return errno
	}
	return nil
}
