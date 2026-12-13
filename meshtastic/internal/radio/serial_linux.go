//go:build linux

package radio

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// OpenSerial opens the radio's USB CDC port raw 8N1; only one process may hold it, so stop qkdkms before using the meshtastic CLI
func OpenSerial(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("radio: opening %s (in use by another client, or user not in dialout?): %w", path, err)
	}

	var t syscall.Termios
	if err := ioctl(f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&t))); err != nil {
		f.Close()
		return nil, fmt.Errorf("radio: TCGETS on %s: %w", path, err)
	}
	t.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	t.Oflag &^= syscall.OPOST
	t.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	// HUPCL stays set: closing the port drops DTR, which tells the nRF52's USB stack nobody is listening, otherwise its serial writes block and the radio stalls
	t.Cflag &^= syscall.CSIZE | syscall.PARENB
	t.Cflag |= syscall.CS8 | syscall.CLOCAL | syscall.CREAD
	t.Cc[syscall.VMIN] = 1
	t.Cc[syscall.VTIME] = 0
	t.Ispeed = syscall.B115200
	t.Ospeed = syscall.B115200
	if err := ioctl(f.Fd(), syscall.TCSETS, uintptr(unsafe.Pointer(&t))); err != nil {
		f.Close()
		return nil, fmt.Errorf("radio: TCSETS on %s: %w", path, err)
	}
	return f, nil
}

func ioctl(fd uintptr, req uint, arg uintptr) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(req), arg); errno != 0 {
		return errno
	}
	return nil
}
