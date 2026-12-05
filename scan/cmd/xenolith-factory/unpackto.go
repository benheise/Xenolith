package main

import (
	"os"

	"github.com/benheise/Xenolith/scan/internal/unpack"
)

func unpackTo(path, dest string) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	_, err := unpack.Run(path, unpack.Options{Helpers: "none", Root: dest, MaxDepth: 6, Keep: true})
	return err
}
