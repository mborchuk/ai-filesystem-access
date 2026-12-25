// Command universal joins Mach-O binaries for different processors into one
// universal macOS binary, like Apple's lipo, but on any platform. The inputs
// are copied unchanged, so their code signatures stay valid.
//
//	go run ./scripts/universal -o out amd64-binary arm64-binary
package main

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
)

const align = 14 // slices start at multiples of 2^14 bytes, as arm64 requires

func join(slices [][]byte) ([]byte, error) {
	var head, body bytes.Buffer
	put := func(v ...uint32) { _ = binary.Write(&head, binary.BigEndian, v) }
	put(macho.MagicFat, uint32(len(slices)))
	const page = 1 << align
	offset := page
	for _, s := range slices {
		f, err := macho.NewFile(bytes.NewReader(s))
		if err != nil {
			return nil, err
		}
		put(uint32(f.Cpu), f.SubCpu, uint32(offset), uint32(len(s)), align)
		body.Write(s)
		padding := (page - len(s)%page) % page
		body.Write(make([]byte, padding))
		offset += len(s) + padding
	}
	head.Write(make([]byte, page-head.Len()))
	out := append(head.Bytes(), body.Bytes()...)
	_, err := macho.NewFatFile(bytes.NewReader(out)) // also rejects duplicate processors
	return out, err
}

func run() error {
	out := flag.String("o", "", "output file")
	flag.Parse()
	if *out == "" || flag.NArg() < 2 {
		return fmt.Errorf("usage: universal -o <output> <binary> <binary>")
	}
	var slices [][]byte
	for _, p := range flag.Args() {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		slices = append(slices, b)
	}
	data, err := join(slices)
	if err != nil {
		return err
	}
	return os.WriteFile(*out, data, 0o755)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "universal:", err)
		os.Exit(1)
	}
}
