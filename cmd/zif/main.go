// Command zif compresses files and folders into encrypted .zif vaults.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Kitsunesan13/zif/internal/app"
	"github.com/Kitsunesan13/zif/internal/e27"
	"github.com/Kitsunesan13/zif/internal/secret"
	"github.com/Kitsunesan13/zif/internal/term"
)

func reorderArgs(args []string) []string {
	var flags, rest []string
	sawDash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			sawDash = true
			rest = append(rest, args[i+1:]...)
			break
		}
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			switch name {
			case "o", "out", "output", "k", "key":
				if i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
			continue
		}
		rest = append(rest, a)
	}
	if sawDash {
		flags = append(flags, "--")
	}
	return append(flags, rest...)
}

func run() error {
	var out, keyArg string
	var compress, decompress, selftest bool

	flag.BoolVar(&compress, "c", false, "")
	flag.BoolVar(&compress, "compress", false, "")
	flag.BoolVar(&decompress, "d", false, "")
	flag.BoolVar(&decompress, "decompress", false, "")
	flag.StringVar(&out, "o", "", "")
	flag.StringVar(&out, "out", "", "")
	flag.StringVar(&out, "output", "", "")
	flag.StringVar(&keyArg, "k", "", "")
	flag.StringVar(&keyArg, "key", "", "")
	flag.BoolVar(&selftest, "t", false, "")
	flag.BoolVar(&selftest, "selftest", false, "")
	flag.Usage = app.PrintHelp
	flag.CommandLine.Parse(reorderArgs(os.Args[1:]))

	if selftest {
		return e27.SelfTest()
	}

	if compress == decompress {
		app.PrintHelp()
		return errors.New("choose exactly one action: -c (compress) or -d (decompress)")
	}
	if flag.NArg() != 1 {
		app.PrintHelp()
		return errors.New("give exactly one file or folder, e.g. zif -c FILE -o OUTPUT_DIR")
	}
	src := flag.Arg(0)
	if out == "" {
		app.PrintHelp()
		return errors.New("missing required option -o (output directory)")
	}

	if _, err := os.Stat(src); err != nil {
		return err
	}

	if compress {
		password, err := term.AskPassword(true)
		if err != nil {
			return err
		}
		defer secret.Wipe(password)
		return app.Compress(src, out, keyArg, password)
	}
	return app.Decompress(src, out, keyArg)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
