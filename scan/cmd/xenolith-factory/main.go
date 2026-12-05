// Command xenolith-factory checks and builds the fingerprint pack against real builds
// of each component. It is the only part of xenolith-scan that uses the network, and
// it runs at pack-build time, never during a scan: it downloads distribution binary
// packages (Debian, Alpine, OpenWrt) and npm tarballs, unpacks them with the scanner's
// own unpacker and runs the pack over them.
//
//	xenolith-factory validate [-only busybox,dropbear] [-config ../catalog/factory.yaml]
//	    runs every component's rules over its packages and writes
//	    catalog/fingerprint_checks.json: per build, found / wrong version / missed.
//	xenolith-factory negative [-config ...]
//	    runs the whole pack over the negative corpus (packages that do not contain a
//	    component) and reports findings that should not be there.
//	xenolith-factory propose -component zlib
//	    lists strings present in every build of the component and in no unrelated
//	    package: candidates for new rules, to be reviewed and written by hand.
//
// Only derived data (version strings, findings, hashes) is written to the repository;
// downloaded packages stay in the cache directory.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "validate":
		err = cmdValidate(os.Args[2:])
	case "negative":
		err = cmdNegative(os.Args[2:])
	case "propose":
		err = cmdPropose(os.Args[2:])
	case "fetch":
		err = cmdFetch(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "xenolith-factory:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, strings.TrimSpace(`
usage: xenolith-factory validate [-only ids] [-config file] [-pack file] [-out file]
       xenolith-factory negative [-config file] [-pack file]
       xenolith-factory propose -component id [-config file]`))
}

type common struct {
	config, pack, cache string
	jobs                int
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.config, "config", "../catalog/factory.yaml", "factory configuration")
	fs.StringVar(&c.pack, "pack", "../catalog/fingerprints.yaml", "fingerprint pack to check")
	fs.StringVar(&c.cache, "cache", defaultCache(), "download cache")
	fs.IntVar(&c.jobs, "jobs", 4, "parallel downloads")
}

func defaultCache() string {
	if d := os.Getenv("XENOLITH_FACTORY_CACHE"); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil {
		return d + "/xenolith-factory"
	}
	return "/tmp/xenolith-factory"
}
