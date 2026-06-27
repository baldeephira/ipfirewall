package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	cNftablesConfFile = "/etc/sysconfig/nftables.conf" // file used to persist nftables ruleset
	cDefaultDir       = "/var/log/nginx"               // default dir for logs & files
	cDefaultLogFile   = "access.log"                   // default file name for access logs
	cLogFilePrefix    = "access.log"                   // only process filenames starting with prefix
	cAllowListFile    = "ip-allowlist.txt"             // file containing allowed ip addresses
	cBlockListFile    = "ip-blocklist.txt"             // file containing blocked ip addresses
	cBlockUrlsFile    = "ip-blockurls.txt"             // file containing blocked url fragments
	cTableFamily      = "inet"                         // 'inet' handles both IPv4 and IPv6
	cTableName        = "firewall"
	cSetA_v4          = "allowlist_v4"
	cSetA_v6          = "allowlist_v6"
	cSetB_v4          = "blocklist_v4"
	cSetB_v6          = "blocklist_v6"
)

// Scan given dir path & read access logs. If process-zip-logs is true, process timestamped .gz
// log files as well.  Read logs, parse IP addresses, compare against urls in ip-blockurls.txt
// and construct a list of unique ip addresses. Save these ip addresses in ip-blocklist.txt.
// Use this blocked list of IPs (exclude entries in ip-allowlist.txt) and update blocklist_v4
// blocklist_v6, allowlist_v4, allowlist_v6 sets defined in nftables.
func main() {
	if os.Geteuid() != 0 {
		fmt.Println()
		fmt.Printf("    execution aborted: this program must be run with root privileges (sudo)\n\n")
		fmt.Printf("    USAGE:    sudo ipfirewall <nginx-log-dir> <process-zip-logs>\n")
		fmt.Printf("    EXAMPLE:  sudo ipfirewall /var/log/nginx false\n\n")
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "help" {
		fmt.Println()
		fmt.Printf("    USAGE:    sudo ipfirewall <nginx-log-dir> <process-zip-logs>\n")
		fmt.Printf("    EXAMPLE:  sudo ipfirewall /var/log/nginx false\n\n")
		return
	}

	dirPath := cDefaultDir
	processZipLogs := false
	if len(os.Args) >= 2 {
		dirPath = os.Args[1]
	}
	if len(os.Args) >= 3 {
		processZipLogs = (os.Args[2] == "true" || os.Args[2] == "1")
	}
	pathSep := string(os.PathSeparator)
	alistFile := dirPath + pathSep + cAllowListFile
	blistFile := dirPath + pathSep + cBlockListFile
	burlFile := dirPath + pathSep + cBlockUrlsFile
	allowIPs := make(map[string]struct{})
	blockIPs := make(map[string]struct{})

	blockUrls, e := loadArrFromFile(burlFile)
	if e != nil {
		fmt.Printf("error reading from file %s: %v\n", burlFile, e)
		return
	}
	e = loadMapFromFile(&allowIPs, alistFile)
	if e != nil {
		fmt.Printf("error reading from file %s: %v\n", alistFile, e)
		return
	}
	e = loadMapFromFile(&blockIPs, blistFile)
	if e != nil {
		fmt.Printf("error reading from file %s: %v\n", blistFile, e)
		return
	}
	cnt, e := processAccessLogs(&blockIPs, blockUrls, dirPath, processZipLogs)
	if e != nil {
		fmt.Printf("error reading access logs from dir %s: %v\n", dirPath, e)
		return
	}
	e = writeMapToFile(&blockIPs, blistFile)
	if e != nil {
		fmt.Printf("error writing to file %s: %v\n", blistFile, e)
		return
	}

	// prepare ipv4 and ipv6 addresses
	a4, a6, b4, b6, a4Cnt, a6Cnt, b4Cnt, b6Cnt := prepareIPs(&allowIPs, &blockIPs)
	if a4Cnt == 0 && a6Cnt == 0 && b4Cnt == 0 && b6Cnt == 0 {
		return
	}

	// init buffer to apply inet filter
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "flush set %s %s %s\n", cTableFamily, cTableName, cSetA_v4)
	fmt.Fprintf(&buf, "flush set %s %s %s\n", cTableFamily, cTableName, cSetA_v6)
	fmt.Fprintf(&buf, "flush set %s %s %s\n", cTableFamily, cTableName, cSetB_v4)
	fmt.Fprintf(&buf, "flush set %s %s %s\n", cTableFamily, cTableName, cSetB_v6)
	if a4 != nil && a4Cnt > 0 {
		fmt.Fprintf(&buf, "add element %s %s %s { ", cTableFamily, cTableName, cSetA_v4)
		buf.Write(*a4)
		buf.WriteString(" }\n")
	}
	if a6 != nil && a6Cnt > 0 {
		fmt.Fprintf(&buf, "add element %s %s %s { ", cTableFamily, cTableName, cSetA_v6)
		buf.Write(*a6)
		buf.WriteString(" }\n")
	}
	if b4 != nil && b4Cnt > 0 {
		fmt.Fprintf(&buf, "add element %s %s %s { ", cTableFamily, cTableName, cSetB_v4)
		buf.Write(*b4)
		buf.WriteString(" }\n")
	}
	if b6 != nil && b6Cnt > 0 {
		fmt.Fprintf(&buf, "add element %s %s %s { ", cTableFamily, cTableName, cSetB_v6)
		buf.Write(*b6)
		buf.WriteString(" }\n")
	}
	if e = execNftCmd(&buf); e != nil {
		fmt.Printf("error applying ruleset to nftables: %v\n", e)
		return
	}
	fmt.Printf("applied nft ruleset. new blockIPs (dups) = %d, total allowIPs = %d, total blockIPs = %d, allowlist_v4 = %d, allowlist_v6 = %d, blocklist_v4 = %d, blocklist_v6 = %d\n",
		cnt, len(allowIPs), len(blockIPs), a4Cnt, a6Cnt, b4Cnt, b6Cnt)

	// persist nft rules for future reboots
	e = saveNftRuleset()
	if e != nil {
		fmt.Printf("error saving ruleset to nftables.conf: %v\n", e)
	}
}

// Process access logs in given dir path and load in blockIPs.
// If processZipLogs is true then process all the .gz filesin dir,
// else only process the current access.log file.
func processAccessLogs(blockIPs *map[string]struct{}, blockUrls *[]string,
	dirPath string, processZipLogs bool) (cnt int, err error) {
	pathSep := string(os.PathSeparator)
	bLen := len(*blockUrls)
	if bLen == 0 {
		return 0, nil
	}

	var e error
	if !processZipLogs {
		fpath := dirPath + pathSep + cDefaultLogFile
		cnt, e = processAccessLog(blockIPs, blockUrls, fpath, false)
	} else {
		// traverse all log files in given directory and populate ip lists
		e = filepath.WalkDir(dirPath, func(path string, d fs.DirEntry, e2 error) error {
			if e2 != nil {
				return e2
			}
			if d.IsDir() {
				return nil
			}

			// parse filename without path
			fname := path
			if strings.HasPrefix(fname, dirPath+pathSep) {
				fname = path[len(dirPath)+1:]
			}
			fname = strings.ToLower(fname)

			// skip filenames not starting with prefix
			if !strings.HasPrefix(fname, cLogFilePrefix) {
				return nil
			}

			isGZ := strings.HasSuffix(fname, ".gz")
			cnt2, e2 := processAccessLog(blockIPs, blockUrls, path, isGZ)
			if e2 != nil {
				fmt.Printf("failed to process file %s: %v\n", path, e2)
				return nil
			}
			cnt += cnt2
			return nil
		})
	}

	if e != nil {
		return 0, e
	}
	return
}

// Process access log at given path and load in blockIPs.
// Return number of entries added to blockIPs and error (if any).
func processAccessLog(blockIPs *map[string]struct{}, blockUrls *[]string,
	filePath string, isGZ bool) (cnt int, err error) {
	bLen := len(*blockUrls)
	if bLen == 0 {
		return
	}
	file, e := os.Open(filePath)
	if e != nil {
		return 0, e
	}
	defer file.Close()

	// init file reader; handle .gz files
	var reader *bufio.Scanner
	if isGZ {
		gzRdr, e := gzip.NewReader(file)
		if e != nil {
			return 0, e
		}
		defer gzRdr.Close()
		reader = bufio.NewScanner(gzRdr)
	} else {
		reader = bufio.NewScanner(file)
	}

	// read file line by line
	for reader.Scan() {
		line := strings.TrimSpace(reader.Text())
		if idx := strings.Index(line, " "); idx != -1 {
			ip := line[:idx]
			block := false
			for x := 0; x < bLen; x++ {
				if idx = strings.Index(line, (*blockUrls)[x]); idx != -1 {
					block = true
					break
				}
			}
			if block {
				(*blockIPs)[ip] = struct{}{}
				cnt++
			}
		}
	}

	err = reader.Err()
	return
}

// read IPs from given IP maps, skip invalid IPs and construct comma
// separated list of IPv4 & IPv6 addresses for allowlists & blocklists.
func prepareIPs(allowIPs, blockIPs *map[string]struct{}) (ipA4,
	ipA6, ipB4, ipB6 *[]byte, ipA4Cnt, ipA6Cnt, ipB4Cnt, ipB6Cnt int) {
	var a4, a6, b4, b6 strings.Builder
	for ip := range *allowIPs {
		valid, ipv6 := checkIP(ip)
		if !valid {
			continue
		}
		if ipv6 {
			if a6.Len() > 0 {
				a6.WriteString(", ")
			}
			a6.WriteString(ip)
			ipA6Cnt++
		} else {
			if a4.Len() > 0 {
				a4.WriteString(", ")
			}
			a4.WriteString(ip)
			ipA4Cnt++
		}
	}
	for ip := range *blockIPs {
		if _, ok := (*allowIPs)[ip]; ok {
			continue
		}
		valid, ipv6 := checkIP(ip)
		if !valid {
			continue
		}
		if ipv6 {
			if b6.Len() > 0 {
				b6.WriteString(", ")
			}
			b6.WriteString(ip)
			ipB6Cnt++
		} else {
			if b4.Len() > 0 {
				b4.WriteString(", ")
			}
			b4.WriteString(ip)
			ipB4Cnt++
		}
	}

	bA4 := []byte(a4.String())
	bA6 := []byte(a6.String())
	bB4 := []byte(b4.String())
	bB6 := []byte(b6.String())
	ipA4 = &bA4
	ipA6 = &bA6
	ipB4 = &bB4
	ipB6 = &bB6
	return
}

// read entries from given file, return array of strings
func loadArrFromFile(fpath string) (arr *[]string, err error) {
	file, e := os.Open(fpath)
	if e != nil {
		return nil, e
	}
	defer file.Close()
	arr1 := []string{}
	reader := bufio.NewScanner(file)
	for reader.Scan() {
		s := strings.TrimSpace(reader.Text())
		if len(s) > 0 {
			arr1 = append(arr1, s)
		}
	}
	return &arr1, nil
}

// read entries from file with specified fpath, load them into given map
func loadMapFromFile(map1 *map[string]struct{}, fpath string) error {
	file, e := os.Open(fpath)
	if e != nil {
		return e
	}
	defer file.Close()
	reader := bufio.NewScanner(file)
	for reader.Scan() {
		s := strings.TrimSpace(reader.Text())
		if len(s) > 0 {
			(*map1)[s] = struct{}{}
		}
	}
	return nil
}

// write keys in given map to file with specified path
func writeMapToFile(map1 *map[string]struct{}, fpath string) error {
	file, e := os.Create(fpath)
	if e != nil {
		return e
	}
	defer file.Close()

	newline := []byte("\n")
	writer := bufio.NewWriter(file)
	for key := range *map1 {
		if _, e = writer.WriteString(key); e != nil {
			return e
		}
		if _, e = writer.Write(newline); e != nil {
			return e
		}
	}
	e = writer.Flush() // flush data to os file
	return e
}

// returns true if valid ip address or CIDR
// ipv6 is set to true if its IPV6 address
func checkIP(s string) (valid, ipv6 bool) {
	if a, e := netip.ParseAddr(s); e == nil {
		return true, a.Is6()
	}
	if a, e := netip.ParsePrefix(s); e == nil {
		return true, a.Addr().Is6()
	}
	return false, false
}

// pipe given ruleset directly into nft standard input
func execNftCmd(ruleset *bytes.Buffer) error {
	var stderr bytes.Buffer
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = ruleset
	cmd.Stderr = &stderr
	if e := cmd.Run(); e != nil {
		return fmt.Errorf("%v: %s", e, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// dump current in-memory nft ruleset to conf file (future reboots)
func saveNftRuleset() error {
	file, e := os.Create(cNftablesConfFile)
	if e != nil {
		return e
	}
	defer file.Close()

	var stderr bytes.Buffer
	cmd := exec.Command("nft", "list", "ruleset")
	cmd.Stdout = file
	cmd.Stderr = &stderr
	if e := cmd.Run(); e != nil {
		return fmt.Errorf("%v: %s", e, strings.TrimSpace(stderr.String()))
	}
	return nil
}
