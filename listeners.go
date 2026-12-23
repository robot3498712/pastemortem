package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type listener struct {
	Protocol string
	Port     int
	Address  netip.Addr
	UID      uint32
	Inode    uint64
}

func parseSocket(line, protocol, state string) (listener, bool, error) {
	f := strings.Fields(line)
	bad := errors.New("invalid kernel socket row")
	if len(f) < 10 {
		return listener{}, false, bad
	}
	if f[3] != state {
		return listener{}, false, nil
	}
	host, port, _ := strings.Cut(f[1], ":")
	addr, err := hex.DecodeString(host)
	if err != nil || len(addr) != 4 && len(addr) != 16 {
		return listener{}, false, bad
	}
	// All supported Linux targets expose /proc/net words in little-endian order.
	for i := 0; i < len(addr); i += 4 {
		slices.Reverse(addr[i : i+4])
	}
	address, _ := netip.AddrFromSlice(addr)
	number, portErr := strconv.ParseUint(port, 16, 16)
	uid, uidErr := strconv.ParseUint(f[7], 10, 32)
	inode, inodeErr := strconv.ParseUint(f[9], 10, 64)
	if errors.Join(portErr, uidErr, inodeErr) != nil {
		return listener{}, false, bad
	}
	return listener{protocol, int(number), address, uint32(uid), inode}, true, nil
}

func kernelListeners(root string) ([]listener, []string) {
	var rows []listener
	var problems []string
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open(filepath.Join(root, table))
		if err != nil {
			if !(strings.HasSuffix(table, "6") && errors.Is(err, os.ErrNotExist)) {
				problems = append(problems, "A socket table is unavailable")
			}
			continue
		}
		reader := bufio.NewScanner(f)
		reader.Scan()
		deadline := time.Now().Add(time.Second)
		state := "0A"
		if table[:3] == "udp" {
			state = "07"
		}
		for i := 0; reader.Scan(); i++ {
			if i >= 65536 || time.Now().After(deadline) {
				problems = append(problems, "Socket census reached its work limit")
				break
			}
			row, ok, err := parseSocket(reader.Text(), table[:3], state)
			if err != nil {
				problems = append(problems, "A socket table is unavailable")
				break
			}
			if ok {
				rows = append(rows, row)
			}
		}
		if reader.Err() != nil {
			problems = append(problems, "A socket table is unavailable")
		}
		f.Close()
	}
	return rows, problems
}

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("100::/64"),
}

func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		return true
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range notPublic {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

type socketKey struct {
	Protocol string
	Port     int
}

func publicListeners(c configuration, rows []listener) [][2]any {
	seen := map[socketKey]bool{}
	for _, row := range rows {
		if slices.Contains(c.PublicPorts[row.Protocol], row.Port) && publicAddress(row.Address) {
			seen[socketKey{row.Protocol, row.Port}] = true
		}
	}
	out := make([]socketKey, 0, len(seen))
	for key := range seen {
		out = append(out, key)
	}
	slices.SortFunc(out, func(a, b socketKey) int {
		if a.Protocol != b.Protocol {
			return strings.Compare(a.Protocol, b.Protocol)
		}
		return a.Port - b.Port
	})
	result := make([][2]any, 0, len(out))
	for _, key := range out {
		result = append(result, [2]any{key.Protocol, key.Port})
	}
	return result
}

var (
	inodePattern   = regexp.MustCompile(`\bino:(\d+)\s+sk:[0-9a-f]+`)
	processPattern = regexp.MustCompile(`\("([^"\r\n]{1,80})",pid=\d+,fd=\d+\)`)
)

func parseProcessNames(text string) map[uint64][]string {
	out := map[uint64][]string{}
	for line := range strings.SplitSeq(text, "\n") {
		matches := inodePattern.FindAllStringSubmatchIndex(line, -1)
		if len(matches) == 0 {
			continue
		}
		match := matches[len(matches)-1]
		inode, err := strconv.ParseUint(line[match[2]:match[3]], 10, 64)
		if err != nil {
			continue
		}
		found := map[string]bool{}
		for _, match := range processPattern.FindAllStringSubmatch(line[:match[0]], -1) {
			found[match[1]] = true
		}
		names := keys(found)
		if len(names) > 0 {
			out[inode] = names[:min(8, len(names))]
		}
	}
	return out
}

func namesForListeners(ports []int) (map[uint64][]string, bool) {
	command := []string{"ss", "-H", "-O", "-lntupe"}
	raw, err := runCommand(3*time.Second, nil, command...)
	if err == nil {
		return parseProcessNames(raw), true
	}
	out := map[uint64][]string{}
	deadline := time.Now().Add(4 * time.Second)
	var batches [][]int
	for len(ports) > 0 {
		n := min(16, len(ports))
		batches = append(batches, ports[:n])
		ports = ports[n:]
	}
	for len(batches) > 0 && time.Until(deadline) > 0 {
		batch := batches[0]
		batches = batches[1:]
		filters := make([]string, len(batch))
		for i, port := range batch {
			filters[i] = "sport = :" + strconv.Itoa(port)
		}
		raw, err = runCommand(min(time.Until(deadline), time.Second), nil,
			append(slices.Clone(command), "("+strings.Join(filters, " or ")+")")...)
		if err == nil {
			for inode, names := range parseProcessNames(raw) {
				out[inode] = names
			}
		} else if len(batch) > 1 {
			mid := len(batch) / 2
			batches = append([][]int{batch[:mid], batch[mid:]}, batches...)
		}
	}
	return out, false
}

func scanListeners(c configuration, listeners []listener, problems []string) inventoryScan {
	result := newScan()
	result.problems = append(result.problems, problems...)
	result.uncertain = len(problems) != 0
	accounts := map[uint32]map[socketKey]bool{}
	details := map[uint32]map[socketKey]map[string]map[uint64]bool{}
	for _, socket := range listeners {
		key := socketKey{socket.Protocol, socket.Port}
		if accounts[socket.UID] == nil {
			accounts[socket.UID] = map[socketKey]bool{}
		}
		accounts[socket.UID][key] = true
		if len(accounts[socket.UID]) > 64 {
			delete(details, socket.UID)
			continue
		}
		scope := "specific interface"
		if socket.Address.IsUnspecified() {
			scope = "wildcard"
		} else if socket.Address.IsLoopback() {
			scope = "loopback"
		}
		if details[socket.UID] == nil {
			details[socket.UID] = map[socketKey]map[string]map[uint64]bool{}
		}
		if details[socket.UID][key] == nil {
			details[socket.UID][key] = map[string]map[uint64]bool{}
		}
		if details[socket.UID][key][scope] == nil {
			details[socket.UID][key][scope] = map[uint64]bool{}
		}
		set := details[socket.UID][key][scope]
		if len(set) < 12 {
			set[socket.Inode] = true
		}
	}
	numbers := map[int]bool{}
	for _, sockets := range details {
		for key := range sockets {
			numbers[key.Port] = true
		}
	}
	ports := make([]int, 0, len(numbers))
	for port := range numbers {
		ports = append(ports, port)
	}
	slices.Sort(ports)
	names, complete := namesForListeners(ports)
	if !complete {
		result.problems = append(result.problems, "Socket process names may be incomplete")
	}
	evidence := map[string]map[string]bool{}
	for uid, sockets := range details {
		for key, scopes := range sockets {
			for scope, inodes := range scopes {
				owners := map[string]bool{}
				for inode := range inodes {
					for _, owner := range names[inode] {
						owners[owner] = true
					}
				}
				sorted := keys(owners)
				id := key.Protocol + " " + strconv.Itoa(key.Port)
				expected := c.DynamicListeners[uid]
				if key.Protocol == "udp" && key.Port >= 32768 && expected != "" &&
					(len(sorted) == 0 || len(sorted) == 1 && sorted[0] == expected) {
					id = "udp dynamic · " + expected
				}
				owner := "kernel or unknown"
				if len(sorted) > 0 {
					owner = strings.Join(sorted[:min(8, len(sorted))], ", ")
				}
				if evidence[id] == nil {
					evidence[id] = map[string]bool{}
				}
				evidence[id][scope+" · "+owner+" · UID "+strconv.FormatUint(uint64(uid), 10)] = true
			}
		}
	}
	for _, id := range keys(evidence) {
		if len(result.rows) >= maxInventoryRows {
			result.uncertain = true
			result.problems = append(result.problems, "Listener inventory reached its row limit")
			break
		}
		groups := keys(evidence[id])
		value := strings.Join(groups[:min(8, len(groups))], ", ")
		if len(groups) > 8 {
			value += " · " + strconv.Itoa(len(groups)-8) + " more owner/scope groups"
			result.problems = append(result.problems, "A listener has additional owner/scope groups")
		}
		result.rows[id] = value
	}
	for uid, sockets := range accounts {
		if len(sockets) <= 64 {
			continue
		}
		pairs := make([]socketKey, 0, len(sockets))
		for key := range sockets {
			pairs = append(pairs, key)
			result.withheld[key.Protocol+" "+strconv.Itoa(key.Port)] = true
		}
		if dynamic := c.DynamicListeners[uid]; dynamic != "" {
			result.withheld["udp dynamic · "+dynamic] = true
		}
		slices.SortFunc(pairs, func(a, b socketKey) int {
			if a.Protocol != b.Protocol {
				return strings.Compare(a.Protocol, b.Protocol)
			}
			return a.Port - b.Port
		})
		value := make([][2]any, 0, len(pairs))
		for _, key := range pairs {
			value = append(value, [2]any{key.Protocol, key.Port})
		}
		if len(result.rows) < maxInventoryRows {
			result.rows["UID "+strconv.FormatUint(uint64(uid), 10)+" listeners"] =
				"Oversized listener set · " + strconv.Itoa(len(sockets)) + " protocol/port pairs · sha256 " + digest(value)
		} else {
			result.uncertain = true
			result.problems = append(result.problems, "Listener inventory reached its row limit")
		}
	}
	return result
}
