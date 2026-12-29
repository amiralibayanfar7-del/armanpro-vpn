package main

import (
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const defaultSockBuf = 4 * 1024 * 1024 // 4 MB socket buffer for high-speed throughput

var pktPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 65535)
		return &buf
	},
}

func sendObfuscationBurst(conn *net.UDPConn, count int) {
	for i := 0; i < count; i++ {
		n := 24 + (i*17)%49
		pkt := make([]byte, n)
		_, _ = rand.Read(pkt)
		// Avoid WireGuard type byte 1..4 at byte[0]
		if pkt[0] >= 1 && pkt[0] <= 4 {
			pkt[0] = 0x5A
		}
		_, _ = conn.Write(pkt)
		time.Sleep(2 * time.Millisecond)
	}
}

func isWGHandshakeInit(pkt []byte) bool {
	return len(pkt) >= 148 && pkt[0] == 1 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0
}

func runRelay(listenAddr, remoteAddr string, obfsCount int) error {
	lAddr, err := net.ResolveUDPAddr("udp4", listenAddr)
	if err != nil {
		return fmt.Errorf("resolve listen: %w", err)
	}
	rAddr, err := net.ResolveUDPAddr("udp4", remoteAddr)
	if err != nil {
		return fmt.Errorf("resolve remote: %w", err)
	}

	localConn, err := net.ListenUDP("udp4", lAddr)
	if err != nil {
		return fmt.Errorf("listen udp: %w", err)
	}
	defer localConn.Close()
	_ = localConn.SetReadBuffer(defaultSockBuf)
	_ = localConn.SetWriteBuffer(defaultSockBuf)

	remoteConn, err := net.DialUDP("udp4", nil, rAddr)
	if err != nil {
		return fmt.Errorf("dial remote: %w", err)
	}
	defer remoteConn.Close()
	_ = remoteConn.SetReadBuffer(defaultSockBuf)
	_ = remoteConn.SetWriteBuffer(defaultSockBuf)

	var clientAddr atomic.Value
	var lastObfs atomic.Int64

	fmt.Printf("READY %s -> %s (obfs=%d)\n", localConn.LocalAddr().String(), remoteAddr, obfsCount)
	_ = os.Stdout.Sync()

	errCh := make(chan error, 2)

	// Remote -> Local
	go func() {
		for {
			bp := pktPool.Get().(*[]byte)
			buf := *bp
			n, err := remoteConn.Read(buf)
			if err != nil {
				pktPool.Put(bp)
				errCh <- err
				return
			}
			if v := clientAddr.Load(); v != nil {
				cAddr := v.(*net.UDPAddr)
				_, _ = localConn.WriteToUDP(buf[:n], cAddr)
			}
			pktPool.Put(bp)
		}
	}()

	// Local -> Remote
	go func() {
		for {
			bp := pktPool.Get().(*[]byte)
			buf := *bp
			n, addr, err := localConn.ReadFromUDP(buf)
			if err != nil {
				pktPool.Put(bp)
				errCh <- err
				return
			}
			clientAddr.Store(addr)
			now := time.Now().UnixMilli()
			if obfsCount > 0 && (isWGHandshakeInit(buf[:n]) || lastObfs.Load() == 0) {
				if now-lastObfs.Load() > 250 {
					lastObfs.Store(now)
					sendObfuscationBurst(remoteConn, obfsCount)
				}
			}
			_, _ = remoteConn.Write(buf[:n])
			pktPool.Put(bp)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sigCh:
		return nil
	case err := <-errCh:
		return err
	}
}

func runWFPGuard(ifaceName string, ifaceIdx uint, programsCSV string, blockIPv6 bool, parentPID int) error {
	idx := uint32(ifaceIdx)
	if idx == 0 && ifaceName != "" {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			found, err := findInterfaceIndex(ifaceName)
			if err == nil && found > 0 {
				idx = found
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	var programs []string
	for _, p := range strings.Split(programsCSV, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			programs = append(programs, p)
		}
	}
	sess, err := startWFP(WFPRules{
		Interface: idx,
		Programs:  programs,
		BlockIPv6: blockIPv6,
	})
	if err != nil {
		return err
	}
	defer sess.Close()
	fmt.Printf("WFP_ACTIVE iface=%d ipv6_block=%v\n", idx, blockIPv6)
	_ = os.Stdout.Sync()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			return nil
		case <-ticker.C:
			if parentPID > 0 {
				if proc, err := os.FindProcess(parentPID); err == nil {
					if err := proc.Signal(syscall.Signal(0)); err != nil {
						// On Windows Signal(0) isn't supported; fallback handled below if needed
						_ = err
					}
				}
			}
		}
	}
}

func runRace(targetsCSV string, timeoutMs int) {
	targets := strings.Split(targetsCSV, ",")
	results := make(map[string]int64, len(targets))
	var mu sync.Mutex
	var wg sync.WaitGroup
	timeout := time.Duration(timeoutMs) * time.Millisecond

	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			start := time.Now()
			conn, err := net.DialTimeout("tcp", target, timeout)
			rtt := int64(-1)
			if err == nil {
				rtt = time.Since(start).Milliseconds()
				if rtt == 0 {
					rtt = 1
				}
				_ = conn.Close()
			}
			mu.Lock()
			results[target] = rtt
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	enc, _ := json.Marshal(results)
	fmt.Println(string(enc))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: armanpro-core <relay|wfp|race> [flags]")
		os.Exit(2)
	}
	sub := os.Args[1]
	switch sub {
	case "relay":
		fs := flag.NewFlagSet("relay", flag.ExitOnError)
		listen := fs.String("listen", "127.0.0.1:41820", "local UDP listen address")
		remote := fs.String("remote", "", "remote UDP endpoint ip:port")
		obfs := fs.Int("obfs", 5, "pre-handshake obfuscation packets")
		_ = fs.Parse(os.Args[2:])
		if *remote == "" {
			fmt.Fprintln(os.Stderr, "-remote is required")
			os.Exit(2)
		}
		if err := runRelay(*listen, *remote, *obfs); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "wfp":
		fs := flag.NewFlagSet("wfp", flag.ExitOnError)
		ifaceName := fs.String("iface-name", "ArmanProTUN", "TUN interface name")
		ifaceIdx := fs.Uint("iface", 0, "TUN interface index")
		programs := fs.String("programs", "", "comma-separated executable paths")
		blockIPv6 := fs.Bool("block-ipv6", true, "block IPv6 outside TUN")
		parentPID := fs.Int("parent-pid", 0, "optional parent pid")
		_ = fs.Parse(os.Args[2:])
		if err := runWFPGuard(*ifaceName, *ifaceIdx, *programs, *blockIPv6, *parentPID); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "race":
		fs := flag.NewFlagSet("race", flag.ExitOnError)
		targets := fs.String("targets", "", "comma-separated host:port targets")
		timeoutMs := fs.Int("timeout", 1500, "timeout in ms")
		_ = fs.Parse(os.Args[2:])
		runRace(*targets, *timeoutMs)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", sub)
		os.Exit(2)
	}
}
