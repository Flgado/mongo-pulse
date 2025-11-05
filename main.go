package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// ConnectionEvent matches the BPF struct connection_event_t
type ConnectionEvent struct {
	FD    uint32
	Port  uint32
	DstIP [16]byte // IPv4-mapped IPv6 format
	Flags uint8    // 0=IPv4, 1=IPv6
	_     [3]byte  // padding
}

// MongoDBEvent matches the BPF struct mongodb_event
type MongoDBEvent struct {
	PID         uint32
	FD          uint32
	RequestID   uint32
	PayloadSize uint32
	Encrypted   uint8   // Add encrypted flag
	_           [3]byte // padding
	Connection  ConnectionEvent
	Payload     [1024]byte
}

// QueryTiming matches the BPF struct query_timing_t
type QueryTiming struct {
	PID       uint32
	FD        uint32
	Delta     uint32 // Response time in nanoseconds
	RequestID uint32 // Request ID for correlation
}

// TimingStore holds pending events or timings waiting to be matched
type TimingStore struct {
	sync.Mutex
	pendingOps     map[string]*MongoDBEvent
	pendingTimings map[string]uint32
}

func NewTimingStore() *TimingStore {
	return &TimingStore{
		pendingOps:     make(map[string]*MongoDBEvent),
		pendingTimings: make(map[string]uint32),
	}
}

func keyFor(pid, fd, requestID uint32) string {
	return fmt.Sprintf("%d-%d-%d", pid, fd, requestID)
}

func (ts *TimingStore) AddOp(ev *MongoDBEvent) (matchedDelta uint32, ok bool) {
	k := keyFor(ev.PID, ev.FD, ev.RequestID)
	ts.Lock()
	defer ts.Unlock()
	if d, found := ts.pendingTimings[k]; found {
		delete(ts.pendingTimings, k)
		return d, true
	}

	ts.pendingOps[k] = ev
	return 0, false
}

func (ts *TimingStore) AddTiming(t QueryTiming) (matchedEv *MongoDBEvent, ok bool) {
	k := keyFor(t.PID, t.FD, t.RequestID)
	ts.Lock()
	defer ts.Unlock()
	if ev, found := ts.pendingOps[k]; found {
		delete(ts.pendingOps, k)
		return ev, true
	}

	// store timing for later op
	ts.pendingTimings[k] = t.Delta
	return nil, false
}

func main() {
	// Subscribe to signals for graceful shutdown
	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)

	// Allow the BPF subsystem to lock memory
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock:", err)
	}

	var objs bpfObjects
	if err := loadBpfObjects(&objs, nil); err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			log.Fatalf("verifier error: %+v\n", verr)
		} else {
			log.Fatalf("loading BPF objects: %v", err)
		}
	}

	tracepoints := []struct {
		category string
		name     string
		prog     *ebpf.Program
	}{
		{"syscalls", "sys_enter_write", objs.HandleWrite},
		{"syscalls", "sys_enter_read", objs.HandleEnterRead},
		{"syscalls", "sys_exit_read", objs.HandleExitRead},
		{"syscalls", "sys_enter_connect", objs.HandleConnect},
		{"syscalls", "sys_enter_close", objs.HandleClose},
	}

	var links []link.Link
	for _, tp := range tracepoints {
		l, err := link.Tracepoint(tp.category, tp.name, tp.prog, nil)
		if err != nil {
			log.Fatalf("❌ Failed to attach tracepoint %s/%s: %v", tp.category, tp.name, err)
		}
		links = append(links, l)
	}

	defer func() {
		for _, l := range links {
			l.Close()
		}
	}()
	defer objs.Close()

	// SSL library paths to try
	sslPaths := []string{
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"/usr/lib/x86_64-linux-gnu/libssl.so",
		"/lib/x86_64-linux-gnu/libssl.so.3",
		"/lib/x86_64-linux-gnu/libssl.so",
	}

	var sslLinks []link.Link

	encryptedTrafficEnabled := false
	// Try to attach to all found SSL libraries
	for _, sslPath := range sslPaths {
		if _, err := os.Stat(sslPath); os.IsNotExist(err) {
			continue
		}

		log.Printf("🔧 Attempting to attach SSL hooks to: %s", sslPath)

		ex, err := link.OpenExecutable(sslPath)
		if err != nil {
			log.Printf("   ❌ Failed to open %s: %v", sslPath, err)
			continue
		}

		// Try new OpenSSL 3.0+ functions first
		if writeUprobe, err := ex.Uprobe("SSL_write_ex", objs.SslWriteEx, nil); err != nil {
			log.Printf("   ❌ Failed SSL_write_ex uprobe: %v", err)
		} else {
			sslLinks = append(sslLinks, writeUprobe)
			encryptedTrafficEnabled = true
			log.Printf("   ✅ SSL_write_ex uprobe attached")
		}

		if readUprobe, err := ex.Uprobe("SSL_read_ex", objs.SslReadEx, nil); err != nil {
			log.Printf("   ❌ Failed SSL_read_ex uprobe: %v", err)
		} else {
			sslLinks = append(sslLinks, readUprobe)
			encryptedTrafficEnabled = true
			log.Printf("   ✅ SSL_read_ex uprobe attached")
		}

		if readUretprobe, err := ex.Uretprobe("SSL_read_ex", objs.SslRetReadEx, nil); err != nil {
			log.Printf("   ❌ Failed SSL_read_ex uretprobe: %v", err)
		} else {
			sslLinks = append(sslLinks, readUretprobe)
			encryptedTrafficEnabled = true
			log.Printf("   ✅ SSL_read_ex uretprobe attached")
		}
	}

	// Cleanup SSL links when done
	defer func() {
		for _, l := range sslLinks {
			l.Close()
		}
	}()

	if !encryptedTrafficEnabled {
		log.Println("⚠️  WARNING: No SSL uprobes attached!")
		log.Println("💡 This means encrypted MongoDB traffic won't be monitored")
	} else {
		log.Println("🔍 SSL monitoring enabled - encrypted traffic will be captured")
	}

	// Open ring buffer readers
	mongoRd, err := ringbuf.NewReader(objs.MongoQueries)
	if err != nil {
		log.Fatalf("opening mongo ringbuf reader: %s", err)
	}
	defer mongoRd.Close()

	timingRd, err := ringbuf.NewReader(objs.QueryTimings)
	if err != nil {
		log.Fatalf("opening timing ringbuf reader: %s", err)
	}
	defer timingRd.Close()

	log.Println("🚀 MongoDB eBPF monitor started")
	log.Println("🔍 Waiting for MongoDB operations...")

	store := NewTimingStore()

	go func() {
		for {
			record, err := mongoRd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				continue
			}

			var event MongoDBEvent
			if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
				continue
			}

			if delta, matched := store.AddOp(&event); matched {
				printMongoDBEventWithTiming(&event, delta)
			}
		}
	}()

	// Process timing events
	go func() {
		for {
			record, err := timingRd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					log.Println("Timing reader closed, exiting goroutine")
					return
				}
				log.Printf("reading from timing reader: %s", err)
				continue
			}

			var timing QueryTiming
			if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &timing); err != nil {
				log.Printf("parsing timing ringbuf event: %s", err)
				continue
			}

			if event, matched := store.AddTiming(timing); matched {
				printMongoDBEventWithTiming(event, timing.Delta)
			}
		}
	}()

	<-stopper
	log.Printf("👋 Received signal, exiting...")
}

func printMongoDBEventWithTiming(event *MongoDBEvent, delta uint32) {
	log.Printf("🔥 MongoDB Operation Detected!")
	log.Printf("   PID: %d", event.PID)
	log.Printf("   FD: %d", event.FD)
	log.Printf("   Request ID: %d", event.RequestID)
	log.Printf("   ⏱️  Response Time: %d ns", delta)
	if event.Encrypted != 0 {
		log.Printf("   🔒 This query was encrypted")
	}
	// Extract readable strings
	payload := event.Payload[:event.PayloadSize]
	allStrings := extractAllStrings(payload)
	if len(allStrings) > 0 {
		log.Printf("   📝 All Readable Strings: %v", allStrings)
	}

	// Show connection info if available
	if event.Connection.Port != 0 {
		log.Printf("   🌐 Connection: %s:%d", formatIPAddress(&event.Connection), event.Connection.Port)
	}

	log.Println("   " + strings.Repeat("-", 50))
}

func formatIPAddress(conn *ConnectionEvent) string {
	if conn.Flags == 0 { // IPv4
		return fmt.Sprintf("%d.%d.%d.%d",
			conn.DstIP[12], conn.DstIP[13], conn.DstIP[14], conn.DstIP[15])
	}
	// IPv6
	return fmt.Sprintf("%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
		conn.DstIP[0], conn.DstIP[1], conn.DstIP[2], conn.DstIP[3],
		conn.DstIP[4], conn.DstIP[5], conn.DstIP[6], conn.DstIP[7],
		conn.DstIP[8], conn.DstIP[9], conn.DstIP[10], conn.DstIP[11],
		conn.DstIP[12], conn.DstIP[13], conn.DstIP[14], conn.DstIP[15])
}

func extractAllStrings(payload []byte) []string {
	isPrintable := func(r rune) bool {
		return r >= 32 && r <= 126
	}

	var out []string
	fields := strings.FieldsFunc(string(payload), func(r rune) bool {
		return !isPrintable(r)
	})
	for _, f := range fields {
		if len(f) >= 2 {
			out = append(out, f)
		}
	}
	return out
}
