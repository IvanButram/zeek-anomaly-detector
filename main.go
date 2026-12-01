package main

import (
 "bufio"
 "encoding/json"
 "flag"
 "fmt"
 "io"
 "log"
 "os"
)

type Connection struct {
 TS float64 `json:"ts"`
 UID string `json:"uid"`
 Source string `json:"id.orig_h"`
 Destination string `json:"id.resp_h"`
 DestinationPort uint16 `json:"id.resp_p"`
 Protocol string `json:"proto"`
 Service string `json:"service"`
 OrigBytes *uint64 `json:"orig_bytes"`
 RespBytes *uint64 `json:"resp_bytes"`
}

func parseConnection(data []byte) (Connection, error) {
 var c Connection
 if err := json.Unmarshal(data, &c); err != nil { return c, err }
 if c.TS <= 0 || c.UID == "" || c.Source == "" || c.Destination == "" || c.Protocol == "" {
  return c, fmt.Errorf("missing required connection fields")
 }
 return c, nil
}

func readConnections(r io.Reader, out io.Writer, server string) error {
 scanner := bufio.NewScanner(r)
 scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
 line := 0
 for scanner.Scan() {
  line++
  if len(scanner.Bytes()) == 0 { continue }
  c, err := parseConnection(scanner.Bytes())
  if err != nil { return fmt.Errorf("line %d: %w", line, err) }
  if server != "" && c.Source != server && c.Destination != server { continue }
  if err := json.NewEncoder(out).Encode(c); err != nil { return err }
 }
 return scanner.Err()
}

func main() {
 path := flag.String("input", "", "Path to Zeek JSON conn.log (required)")
 server := flag.String("server", "", "Only include connections involving this IP")
 flag.Parse()
 if *path == "" { flag.Usage(); os.Exit(2) }
 f, err := os.Open(*path)
 if err != nil { log.Fatal(err) }
 defer f.Close()
 if err := readConnections(f, os.Stdout, *server); err != nil { log.Fatal(err) }
}
