package main

import (
 "bytes"
 "strings"
 "testing"
)

func TestParseConnection(t *testing.T) {
 raw := []byte(`{"ts":1,"uid":"test","id.orig_h":"192.0.2.1","id.resp_h":"192.0.2.2","id.resp_p":80,"proto":"tcp","orig_bytes":95,"resp_bytes":857}`)
 c, err := parseConnection(raw)
 if err != nil { t.Fatal(err) }
 if c.DestinationPort != 80 || c.RespBytes == nil || *c.RespBytes != 857 { t.Fatalf("unexpected connection: %+v", c) }
}

func TestMissingFields(t *testing.T) {
 if _, err := parseConnection([]byte(`{}`)); err == nil { t.Fatal("expected validation error") }
}

func TestServerFilter(t *testing.T) {
 raw := `{"ts":1,"uid":"test","id.orig_h":"192.0.2.1","id.resp_h":"192.0.2.2","proto":"tcp"}`
 var out bytes.Buffer
 if err := readConnections(strings.NewReader(raw), &out, "192.0.2.3"); err != nil { t.Fatal(err) }
 if out.Len() != 0 { t.Fatal("unrelated connection was not filtered") }
}
