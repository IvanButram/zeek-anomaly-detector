package main

import (
 "bufio"
 "encoding/json"
 "flag"
 "fmt"
 "log"
 "math"
 "net"
 "os"
 "sort"
)

type conn struct {
 TS float64 `json:"ts"`
 UID string `json:"uid"`
 Src string `json:"id.orig_h"`
 Dst string `json:"id.resp_h"`
 Port uint16 `json:"id.resp_p"`
 Proto string `json:"proto"`
 Orig *uint64 `json:"orig_bytes"`
 Resp *uint64 `json:"resp_bytes"`
}
type config struct { Server string; Window float64; Ports, Count int; Bytes uint64 }
type alert struct {
 TS float64 `json:"ts"`
 Rule string `json:"rule"`
 Source string `json:"source"`
 Destination string `json:"destination"`
 UID string `json:"uid"`
 Value uint64 `json:"value"`
 Threshold uint64 `json:"threshold"`
 Window float64 `json:"window_seconds,omitempty"`
}

func detect(rows []conn, cfg config) []alert {
 rows = append([]conn(nil), rows...)
 sort.SliceStable(rows, func(i,j int) bool { return rows[i].TS < rows[j].TS })
 var out []alert
 var active []conn
 seen := map[string]bool{}
 portAlarm := map[string]bool{}
 countAlarm := false
 for _, c := range rows {
  if seen[c.UID] { continue }; seen[c.UID] = true
  if c.Src != cfg.Server && c.Dst != cfg.Server { continue }
  emit := func(rule, src, dst string, value, threshold uint64, window float64) {
   out = append(out, alert{c.TS,rule,src,dst,c.UID,value,threshold,window})
  }
  if c.Orig != nil && *c.Orig >= cfg.Bytes { emit("volume_orig",c.Src,c.Dst,*c.Orig,cfg.Bytes,0) }
  if c.Resp != nil && *c.Resp >= cfg.Bytes { emit("volume_resp",c.Dst,c.Src,*c.Resp,cfg.Bytes,0) }
  if c.Proto != "tcp" || c.Dst != cfg.Server { continue }
  n := 0
  for _, old := range active { if old.TS > c.TS-cfg.Window { active[n]=old; n++ } }
  active = active[:n]
  beforePorts := map[uint16]bool{}
  for _, old := range active { if old.Src == c.Src { beforePorts[old.Port]=true } }
  if len(active) < cfg.Count { countAlarm=false }
  if len(beforePorts) < cfg.Ports { delete(portAlarm,c.Src) }
  active = append(active,c)
  beforePorts[c.Port]=true
  if len(active) >= cfg.Count && !countAlarm {
   emit("connection_rate","*",cfg.Server,uint64(len(active)),uint64(cfg.Count),cfg.Window); countAlarm=true
  }
  if len(beforePorts) >= cfg.Ports && !portAlarm[c.Src] {
   emit("distinct_ports",c.Src,c.Dst,uint64(len(beforePorts)),uint64(cfg.Ports),cfg.Window); portAlarm[c.Src]=true
  }
 }
 return out
}

func run() error {
 input := flag.String("input","","Zeek JSON conn.log")
 server := flag.String("server","","Monitored server IP (required)")
 window := flag.Float64("window",0,"Sliding window in seconds (required)")
 ports := flag.Int("ports",0,"Distinct TCP ports threshold (required)")
 count := flag.Int("connections",0,"Incoming TCP connection-record threshold (required)")
 volume := flag.Uint64("bytes",0,"Per-direction payload bytes threshold (required)")
 flag.Parse()
 if *input=="" || net.ParseIP(*server)==nil || *window<=0 || math.IsNaN(*window) || math.IsInf(*window,0) || *ports<=0 || *count<=0 || *volume==0 { return fmt.Errorf("input, valid server IP and positive thresholds are required") }
 f,err:=os.Open(*input); if err!=nil{return err}; defer f.Close()
 scanner:=bufio.NewScanner(f); scanner.Buffer(make([]byte,65536),4*1024*1024)
 var rows []conn
 line:=0
 for scanner.Scan() {
  line++; if len(scanner.Bytes())==0 {continue}
  var c conn
  if err:=json.Unmarshal(scanner.Bytes(),&c); err!=nil{return fmt.Errorf("line %d: %w",line,err)}
  if c.TS<=0 || math.IsNaN(c.TS) || math.IsInf(c.TS,0) || c.UID=="" || net.ParseIP(c.Src)==nil || net.ParseIP(c.Dst)==nil || c.Proto=="" {return fmt.Errorf("line %d: invalid required fields",line)}
  rows=append(rows,c)
 }
 if err:=scanner.Err();err!=nil{return err}
 alerts:=detect(rows,config{*server,*window,*ports,*count,*volume})
 encoder:=json.NewEncoder(os.Stdout)
 for _,a:=range alerts {if err:=encoder.Encode(a);err!=nil{return err}}
 fmt.Fprintf(os.Stderr,"Read %d records; emitted %d warnings. Warnings are not proof of attacks.\n",len(rows),len(alerts))
 return nil
}
func main(){if err:=run();err!=nil{log.Fatal(err)}}
