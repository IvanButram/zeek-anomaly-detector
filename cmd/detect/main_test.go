package main

import "testing"

func TestRulesAndSorting(t *testing.T){
 size:=uint64(100)
 rows:=[]conn{
  {TS:2,UID:"b",Src:"192.0.2.1",Dst:"192.0.2.2",Port:81,Proto:"tcp",Resp:&size},
  {TS:1,UID:"a",Src:"192.0.2.1",Dst:"192.0.2.2",Port:80,Proto:"tcp"},
 }
 got:=detect(rows,config{"192.0.2.2",10,2,2,100})
 rules:=map[string]bool{}
 for _,a:=range got{rules[a.Rule]=true}
 if len(got)!=3 || !rules["volume_resp"] || !rules["connection_rate"] || !rules["distinct_ports"]{t.Fatalf("unexpected alerts: %+v",got)}
}
func TestWindowBoundaryAndDedup(t *testing.T){
 rows:=[]conn{
  {TS:1,UID:"a",Src:"192.0.2.1",Dst:"192.0.2.2",Port:80,Proto:"tcp"},
  {TS:1,UID:"a",Src:"192.0.2.1",Dst:"192.0.2.2",Port:80,Proto:"tcp"},
  {TS:11,UID:"b",Src:"192.0.2.1",Dst:"192.0.2.2",Port:81,Proto:"tcp"},
 }
 if got:=detect(rows,config{"192.0.2.2",10,2,2,100});len(got)!=0{t.Fatalf("unexpected alerts: %+v",got)}
}
