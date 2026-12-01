package main

import (
 "bytes"
 "encoding/json"
 "strings"
 "testing"
)

func TestJSONReportCompatibility(t *testing.T){
 a:=alert{TS:1,Rule:"volume_resp",Source:"192.0.2.2",Destination:"192.0.2.1",UID:"test",Value:200,Threshold:100}
 var out,summary bytes.Buffer
 if err:=writeReport(&out,&summary,[]alert{a},10,false);err!=nil{t.Fatal(err)}
 var got alert
 if err:=json.Unmarshal(out.Bytes(),&got);err!=nil{t.Fatal(err)}
 if got!=a {t.Fatalf("changed alert: %+v",got)}
 if summary.String()!="Read 10 records; emitted 1 warnings. Warnings are not proof of attacks.\n" {t.Fatal(summary.String())}
}
func TestPrettyReport(t *testing.T){
 a:=alert{TS:1,Rule:"connection_rate",Source:"*",Destination:"192.0.2.2",UID:"test",Value:20,Threshold:20,Window:10}
 var out,summary bytes.Buffer
 if err:=writeReport(&out,&summary,[]alert{a},36,true);err!=nil{t.Fatal(err)}
 for _,part:=range []string{"connection_rate","Все источники (суммарно)","192.0.2.2","20 записей","10 с","1970-01-01 00:00:01.000000 UTC","Прочитано записей: 36","Предупреждений: 1"} {
  if !strings.Contains(out.String(),part){t.Fatalf("missing %q in %s",part,out.String())}
 }
 if summary.Len()!=0 {t.Fatal("pretty summary leaked to stderr")}
}
func TestPrettyNoAlerts(t *testing.T){
 var out,summary bytes.Buffer
 if err:=writeReport(&out,&summary,nil,15,true);err!=nil{t.Fatal(err)}
 if !strings.Contains(out.String(),"Предупреждений: 0") || !strings.Contains(out.String(),"Условия срабатывания правил не выполнены."){t.Fatal(out.String())}
}
