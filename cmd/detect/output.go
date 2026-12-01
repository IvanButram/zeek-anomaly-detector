package main

import (
 "encoding/json"
 "fmt"
 "io"
 "strings"
 "time"
)

func prettyAlert(a alert, number int) string {
 title := a.Rule
 unit := ""
 switch a.Rule {
 case "distinct_ports": title="Обращения к различным TCP-портам"; unit=" портов"
 case "connection_rate": title="Всплеск входящих TCP-соединений"; unit=" записей"
 case "volume_orig": title="Превышение объёма передачи инициатора"; unit=" байт"
 case "volume_resp": title="Превышение объёма передачи ответчика"; unit=" байт"
 }
 source:=a.Source
 if source=="*" {source="Все источники (суммарно)"}
 var b strings.Builder
 fmt.Fprintf(&b,"[ПРЕДУПРЕЖДЕНИЕ %d] %s\n",number,title)
 fmt.Fprintf(&b,"  Правило:     %s\n",a.Rule)
 fmt.Fprintf(&b,"  Источник:    %s\n  Получатель:  %s\n",source,a.Destination)
 fmt.Fprintf(&b,"  Значение:    %d%s\n  Порог:       %d%s\n",a.Value,unit,a.Threshold,unit)
 if a.Window>0 {fmt.Fprintf(&b,"  Окно:        %g с\n",a.Window)}
 if a.Rule=="volume_orig" || a.Rule=="volume_resp" {
  fmt.Fprintf(&b,"  Объём:       %.3f МиБ; порог %.3f МиБ\n",float64(a.Value)/1048576,float64(a.Threshold)/1048576)
 }
 fmt.Fprintf(&b,"  Начало соединения (UTC): %s\n",time.UnixMicro(int64(a.TS*1e6)).UTC().Format("2006-01-02 15:04:05.000000 MST"))
 fmt.Fprintf(&b,"  ts Zeek:     %.6f\n  UID:         %s\n\n",a.TS,a.UID)
 return b.String()
}

func writeReport(out, summary io.Writer, alerts []alert, records int, pretty bool) error {
 if pretty {
  if _,err:=fmt.Fprintln(out,"Результат анализа журнала Zeek\n");err!=nil{return err}
  for i,a:=range alerts {if _,err:=io.WriteString(out,prettyAlert(a,i+1));err!=nil{return err}}
  if _,err:=fmt.Fprintf(out,"Прочитано записей: %d\nПредупреждений: %d\n",records,len(alerts));err!=nil{return err}
  if len(alerts)==0 {if _,err:=fmt.Fprintln(out,"Условия срабатывания правил не выполнены.");err!=nil{return err}}
  _,err:=fmt.Fprintln(out,"Предупреждение не доказывает атаку. Трафик не блокируется.")
  return err
 }
 encoder:=json.NewEncoder(out)
 for _,a:=range alerts {if err:=encoder.Encode(a);err!=nil{return err}}
 _,err:=fmt.Fprintf(summary,"Read %d records; emitted %d warnings. Warnings are not proof of attacks.\n",records,len(alerts))
 return err
}
