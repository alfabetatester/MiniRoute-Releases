package main

import (
 "encoding/json"
 "fmt"
 "net"
 "os"
 "runtime"
 "strings"
 "time"
 dnsengine "github.com/alfabetatester/MiniRoute/dns-engine"
 "github.com/miekg/dns"
)

func must(ok bool, message string) { if !ok { panic(message) } }
func main() {
 if len(os.Args) != 2 { panic("usage: policycheck snapshot.json") }
 data, err := os.ReadFile(os.Args[1]); if err != nil { panic(err) }
 var bundle struct {
    Blocks, Rewrites string
    Sources map[string]string
    Direct struct { Domains string `json:"whitelist_domains"` }
    Provenance struct { BlockCount, RewriteCount, DirectCount int }
 }
 if err = json.Unmarshal(data, &bundle); err != nil { panic(err) }
 must(len(bundle.Sources)==1 && bundle.Sources["oisd"]==bundle.Blocks, "unexpected ad list")
 must(len(strings.Fields(bundle.Direct.Domains))==bundle.Provenance.DirectCount,"direct rule count mismatch")
 runtime.GC(); var before,after runtime.MemStats;runtime.ReadMemStats(&before)
 start:=time.Now()
 p,err := dnsengine.ParseMiniRoutePolicy(bundle.Blocks,bundle.Rewrites); if err != nil { panic(err) }
 must(p.BlockCount==bundle.Provenance.BlockCount && p.RewriteCount==bundle.Provenance.RewriteCount,"native parser discarded rules")
 loadTime:=time.Since(start);runtime.GC();runtime.ReadMemStats(&after)
 fmt.Printf("Native loaded %d blocks + %d rewrites in %s; live heap delta %.2f MiB\n",p.BlockCount,p.RewriteCount,loadTime,float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/(1024*1024))
 for _,host:=range []string{"chatgpt.com","claude.ai","gemini.google.com"} {
   rule,ok:=p.Rewrite(host); must(ok,"missing SmartDNS "+host)
   for _,typ:=range []uint16{dns.TypeA,dns.TypeAAAA,dns.TypeHTTPS,dns.TypeSVCB} {
     q:=new(dns.Msg); q.SetQuestion(dns.Fqdn(host),typ); wire,_:=q.Pack()
     reply,_,handled,err:=p.Answer(wire); must(err==nil && handled,"query not handled "+host)
     msg:=new(dns.Msg); must(msg.Unpack(reply)==nil,"invalid DNS response")
     must(msg.Rcode==dns.RcodeSuccess,"critical domain blocked: "+host)
     if typ==dns.TypeA {
       must(len(msg.Answer)>0,"no A records: "+host)
       for _,rr:=range msg.Answer {
         a,ok:=rr.(*dns.A); must(ok && a.A!=nil && !a.A.IsUnspecified(),"invalid A record: "+host)
         match:=false; for _,target:=range strings.Split(rule.Target,",") { if a.A.Equal(net.ParseIP(target)) { match=true;break } }
         must(match,"unexpected A address: "+host)
       }
     }
   }
   fmt.Printf("%s: rewrite and DNS response verified\n",host)
 }
 blockRules:=strings.Fields(bundle.Blocks)
 for _,idx:=range []int{0,len(blockRules)/2,len(blockRules)-1} {
   name:=strings.TrimSuffix(strings.TrimPrefix(blockRules[idx],"||"),"^")
   for _,host:=range []string{name,"test."+name} {
     q:=new(dns.Msg); q.SetQuestion(dns.Fqdn(host),dns.TypeA);wire,_:=q.Pack()
     reply,_,handled,err:=p.Answer(wire);must(err==nil && handled,"listed ad not blocked: "+host)
     msg:=new(dns.Msg);must(msg.Unpack(reply)==nil && msg.Rcode==dns.RcodeNameError,"wrong block result: "+host)
   }
 }
 qControl:=new(dns.Msg);qControl.SetQuestion("example.com.",dns.TypeA);controlWire,_:=qControl.Pack()
 _,_,handled,err:=p.Answer(controlWire);must(err==nil && !handled,"ordinary control blocked")
 fmt.Println("OISD exact + subdomain blocking and ordinary domain control verified")
 q:=new(dns.Msg); q.SetQuestion("unlisted.example.com.",dns.TypeA); wire,_:=q.Pack()
 start=time.Now();for i:=0;i<100000;i++ { _,_,_,err:=p.Answer(wire);if err!=nil {panic(err)} }
 fmt.Printf("100000 unlisted DNS policy lookups: %s (DNS parsing included)\n",time.Since(start))
}
