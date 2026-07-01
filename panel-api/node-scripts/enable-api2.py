import json,subprocess,os,shutil
CFG="/usr/local/etc/xray/config.json"
c=json.load(open(CFG))
ib=[x for x in c["inbounds"] if x.get("protocol")=="vless"][0]
ib["tag"]="vless-in"
c["api"]={"tag":"api","services":["HandlerService","StatsService"]}
c["inbounds"]=[x for x in c["inbounds"] if x.get("tag")!="api"]
c["inbounds"].append({"listen":"127.0.0.1","port":10085,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"},"tag":"api"})
c.setdefault("routing",{}).setdefault("rules",[])
c["routing"]["rules"]=[r for r in c["routing"]["rules"] if r.get("outboundTag")!="api"]
c["routing"]["rules"].insert(0,{"type":"field","inboundTag":["api"],"outboundTag":"api"})
c.setdefault("policy",{"system":{"statsInboundUplink":True,"statsInboundDownlink":True}})
tmp="/usr/local/etc/xray/.apitest.json"   # .json 后缀!
open(tmp,"w").write(json.dumps(c,indent=2))
t=subprocess.run(["/usr/local/bin/xray","run","-test","-config",tmp],capture_output=True,text=True)
if t.returncode!=0:
    print("TEST_FAIL:",(t.stdout+t.stderr)[-300:]); os.remove(tmp); raise SystemExit(1)
shutil.copy2(CFG,CFG+".bak-preapi"); os.replace(tmp,CFG)
subprocess.run(["systemctl","restart","xray"])
print("API_ENABLED_OK")
