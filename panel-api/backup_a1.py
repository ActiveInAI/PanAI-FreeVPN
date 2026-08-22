#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
# A1 关键数据每日冷备到 A2:roster名册/面板config/运维脚本/订阅文件 打包异地存 A2,保留最近7份。
# A1 磁盘挂时可在 A2 解包快速重建面板(见 /root/a1-backup/RESTORE.md)。
import subprocess,time,os,hashlib
KEY='/root/.ssh/id_ed25519'; A2='104.194.83.102'
ts=time.strftime('%Y%m%d-%H%M')
tar='/tmp/a1-backup-%s.tar.gz'%ts
FILES=('/etc/panai-panel /opt/panai-panel /var/www/sub /usr/local/bin/panai-node-user '
       '/etc/nginx/conf.d/panai-standalone.conf /etc/nginx/conf.d/panai-sub.conf '
       '/etc/systemd/system/panai-panel-api.service')
subprocess.run('tar czf %s %s 2>/dev/null'%(tar,FILES),shell=True,timeout=90)
sz=os.path.getsize(tar); md5=hashlib.md5(open(tar,'rb').read()).hexdigest()
def a2(cmd,t=25): return subprocess.run(['ssh','-i',KEY,'-o','StrictHostKeyChecking=no','-o','ConnectTimeout=10','-o','BatchMode=yes','root@'+A2,cmd],capture_output=True,text=True,timeout=t)
a2('mkdir -p /root/a1-backup')
subprocess.run('cat %s | ssh -i %s -o StrictHostKeyChecking=no -o BatchMode=yes root@%s "cat > /root/a1-backup/a1-backup-%s.tar.gz"'%(tar,KEY,A2,ts),shell=True,timeout=120)
rsz=a2('wc -c </root/a1-backup/a1-backup-%s.tar.gz'%ts).stdout.strip()
rmd5=a2('md5sum /root/a1-backup/a1-backup-%s.tar.gz'%ts).stdout.split()[0] if a2('md5sum /root/a1-backup/a1-backup-%s.tar.gz'%ts).stdout else ''
a2('ls -1t /root/a1-backup/a1-backup-*.tar.gz | tail -n +49 | xargs -r rm -f')
keep=a2('ls -1 /root/a1-backup/a1-backup-*.tar.gz | wc -l').stdout.strip()
os.remove(tar)
ok = str(sz)==rsz and md5==rmd5
print('[%s] A1冷备→A2: 本地%d字节 md5=%s'%(ts,sz,md5[:12]))
print('  A2收到=%s字节 md5=%s | 完整性=%s | A2现存%s份'%(rsz,rmd5[:12],'✓一致'if ok else'✗不一致需重传',keep))
