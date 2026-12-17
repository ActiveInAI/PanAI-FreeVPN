#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
# A1 关键数据冷备到 A2:roster名册/面板config/运维脚本/订阅文件 打包异地存 A2。
# 实际由 cron 每小时跑(`5 * * * *`),A2 侧保留最近 48 份 —— 注释原先写"每日/7份",
# 与 crontab 和 `tail -n +49` 都对不上,2026-09-07 按实际订正。
# A1 磁盘挂时可在 A2 解包快速重建面板(见 /root/a1-backup/RESTORE.md)。
import subprocess,time,os,hashlib,atexit,json,re
from pathlib import Path
import panai_ha_state as _state
import panai_ha_config as _shared_cfg
# 临时包里有 cert.key、admin_key、飞书 app_secret、厂商 API Key,以及全部 229 个
# 账号 UUID(UUID 就是 VLESS 凭据本体)。默认 umask 会把它生成成 644,
# 而 /tmp 是世界可写目录 —— 本机四个有登录 shell 的服务账户都能整包读走。
# 2026-09-07 真的在 /tmp 里发现过一份 8/29 的 644 残留,躺了 9 天没人知道。
from panai_ha_gate import acquire_writer_lease
_HA_LEASE = acquire_writer_lease()

def canonical_backup():
    backend=_state.get_backend();_state.check_writer_role()
    metadata,raw=backend.client.request('snapshot');backend.guard(metadata)
    directory=Path('/var/backups/panai-panel-authority');directory.mkdir(parents=True,mode=0o700)
    directory.chmod(0o700)
    target=directory/('checkpoint-'+time.strftime('%Y%m%d-%H%M%S')+'.json')
    fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
    if backend.ha.digest(target.read_bytes())!=metadata['sha256']:raise RuntimeError('canonical backup readback mismatch')
    archives=sorted(path for path in directory.glob('checkpoint-*.json') if re.fullmatch(r'checkpoint-[0-9]{8}-[0-9]{6}\.json',path.name))
    for old in archives[:-48]:
        backend.ha.protected(old);old.unlink()
    print('canonical_backup_verified epoch=%d revision=%d sha256=%s'%(metadata['epoch'],metadata['revision'],metadata['sha256']))


def legacy_backup():
    os.umask(0o077)
    # 2026-09-17:USA-LAX-A2 退订,冷备落地机=值守机 USA-IAD-A1。
    KEY='/root/.ssh/id_ed25519'; A2='192.0.2.232'
    ts=time.strftime('%Y%m%d-%H%M')
    tar='/tmp/a1-backup-%s.tar.gz'%ts
    FILES=('/etc/panai-panel /opt/panai-panel /var/www/sub /usr/local/bin/panai-node-user '
           '/etc/nginx/conf.d/panai-standalone.conf /etc/nginx/conf.d/panai-sub.conf '
           '/etc/systemd/system/panai-panel-api.service')
    subprocess.run('tar czf %s %s 2>/dev/null'%(tar,FILES),shell=True,timeout=90)
    sz=os.path.getsize(tar); md5=hashlib.md5(open(tar,'rb').read()).hexdigest()
    # 清理登记在 atexit,不放在末尾。原先 os.remove 写在最后一行之前,
    # 中间任何一步(ssh 超时、A2 不可达)抛异常都会把这个含全部凭据的包留在 /tmp。
    atexit.register(lambda: os.path.exists(tar) and os.remove(tar))
    def a2(cmd,t=25): return subprocess.run(['ssh','-i',KEY,'-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=10','-o','BatchMode=yes','root@'+A2,cmd],capture_output=True,text=True,timeout=t)
    a2('mkdir -p /root/a1-backup && chmod 700 /root/a1-backup')
    subprocess.run('cat %s | ssh -i %s -o StrictHostKeyChecking=yes -o BatchMode=yes root@%s "umask 077; cat > /root/a1-backup/a1-backup-%s.tar.gz"'%(tar,KEY,A2,ts),shell=True,timeout=120)
    # 本地 umask 管不到远端:落地文件的权限由**远端 shell** 的 umask 决定,
    # 所以既要在远端命令里显式 umask 077,也要把历史上已经落成 644 的补回来。
    # 这一条是实测发现的 —— 本地改完 umask 后,A2 上的新包仍然是 644。
    a2('chmod 600 /root/a1-backup/*.tar.gz 2>/dev/null')
    rsz=a2('wc -c </root/a1-backup/a1-backup-%s.tar.gz'%ts).stdout.strip()
    rmd5=a2('md5sum /root/a1-backup/a1-backup-%s.tar.gz'%ts).stdout.split()[0] if a2('md5sum /root/a1-backup/a1-backup-%s.tar.gz'%ts).stdout else ''
    a2('ls -1t /root/a1-backup/a1-backup-*.tar.gz | tail -n +49 | xargs -r rm -f')
    keep=a2('ls -1 /root/a1-backup/a1-backup-*.tar.gz | wc -l').stdout.strip()
    ok = str(sz)==rsz and md5==rmd5
    print('[%s] A1冷备→A2: 本地%d字节 md5=%s'%(ts,sz,md5[:12]))
    print('  A2收到=%s字节 md5=%s | 完整性=%s | A2现存%s份'%(rsz,rmd5[:12],'✓一致'if ok else'✗不一致需重传',keep))


def main():
    if _state.enabled():canonical_backup()
    else:legacy_backup()

if __name__=='__main__':
    main()
