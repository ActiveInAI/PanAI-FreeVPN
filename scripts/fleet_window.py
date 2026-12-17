"""Desktop administrator console. The weekly timer can only run the check action."""
import json
from pathlib import Path
import subprocess
import sys
import threading
import time


def show(root, order, codes):
    sys.path.append('/usr/lib/python3/dist-packages')
    import gi
    gi.require_version('Gtk', '3.0')
    from gi.repository import Gtk, GLib

    window = Gtk.Window(title='PanAI-FreeVPN · 节点与升级中心')
    window.set_default_size(640, 430)
    window.set_border_width(24)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
    window.add(box)

    def label(text):
        widget = Gtk.Label(label=text, xalign=0)
        widget.set_line_wrap(True)
        box.pack_start(widget, False, False, 0)
        return widget

    label('节点健康').set_markup('<big><b>节点健康</b></big>')
    stamp = label('')
    rows = {key: label('') for key in order}
    box.pack_start(Gtk.Separator(), False, False, 0)
    label('Xray-core · 每周一 15:00 检查并下载正式版')
    latest = label('')
    versions = Gtk.ComboBoxText()
    box.pack_start(versions, False, False, 0)
    feedback = label('请先检查节点状态，再选择已下载版本。')
    actions = Gtk.Box(spacing=10)
    box.pack_end(actions, False, False, 0)
    buttons = []
    working = False
    launcher = Path(__file__).resolve().parents[1] / 'center'

    def refresh():
        status = root / 'status.json'
        state = json.loads(status.read_bytes()) if status.exists() else {}
        stamp.set_text(time.strftime('最近检查 %Y-%m-%d %H:%M', time.localtime(state['checked']))
                       if 'checked' in state else '等待首次检查')
        for key, widget in rows.items():
            row = state.get('nodes', {}).get(key, {})
            detail = (f"✓  {row['version']}  ·  {row['listeners']} 个入站  ·  出口已验证"
                      if row.get('status') == 'verified' else row.get('reason', '未登记'))
            widget.set_text(f"{codes[key]}      {detail}")
        check = root / 'last-check.json'
        if check.exists():
            release = json.loads(check.read_bytes())
            available = any(row.get('version') != release['version'] for row in state.get('nodes', {}).values())
            latest.set_text('最近下载 ' + release['version'] + (' · 请核对各节点版本' if available else ' · 各节点版本一致'))
        versions.remove_all()
        for path in sorted(root.glob('*/release.json'), reverse=True):
            versions.append_text(path.parent.name)
        versions.set_active(-1)

    def finish(result):
        nonlocal working
        working = False
        for button in buttons:
            button.set_sensitive(True)
        refresh()
        feedback.set_text(result)
        return False

    def execute(action, version):
        try:
            command = [str(launcher), action] + ([version] if version else [])
            result = subprocess.run(command, capture_output=True, text=True)
            message = '操作完成' if result.returncode == 0 else '操作中止，请查看本机事件记录。'
            if result.returncode and result.stdout.startswith(('检查或操作中止', '已有任务')):
                message = result.stdout.strip()
        except OSError:
            message = '无法启动节点管理程序'
        GLib.idle_add(finish, message)

    def start(button, action):
        nonlocal working
        version = versions.get_active_text() if action == 'upgrade' else None
        if action == 'upgrade':
            if not version:
                feedback.set_text('请先选择已下载的正式版本。')
                return
            dialog = Gtk.MessageDialog(transient_for=window, modal=True, message_type=Gtk.MessageType.QUESTION,
                                       buttons=Gtk.ButtonsType.OK_CANCEL, text=f'逐台升级至 {version}？')
            dialog.format_secondary_text('按 AKL、LAX、IAD 顺序执行。升级时连接可能短暂中断，验收失败会回滚当前节点并停止。')
            accepted = dialog.run() == Gtk.ResponseType.OK
            dialog.destroy()
            if not accepted:
                return
        working = True
        for item in buttons:
            item.set_sensitive(False)
        feedback.set_text('正在执行，请稍候…')
        threading.Thread(target=execute, args=(action, version)).start()

    for title, action in [('登记并验证', 'register'), ('检查并下载', 'check'), ('手动更新', 'upgrade')]:
        button = Gtk.Button(label=title)
        button.connect('clicked', start, action)
        buttons.append(button)
        actions.pack_start(button, True, True, 0)
    window.connect('delete-event', lambda *_: working)
    window.connect('destroy', Gtk.main_quit)
    refresh()
    window.show_all()
    Gtk.main()
    return 0
