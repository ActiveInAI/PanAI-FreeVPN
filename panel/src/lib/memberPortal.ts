import QRCode from 'qrcode';

export async function memberPortal(link: string) {
  const url = new URL(link);
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash ||
      !/\/u[0-9a-f]{8,32}$/.test(url.pathname)) throw new Error('订阅地址无效');
  const qr = await QRCode.toDataURL(url.href, { width: 300, margin: 2, errorCorrectionLevel: 'M' });
  const safe = url.href.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;');
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>个人订阅 · OpenGodAI FreeVPN</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#0b1016;color:#ecf1f7;font:16px/1.7 system-ui}
main{max-width:620px;margin:5vh auto;padding:24px}header{color:#ffd25b;font-weight:700}
h1{font-size:30px;margin:12px 0}img{display:block;width:min(100%,260px);margin:24px auto;border-radius:12px}
input,button{font:inherit;border-radius:10px;padding:12px;width:100%}input{background:#151e28;border:1px solid #485361;color:white}
button{margin:12px 0;background:#ffd25b;color:#15191f;font-weight:700;border:none;cursor:pointer}
small{color:#b9c6d3}summary{cursor:pointer}details{margin:16px 0}
</style></head><body><main><header>OpenGodAI FreeVPN</header><h1>我的订阅</h1>
<p>打开客户端，添加订阅并粘贴下方地址。更新订阅后，选择节点并连接。</p>
<input id="link" type="password" aria-label="个人订阅地址" readonly value="${safe}">
<button type="button" id="copy">复制订阅地址</button><div role="status" id="result"></div>
<details><summary>显示订阅二维码</summary><img alt="个人订阅二维码" src="${qr}"></details>
<small>此文件和二维码含个人接入凭据，仅供本人使用。换发订阅后请向管理员领取新文件。</small></main>
<script>
const field=document.getElementById('link');
document.getElementById('copy').onclick=async()=>{
 const status=document.getElementById('result');
 try {await navigator.clipboard.writeText(field.value);status.textContent='已复制，请在客户端中添加订阅。'}
 catch {field.type='text';field.select();status.textContent='浏览器限制了复制，请手动复制选中的地址。'}
};
</script></body></html>`;
}

export async function downloadPortal(link: string) {
  const body = await memberPortal(link);
  const file = URL.createObjectURL(new Blob([body], { type: 'text/html;charset=utf-8' }));
  const anchor = document.createElement('a');
  anchor.href = file;
  anchor.download = 'OpenGodAI-FreeVPN-membership.html';
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(file), 60000);
}
