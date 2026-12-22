// ==UserScript==
// @name         隐私遮挡 · 独立预览（授权版）
// @namespace    private-text-redaction-preview
// @version      0.2.0
// @updateURL    https://raw.githubusercontent.com/chenwen99990/privacy-mask/main/release.user.js
// @downloadURL  https://raw.githubusercontent.com/chenwen99990/privacy-mask/main/release.user.js
// @description  在独立窗口遮挡复制文本中的手机号和邮箱，不修改原网页，不上传文本。
// @match        https://*/*
// @match        http://*/*
// @grant        GM_registerMenuCommand
// @grant        GM_setClipboard
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_xmlhttpRequest
// @grant        GM_addValueChangeListener
// @connect      raw.githubusercontent.com
// @run-at       document-idle
// @noframes
// ==/UserScript==
(() => {
  'use strict';
  // 本版本只针对独立隐私文本预览，不操作原网页记录。
  const privacyProduct = 'private-text-redaction-preview-v1';
  const privacyConfigUrl = 'https://raw.githubusercontent.com/chenwen99990/privacy-mask/main/license.json';
  const privacyStorage = 'privacy-preview-authorization-v1';
  const halfHour = 30 * 60 * 1000, oneDay = 24 * 60 * 60 * 1000;
  let privacyAllowed = false, privacyExpiry = 0, privacyReason = '请先激活';
  let privacyEpoch = 0, checking = null;
  let closePrivacyPreview = null, refreshPrivacyAuthDialog = null;
  let expiryTimer = null;
  const readPrivacy = () => GM_getValue(privacyStorage, null);
  function applyPrivacyAccess(ok, reason, expiresAt = 0) {
    privacyAllowed = ok; privacyExpiry = expiresAt; privacyReason = reason;
    clearTimeout(expiryTimer);
    if (ok && expiresAt) {
      expiryTimer = setTimeout(() => {
        if (Date.now() >= privacyExpiry) applyPrivacyAccess(false, '离线宽限已结束，请联网验证');
      }, Math.max(0, expiresAt - Date.now()));
    }
    if (!ok && closePrivacyPreview) {
      closePrivacyPreview();
      showPrivacyActivation();
    }
    if (refreshPrivacyAuthDialog) refreshPrivacyAuthDialog();
  }
  async function privacyDigest(code) {
    const bytes = new TextEncoder().encode(privacyProduct + ':' + code);
    const result = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(result), x => x.toString(16).padStart(2, '0')).join('');
  }
  function fetchPrivacyConfig() {
    if (!privacyConfigUrl.startsWith('https://raw.githubusercontent.com/')) {
      return Promise.resolve({kind: 'configuration'});
    }
    return new Promise(resolve => {
      GM_xmlhttpRequest({
        method: 'GET',
        url: privacyConfigUrl + '?check=' + Date.now(),
        anonymous: true,
        timeout: 12000,
        headers: {'Cache-Control': 'no-cache'},
        onload: r => {
          if (r.status === 429 || r.status >= 500) return resolve({kind: 'network'});
          if (r.status !== 200) return resolve({kind: 'configuration'});
          try {
            const c = JSON.parse(r.responseText);
            if (c.product !== privacyProduct || typeof c.enabled !== 'boolean'
                || typeof c.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(c.sha256)) {
              return resolve({kind:'configuration'});
            }
            resolve({kind:'valid', config:c});
          } catch (_) { resolve({kind:'configuration'}); }
        },
        onerror: () => resolve({kind:'network'}),
        ontimeout: () => resolve({kind:'network'}),
        onabort: () => resolve({kind:'network'})
      });
    });
  }
  function privacyDecision(remote, digest, previous, now, newActivation) {
    if (remote.kind === 'valid') {
      if (!remote.config.enabled) return {ok:false, reason:'授权已停用', clear:true};
      if (remote.config.sha256 !== digest) return {ok:false, reason:'授权码不正确或已更换', clear:true};
      return {ok:true, reason:'授权有效', lastOk:now};
    }
    if (remote.kind === 'network' && !newActivation && previous?.digest === digest &&
        Number.isFinite(previous.lastOk) && now >= previous.lastOk && now - previous.lastOk < oneDay) {
      return {ok:true, reason:'离线宽限', lastOk:previous.lastOk};
    }
    return {ok:false, reason:remote.kind === 'network' ? '无法联网验证，或离线宽限已结束' : '授权配置尚未发布或无效'};
  }
  async function verifyPrivacy(digest, newActivation = false) {
    const token = ++privacyEpoch, previous = readPrivacy();
    const remote = await fetchPrivacyConfig();
    if (token !== privacyEpoch) return false;
    const decision = privacyDecision(remote, digest, previous, Date.now(), newActivation);
    if (decision.ok) {
      GM_setValue(privacyStorage, {digest, lastOk:decision.lastOk});
      applyPrivacyAccess(true, decision.reason, decision.lastOk + oneDay);
    } else {
      if (decision.clear && (!newActivation || previous?.digest === digest)) GM_setValue(privacyStorage, {digest, lastOk:0});
      applyPrivacyAccess(false, decision.reason);
    }
    return decision.ok;
  }
  function recheckPrivacy() {
    const previous = readPrivacy();
    if (!previous?.digest || checking) return checking || Promise.resolve(false);
    checking = verifyPrivacy(previous.digest).catch(() => {
      applyPrivacyAccess(false, '验证失败，请重试'); return false;
    }).finally(() => { checking = null; });
    return checking;
  }
  function showPrivacyActivation() {
    if (document.getElementById('private-preview-activation')) return;
    const host = document.createElement('div');
    host.id = 'private-preview-activation';
    host.style.cssText = 'all:initial!important;position:fixed!important;inset:0!important;z-index:2147483647!important;';
    const shadow = host.attachShadow({mode:'closed'});
    shadow.innerHTML = `<style>
    :host{font:14px/1.5 system-ui,sans-serif;color-scheme:light}
    *{box-sizing:border-box}.shade{position:absolute;inset:0;background:#0f172aa6;display:grid;place-items:center;padding:16px}
    section{background:#fff;color:#172033;border-radius:12px;width:min(400px,100%);padding:22px}
    h2{margin:0 0 10px}input{width:100%;padding:10px;border:1px solid #cbd5e1;border-radius:8px;margin:10px 0}
    button{font:600 14px system-ui;border:0;border-radius:7px;background:#2563eb;color:white;padding:10px 14px;cursor:pointer;margin-right:6px}
    button+button{background:#e2e8f0;color:#172033}button:disabled{opacity:.5}#reason{min-height:21px;color:#475569}
    </style><div class="shade"><section role="dialog" aria-modal="true" aria-label="隐私遮挡授权">
    <h2>隐私遮挡授权</h2><div>首次使用请输入授权码。</div>
    <input type="password" id="code" autocomplete="off" maxlength="128" placeholder="请输入授权码" aria-label="授权码">
    <p id="reason" role="status"></p><button id="activate">激活授权</button><button id="close">关闭</button>
    </section></div>`;
    const input = shadow.querySelector('#code'), status = shadow.querySelector('#reason');
    const button = shadow.querySelector('#activate');
    const close = () => { input.value = ''; host.remove(); refreshPrivacyAuthDialog = null; };
    refreshPrivacyAuthDialog = () => { status.textContent = privacyReason; };
    refreshPrivacyAuthDialog();
    shadow.querySelector('#close').onclick = close;
    button.onclick = async () => {
      if (!input.value.trim()) { status.textContent = '请输入授权码'; return; }
      button.disabled = true; status.textContent = '正在验证…';
      try {
        const digest = await privacyDigest(input.value.trim()); input.value = '';
        if (await verifyPrivacy(digest, true)) { close(); show(); }
        else status.textContent = privacyReason;
      } catch (_) { status.textContent = '验证失败，请重试'; }
      finally { button.disabled = false; }
    };
    input.onkeydown = e => { if (e.key === 'Enter') button.click(); };
    document.documentElement.append(host); input.focus();
  }
  async function openAuthorizedPrivacyPreview() {
    if (checking) await checking;
    if (privacyAllowed && Date.now() < privacyExpiry) return show();
    if (readPrivacy()?.digest && await recheckPrivacy()) return show();
    showPrivacyActivation();
  }

  function redact(input) {
    let phones = 0, emails = 0;
    const value = String(input)
      .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, () => {
        emails++; return '[邮箱已遮挡]';
      })
      .replace(/(?<![\w])(?:\+?86[\s-]?)?1[3-9]\d(?:[ -]?\d){8}(?!\d)/g, () => {
        phones++; return '[手机号已遮挡]';
      });
    return { value, phones, emails };
  }
  function show() {
    if (document.getElementById('private-redaction-preview')) return;
    const host = document.createElement('div');
    host.id = 'private-redaction-preview';
    host.style.cssText = 'all:initial!important;position:fixed!important;inset:0!important;z-index:2147483647!important;';
    const root = host.attachShadow({ mode: 'closed' });
    root.innerHTML = `<style>
      :host{color-scheme:light;font:14px/1.5 system-ui,sans-serif}
      *{box-sizing:border-box} .shade{position:absolute;inset:0;background:#0f172aa6;display:grid;place-items:center;padding:18px}
      .card{background:white;border-radius:12px;width:min(680px,100%);max-height:94vh;overflow:auto;padding:20px;color:#172033;box-shadow:0 20px 64px #0005}
      h2{font-size:20px;margin:0 0 6px} p{margin:5px 0 12px;color:#475569} label{display:block;font-weight:600;margin:12px 0 4px}
      textarea{width:100%;min-height:116px;border:1px solid #cbd5e1;border-radius:8px;padding:10px;resize:vertical;font:14px/1.6 system-ui,sans-serif;color:#172033;background:#f8fafc}
      .row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}button{font:600 14px system-ui,sans-serif;border:0;border-radius:7px;background:#2563eb;color:#fff;padding:9px 14px;cursor:pointer}
      button.secondary{background:#e2e8f0;color:#172033}button:disabled{opacity:.5;cursor:default} .tag{color:#9a3412;font-weight:600} #status{min-height:21px}
      </style><section class="shade"><div class="card" role="dialog" aria-modal="true" aria-label="隐私遮挡独立预览">
      <h2>隐私遮挡 · 独立预览</h2><p class="tag">输出已标记遮挡，原网页内容不变。</p>
      <p>仅处理你主动选中或粘贴的文字。不会上传、保存或更改网页数据。</p>
      <label for="raw">原文</label><textarea id="raw" autocomplete="off" spellcheck="false" placeholder="粘贴需要遮挡的文字"></textarea>
      <label for="out">脱敏文本</label><textarea id="out" readonly placeholder="点击下方生成预览"></textarea>
      <p id="status" role="status">当前仅识别中国大陆手机号和常见邮箱；其他敏感字段需人工检查。</p>
      <div class="row"><button id="mask">生成遮挡预览</button><button id="copy" disabled>复制脱敏文本</button><button class="secondary" id="clear">清空</button><button class="secondary" id="close">关闭</button></div>
      </div></section>`;
    const raw = root.querySelector('#raw'), out = root.querySelector('#out');
    const status = root.querySelector('#status'), copy = root.querySelector('#copy');
    raw.value = String(window.getSelection()?.toString() || '');
    const reset = () => { out.value = ''; copy.disabled = true; status.textContent = '请重新生成遮挡预览。'; };
    raw.addEventListener('input', reset);
    root.querySelector('#mask').addEventListener('click', () => {
      if (!privacyAllowed || Date.now() >= privacyExpiry) { close(); showPrivacyActivation(); return; }
      const r = redact(raw.value);
      out.value = '[隐私遮挡预览]\n' + r.value;
      status.textContent = '已遮挡手机号 ' + r.phones + ' 个、邮箱 ' + r.emails + ' 个。请检查其余敏感信息。';
      copy.disabled = false;
    });
    copy.addEventListener('click', () => {
      if (copy.disabled) return;
      if (!privacyAllowed || Date.now() >= privacyExpiry) { close(); showPrivacyActivation(); return; }
      try { GM_setClipboard(out.value, 'text'); status.textContent = '已复制带遮挡标识的文本。'; }
      catch (_) { status.textContent = '复制失败，请手动复制脱敏文本。'; }
    });
    root.querySelector('#clear').addEventListener('click', () => { raw.value = ''; reset(); raw.focus(); });
    const close = () => { raw.value = ''; out.value = ''; host.remove(); closePrivacyPreview = null; };
    closePrivacyPreview = close;
    root.querySelector('#close').addEventListener('click', close);
    root.addEventListener('keydown', e => { if (e.key === 'Escape') { e.stopPropagation(); close(); } });
    document.documentElement.append(host);
    raw.focus();
  }
  GM_registerMenuCommand('打开隐私遮挡预览', openAuthorizedPrivacyPreview);
  void recheckPrivacy();
  setInterval(() => { void recheckPrivacy(); }, halfHour);
  GM_addValueChangeListener(privacyStorage, (_key, _old, value, remote) => {
    if (remote && (!value || !value.lastOk)) applyPrivacyAccess(false, '授权已停用，请重新验证');
  });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && (!privacyAllowed || Date.now() >= privacyExpiry)) void recheckPrivacy();
  });
})();
