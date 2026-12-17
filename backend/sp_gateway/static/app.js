const IDP_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;

const state = {
  samlResponse: null,
  acsResult: null,
  wallets: [],
  lastVerifyPayload: null,
  countdownTimer: null,
};

const ATTACK_CATALOG = [
  { id: "TC-01", title: "正常双向增强登录", mech: "合法 LDAP 口令 + SAML 断言 + 绑定钱包实时签名", expected: "OK" },
  { id: "TC-02", title: "挑战重放攻击测试", mech: "截获 TC-01 已消费 nonce 与有效签名二次提交", expected: "NONCE_REPLAYED" },
  { id: "TC-03", title: "过期挑战时间戳测试", mech: "提交超过 120s 有效期 (TTL=-10s) 的签名", expected: "NONCE_EXPIRED" },
  { id: "TC-04", title: "LDAP 目录失陷模拟", mech: "掌握合法口令与 SAML 断言，用攻击者私钥伪造签名", expected: "INVALID_WALLET_SIGNATURE" },
  { id: "TC-05", title: "SAML 断言篡改 / Golden SAML", mech: "伪造管理员 DN/UID 断言并用普通钱包签名", expected: "IDENTITY_NOT_ANCHORED" },
  { id: "TC-06", title: "链上身份吊销即时拦截", mech: "合约吊销绑定后使用原口令与原钱包登录", expected: "IDENTITY_REVOKED" },
];

// Tab switching
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "governance") loadGovernance();
    if (btn.dataset.tab === "benchmarks") loadBenchmarks();
  });
});

async function refreshHealth() {
  const pillIdp = document.getElementById("pill-idp");
  const pillSp = document.getElementById("pill-sp");
  const pillChain = document.getElementById("pill-chain");

  try {
    const r = await fetch(`${IDP_BASE}/health`);
    const d = await r.json();
    pillIdp.textContent = `IdP (8001): 在线 (${d.users_count} 用户)`;
    pillIdp.className = "pill ok";
  } catch {
    pillIdp.textContent = "IdP (8001): 离线";
    pillIdp.className = "pill err";
  }

  try {
    const r = await fetch("/health");
    const d = await r.json();
    pillSp.textContent = "SP 网关 (8000): 在线";
    pillSp.className = "pill ok";
    if (d.chain_ready && d.blockchain) {
      const addr = d.blockchain.contract_address || "";
      pillChain.textContent = `EVM 链 (8545): #${d.blockchain.block_number} · ${addr.slice(0, 8)}...`;
      pillChain.className = "pill ok";
    } else {
      pillChain.textContent = "EVM 链 (8545): 未就绪";
      pillChain.className = "pill err";
    }
  } catch {
    pillSp.textContent = "SP 网关 (8000): 离线";
    pillSp.className = "pill err";
  }
}

async function loadDemoWallets() {
  try {
    const res = await fetch("/api/demo/wallets");
    const data = await res.json();
    state.wallets = data.accounts || [];
    const sel = document.getElementById("wallet-select");
    sel.innerHTML = "";
    state.wallets.forEach((w, idx) => {
      const opt = document.createElement("option");
      opt.value = w.privateKey;
      opt.dataset.address = w.address;
      opt.textContent = `${w.label} (${w.address.slice(0, 10)}...)`;
      if (idx === 1) opt.selected = true; // default Alice (#1)
      sel.appendChild(opt);
    });
    if (window.ethereum) {
      document.getElementById("btn-metamask").disabled = false;
    }
  } catch (err) {
    console.error("Failed to load demo wallets", err);
  }
}

document.getElementById("login-user-select").addEventListener("change", (e) => {
  const opt = e.target.selectedOptions[0];
  document.getElementById("login-uid").value = opt.value;
  document.getElementById("login-password").value = opt.dataset.pass || "";
  // Auto-select matching local wallet if present
  const wSel = document.getElementById("wallet-select");
  const idx = state.wallets.findIndex((w) => w.uid === opt.value);
  if (idx >= 0) wSel.selectedIndex = idx;
});

document.getElementById("btn-step12").addEventListener("click", async () => {
  const uid = document.getElementById("login-uid").value.trim();
  const password = document.getElementById("login-password").value;
  const out = document.getElementById("saml-output");
  out.textContent = "正在请求 SP /saml/login 构造 AuthnRequest 并向 IdP 执行 LDAP Bind...";

  try {
    const reqRes = await fetch("/saml/login?format=json");
    const reqData = await reqRes.json();

    const idpRes = await fetch(`${IDP_BASE}/idp/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ uid, password, request_id: reqData.request_id }),
    });
    const idpData = await idpRes.json();
    if (!idpRes.ok) {
      out.textContent = `LDAP 认证失败: ${JSON.stringify(idpData, null, 2)}`;
      return;
    }

    state.samlResponse = idpData.saml_response;
    document.getElementById("btn-step34").disabled = false;
    out.textContent = [
      `[Step 1] SP AuthnRequest ID: ${reqData.request_id}`,
      `[Step 2] LDAP Bind 成功 (PBKDF2 耗时: ${idpData.timings_ms.ldap_bind_ms} ms, RSA-2048 签发耗时: ${idpData.timings_ms.saml_sign_ms} ms)`,
      `DN: ${idpData.user.dn}`,
      `UID: ${idpData.user.uid} | 角色: ${idpData.user.role} | 部门: ${idpData.user.department}`,
      `--- SAML 2.0 XML 断言摘要 (前 600 字符) ---`,
      idpData.assertion_xml.slice(0, 600) + "...",
    ].join("\n");
  } catch (err) {
    out.textContent = `请求失败: ${err.message}`;
  }
});

function startCountdown(expiresAt) {
  if (state.countdownTimer) clearInterval(state.countdownTimer);
  const el = document.getElementById("nonce-countdown");
  const update = () => {
    const left = expiresAt - Math.floor(Date.now() / 1000);
    if (left <= 0) {
      el.textContent = "已过期 (0s)";
      clearInterval(state.countdownTimer);
    } else {
      el.textContent = `${left} 秒`;
    }
  };
  update();
  state.countdownTimer = setInterval(update, 1000);
}

document.getElementById("btn-step34").addEventListener("click", async () => {
  if (!state.samlResponse) return;
  const out = document.getElementById("saml-output");
  const siweOut = document.getElementById("siwe-output");

  try {
    const res = await fetch("/saml/acs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ saml_response: state.samlResponse }),
    });
    const data = await res.json();
    if (!res.ok) {
      out.textContent += `\n\n[Step 3] SAML 验签失败: ${JSON.stringify(data, null, 2)}`;
      return;
    }

    state.acsResult = data;
    document.getElementById("btn-sign-verify").disabled = false;
    if (window.ethereum) document.getElementById("btn-metamask").disabled = false;
    document.getElementById("nonce-status").textContent = "已下发 (未使用)";
    startCountdown(data.challenge.expires_at);

    out.textContent += [
      "",
      `[Step 3] SP /saml/acs XMLDSig 验签通过 (${data.timings_ms.saml_verify_ms} ms)`,
      `[Step 3] 加盐身份承诺 H_id: ${data.id_hash}`,
      `[Step 3] 链上锚定状态: anchored=${data.chain_record.anchored}, active=${data.chain_record.active}, wallet=${data.chain_record.wallet}`,
    ].join("\n");

    siweOut.textContent = data.challenge.siwe_message + `\n\nmessageHash: ${data.challenge.message_hash}`;
  } catch (err) {
    siweOut.textContent = `提交 /saml/acs 失败: ${err.message}`;
  }
});

async function submitWalletSignature(walletAddress, signature) {
  const auditOnChain = document.getElementById("audit-on-chain").checked;
  const payload = {
    wallet: walletAddress,
    nonce: state.acsResult.challenge.nonce,
    signature,
    audit_on_chain: auditOnChain,
  };
  state.lastVerifyPayload = payload;

  const res = await fetch("/auth/wallet/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  const banner = document.getElementById("verify-badge");
  const out = document.getElementById("verify-output");

  if (res.ok && data.verified) {
    banner.className = "verdict-banner ok";
    banner.textContent = `认证通过 (OK) · 模式: ${data.mode} · 链上验证耗时: ${data.timings_ms.chain_verify_ms} ms`;
    document.getElementById("nonce-status").textContent = "已消费 (防重放锁定)";
    document.getElementById("btn-replay").disabled = false;
  } else {
    banner.className = "verdict-banner fail";
    banner.textContent = `认证被拦截: ${data.reason}`;
  }
  out.textContent = JSON.stringify(data, null, 2);
}

document.getElementById("btn-sign-verify").addEventListener("click", async () => {
  if (!state.acsResult) return;
  const pk = document.getElementById("wallet-select").value;
  const wallet = new ethers.Wallet(pk);
  const msgHash = state.acsResult.challenge.message_hash;
  // Sign raw 32-byte messageHash matching EIP-191 "\x19Ethereum Signed Message:\n32" in contract
  const signature = await wallet.signMessage(ethers.getBytes(msgHash));
  await submitWalletSignature(wallet.address, signature);
});

document.getElementById("btn-metamask").addEventListener("click", async () => {
  if (!state.acsResult || !window.ethereum) return;
  const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
  const msgHash = state.acsResult.challenge.message_hash;
  const signature = await window.ethereum.request({
    method: "personal_sign",
    params: [msgHash, accounts[0]],
  });
  await submitWalletSignature(accounts[0], signature);
});

document.getElementById("btn-replay").addEventListener("click", async () => {
  if (!state.lastVerifyPayload) return;
  const res = await fetch("/auth/wallet/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(state.lastVerifyPayload),
  });
  const data = await res.json();
  const banner = document.getElementById("verify-badge");
  banner.className = "verdict-banner fail";
  banner.textContent = `重放攻击已拦截: ${data.reason}`;
  document.getElementById("verify-output").textContent = JSON.stringify(data, null, 2);
});

// TAB 2: ATTACK LAB
function renderAttackTable(resultsMap = {}) {
  const tbody = document.getElementById("attack-table-body");
  tbody.innerHTML = "";
  ATTACK_CATALOG.forEach((tc) => {
    const r = resultsMap[tc.id];
    const actual = r ? r.actual : "未运行";
    const badge = r
      ? `<span class="badge ${r.passed ? "ok" : "fail"}">${r.passed ? "通过" : "失败"}</span>`
      : `<span class="badge warn">待测</span>`;
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><code>${tc.id}</code></td>
      <td>${tc.title}</td>
      <td>${tc.mech}</td>
      <td><code>${tc.expected}</code></td>
      <td><code>${actual}</code></td>
      <td>${badge}</td>
      <td><button class="btn secondary sm" data-case="${tc.id}">运行</button></td>
    `;
    tbody.appendChild(tr);
  });

  tbody.querySelectorAll("button[data-case]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const cid = btn.dataset.case;
      btn.disabled = true;
      const res = await fetch(`/api/demo/attack/${cid}`, { method: "POST" });
      const data = await res.json();
      renderAttackTable({ ...window._lastAttackMap, [cid]: data });
      window._lastAttackMap = { ...window._lastAttackMap, [cid]: data };
      document.getElementById("attack-detail-output").textContent = JSON.stringify(data, null, 2);
      refreshHealth();
    });
  });
}

document.getElementById("btn-run-all-attacks").addEventListener("click", async () => {
  const btn = document.getElementById("btn-run-all-attacks");
  btn.disabled = true;
  btn.textContent = "正在执行 6 项端到端测试...";
  try {
    const res = await fetch("/api/demo/attack/ALL", { method: "POST" });
    const data = await res.json();
    const map = {};
    (data.results || []).forEach((item) => {
      map[item.case_id] = item;
    });
    window._lastAttackMap = map;
    renderAttackTable(map);
    document.getElementById("attack-detail-output").textContent = JSON.stringify(data, null, 2);
    refreshHealth();
  } finally {
    btn.disabled = false;
    btn.textContent = "一键运行全部 6 项测试 (TC-01 ~ TC-06)";
  }
});

// TAB 3: GOVERNANCE
async function loadGovernance() {
  const tbody = document.getElementById("gov-table-body");
  const evBody = document.getElementById("events-table-body");
  tbody.innerHTML = "<tr><td colspan='5'>加载中...</td></tr>";
  evBody.innerHTML = "<tr><td colspan='4'>加载中...</td></tr>";

  const [idRes, evRes] = await Promise.all([
    fetch("/api/admin/identities"),
    fetch("/api/admin/events?limit=30"),
  ]);
  const idData = await idRes.json();
  const evData = await evRes.json();

  tbody.innerHTML = "";
  (idData.identities || []).forEach((row) => {
    const u = row.off_chain_ldap;
    const c = row.on_chain_commitment;
    const statusBadge = !c.anchored
      ? `<span class="badge warn">未上链锚定</span>`
      : c.active
      ? `<span class="badge ok">已锚定 · 激活</span>`
      : `<span class="badge fail">已吊销 (active=false)</span>`;

    const matchedDemo = state.wallets.find((w) => w.uid === u.uid);
    const defaultBindWallet = matchedDemo ? matchedDemo.address : state.wallets[1]?.address || "";
    const actionBtns = c.anchored && c.active
      ? `<button class="btn danger sm" data-action="revoke" data-uid="${u.uid}">吊销绑定</button>`
      : `<button class="btn primary sm" data-action="bind" data-uid="${u.uid}" data-wallet="${c.anchored ? c.wallet : defaultBindWallet}">${c.anchored ? "重新激活绑定" : "锚定上链"}</button>`;

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><strong>${u.uid}</strong> (${u.cn})<br/><span class="mono" style="color:var(--muted)">${u.dn}</span></td>
      <td class="mono">${c.id_hash}</td>
      <td class="mono">${c.anchored ? c.wallet : "-"}</td>
      <td>${statusBadge}</td>
      <td>${actionBtns}</td>
    `;
    tbody.appendChild(tr);
  });

  tbody.querySelectorAll("button[data-action]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const action = btn.dataset.action;
      const uid = btn.dataset.uid;
      btn.disabled = true;
      if (action === "revoke") {
        await fetch("/api/admin/revoke", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ uid }),
        });
      } else {
        await fetch("/api/admin/bind", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ uid, wallet: btn.dataset.wallet }),
        });
      }
      await loadGovernance();
      refreshHealth();
    });
  });

  evBody.innerHTML = "";
  (evData.events || []).forEach((ev) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>#${ev.block_number}</td>
      <td><code>${ev.event}</code></td>
      <td class="mono">${ev.tx_hash.slice(0, 18)}...</td>
      <td class="mono">${JSON.stringify(ev.args)}</td>
    `;
    evBody.appendChild(tr);
  });
}

document.getElementById("btn-refresh-gov").addEventListener("click", loadGovernance);

// TAB 4: BENCHMARKS
async function loadBenchmarks() {
  const container = document.getElementById("benchmark-content");
  try {
    const res = await fetch("/api/benchmarks/latest");
    const json = await res.json();
    if (!json.available) {
      container.innerHTML = `<p class="hint">尚未生成基准测试结果，请在 WSL 中运行 <code>python tests/benchmark.py</code>。</p>`;
      return;
    }
    const d = json.data;
    const stages = d.single_auth_stages || [];
    const maxMean = Math.max(...stages.map((s) => s.mean_ms), 1);

    const barsHtml = stages
      .map((s) => {
        const pct = Math.max(4, Math.round((s.mean_ms / maxMean) * 100));
        return `<div class="bar-row">
          <div class="bar-label">${s.label}</div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
          <div class="bar-val">${s.mean_ms.toFixed(3)} ms</div>
        </div>`;
      })
      .join("");

    const stageRows = stages
      .map(
        (s) => `<tr>
          <td>${s.label}</td>
          <td>${s.mean_ms.toFixed(3)}</td>
          <td>${s.median_ms.toFixed(3)}</td>
          <td>${s.p95_ms.toFixed(3)}</td>
          <td>${s.delta_note || "—"}</td>
        </tr>`
      )
      .join("");

    const concRows = (d.concurrency || [])
      .map(
        (c) => `<tr>
          <td>${c.concurrency} 次并发</td>
          <td>${c.baseline_mean_ms.toFixed(2)}</td>
          <td>${c.baseline_p95_ms.toFixed(2)}</td>
          <td>${c.enhanced_mean_ms.toFixed(2)}</td>
          <td>${c.enhanced_p95_ms.toFixed(2)}</td>
        </tr>`
      )
      .join("");

    const rpcNote = d.live_evm_rpc
      ? `<p class="hint">真实本地 Hardhat EVM 节点实测 (N=${d.live_evm_rpc.samples}): 只读 <code>eth_call</code> 平均 <strong>${d.live_evm_rpc.eth_call_mean_ms.toFixed(3)} ms</strong> | 同步写回审计交易平均 <strong>${d.live_evm_rpc.audit_tx_mean_ms.toFixed(3)} ms</strong></p>`
      : "";

    container.innerHTML = `
      <p class="hint">测试时间：${d.generated_at} · 重复次数 N=${d.iterations}</p>
      ${rpcNote}
      <h3>1. 单次认证各阶段耗时分解 (ms)</h3>
      <div class="subcard">${barsHtml}</div>
      <table class="data-table" style="margin-top:12px;">
        <thead><tr><th>阶段 / 方案</th><th>平均耗时 (ms)</th><th>中位数 (ms)</th><th>P95 (ms)</th><th>相对基线增量</th></tr></thead>
        <tbody>${stageRows}</tbody>
      </table>
      <h3 style="margin-top:20px;">2. 并发压力延迟对比 (10 ~ 200 并发, ms)</h3>
      <table class="data-table">
        <thead><tr><th>并发规模</th><th>传统平均</th><th>传统 P95</th><th>增强平均 (只读)</th><th>增强 P95</th></tr></thead>
        <tbody>${concRows}</tbody>
      </table>
    `;
  } catch (err) {
    container.innerHTML = `<p class="hint">加载基准数据出错: ${err.message}</p>`;
  }
}

document.getElementById("btn-refresh-bench").addEventListener("click", loadBenchmarks);

// Initial boot
window._lastAttackMap = {};
renderAttackTable();
refreshHealth();
loadDemoWallets();
setInterval(refreshHealth, 10000);
