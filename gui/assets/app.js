/* Pulih Desktop — logika UI. Berbicara ke backend lewat window.pywebview.api (lihat gui/app.py). */
(() => {
  const content = document.getElementById("content");
  const titleEl = document.getElementById("pageTitle");
  const subEl = document.getElementById("pageSub");
  const toast = document.getElementById("toast");
  let view = "recover";
  let recoverState = { source: "", output: "", modes: new Set(["undelete", "carve"]), deviceSizeHint: null };
  let deviceTimer = null;
  let sandiState = { path: "", mode: "file", wordlist: "", masks: [""], tries: [""], leet: false, owner: false };

  function api() {
    return window.pywebview && window.pywebview.api;
  }

  function showToast(msg) {
    toast.textContent = msg;
    toast.classList.add("show");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => toast.classList.remove("show"), 6000);
  }

  window.pulihEvent = function (name, data) {
    if (view === "recover") recoverEvent(name, data);
    if (view === "sandi") sandiEvent(name, data);
    if (name === "error") showToast("Galat: " + data.message);
  };

  // ---------- nav ----------
  document.querySelectorAll(".navitem").forEach(el => {
    el.addEventListener("click", () => setView(el.dataset.view));
  });

  const TITLES = {
    recover: ["Recovery Data", "Pulihkan file dari image atau media penyimpanan, secara hanya-baca."],
    sandi: ["Pemulihan Password", "Hanya untuk file dan volume MILIK ANDA SENDIRI yang passwordnya lupa."],
    about: ["Tentang Pulih", "Alat forensik open-source untuk pemulihan data dan password."],
  };

  function setView(v) {
    view = v;
    if (deviceTimer) { clearInterval(deviceTimer); deviceTimer = null; }
    document.querySelectorAll(".navitem").forEach(el => el.classList.toggle("active", el.dataset.view === v));
    titleEl.textContent = TITLES[v][0];
    subEl.textContent = TITLES[v][1];
    if (v === "recover") renderRecover();
    else if (v === "sandi") renderSandi();
    else renderAbout();
  }

  function fmtSize(n) {
    if (!n) return "?";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return n.toFixed(i ? 1 : 0) + " " + units[i];
  }

  async function refreshDevices() {
    const list = document.getElementById("rDeviceList");
    if (!list || !api() || !api().list_devices) return;
    let devs = [];
    try { devs = await api().list_devices(); } catch (e) { devs = []; }
    if (!devs.length) {
      list.innerHTML = `<div class="devempty">Tidak ada perangkat terdeteksi. Pastikan USB/HDD/SSD sudah tersambung, atau pilih image secara manual di bawah.</div>`;
      return;
    }
    list.innerHTML = devs.map((d, i) => `
      <div class="devrow${recoverState.source === d.path ? ' picked' : ''}" data-i="${i}">
        <div class="devinfo">
          <b>${d.model || "(tanpa nama)"}</b>
          <span>${d.interface}${d.removable ? " · lepasan" : ""} · ${fmtSize(d.size)}</span>
          <code>${d.path}</code>
        </div>
        <button class="btn-ghost btn-sm devpick" data-i="${i}">Pilih</button>
      </div>`).join("");
    list.querySelectorAll(".devpick").forEach(btn => {
      btn.onclick = () => {
        const d = devs[Number(btn.dataset.i)];
        recoverState.source = d.path;
        recoverState.deviceSizeHint = d.size || null;
        document.getElementById("rSource").value = d.path;
        refreshDevices();
        document.getElementById("rStart").disabled = !(recoverState.source && recoverState.output && recoverState.modes.size);
      };
    });
  }

  function icon(path, cls) {
    return `<svg class="${cls||''}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">${path}</svg>`;
  }

  // ======================================================================
  // RECOVERY DATA
  // ======================================================================
  function renderRecover() {
    content.innerHTML = `
      <div class="hero">
        <div>
          <h2>Pulihkan file yang terhapus atau hilang</h2>
          <p>Pilih image forensik (.dd, .001, .E01) atau device, lalu Pulih akan membaca metadata filesystem dan mencari file dari isinya, tanpa mengubah sumber.</p>
        </div>
        ${icon('<path d="M12 2a10 10 0 1 0 10 10"/><path d="M12 7v5l3 3"/>', '')}
      </div>
      <div class="card" style="margin-bottom:20px">
        <h2><span class="badge-dot"></span>Perangkat terhubung
          <button class="btn-ghost btn-sm" id="rRefreshDevices" style="float:right">Segarkan</button>
        </h2>
        <div id="rDeviceList" class="devlist"><div class="devempty">Memindai perangkat…</div></div>
      </div>
      <div class="grid">
        <div class="card">
          <h2><span class="badge-dot"></span>Sumber &amp; tujuan</h2>
          <label>Sumber (image / device)</label>
          <div class="row path-row">
            <input type="text" id="rSource" placeholder="Pilih berkas image…" readonly>
            <button class="pickbtn" id="rPickSource">Jelajah</button>
          </div>
          <label>Folder hasil (baru, kosong)</label>
          <div class="row path-row">
            <input type="text" id="rOutput" placeholder="Pilih folder tujuan…" readonly>
            <button class="pickbtn" id="rPickOutput">Jelajah</button>
          </div>

          <label>Metode</label>
          <div class="chiprow" id="rModes">
            <div class="chip on" data-m="undelete">Undelete (metadata)</div>
            <div class="chip on" data-m="carve">Carving (isi file)</div>
          </div>

          <label>Cakupan carving</label>
          <select id="rScope">
            <option value="unalloc">Hanya ruang kosong (disarankan)</option>
            <option value="all">Seluruh sumber</option>
          </select>

          <label>Jenis identifikasi</label>
          <select id="rAlign">
            <option value="512">Kelipatan 512 (umum)</option>
            <option value="4096">Kelipatan 4096 (SSD/flash)</option>
            <option value="1">Setiap byte (lambat, lebih teliti)</option>
          </select>

          <div class="row" style="margin-top:14px">
            <label style="margin:0"><input type="checkbox" id="rDeep"> Penyambungan fragmen lebih gigih (--deep)</label>
          </div>
          <div class="row">
            <label style="margin:0"><input type="checkbox" id="rNoHash"> Lewati hash sumber (lebih cepat, bukan untuk bukti)</label>
          </div>

          <button class="btn-primary" id="rStart" disabled>Mulai Pemulihan</button>
        </div>

        <div class="card">
          <h2><span class="badge-dot"></span>Data kasus (opsional)</h2>
          <label>Nomor kasus</label><input type="text" id="rCase">
          <label>Nomor barang bukti</label><input type="text" id="rEvidence">
          <label>Pemeriksa</label><input type="text" id="rExaminer">

          <div class="card progress-card" id="rProgressCard" style="box-shadow:none;background:#FAF8FF;border:1.5px solid var(--line);margin-top:20px">
            <div class="stage"><span class="spinner"></span><span id="rStage">Bersiap…</span></div>
            <div class="bar"><div id="rBar" style="width:0%"></div></div>
            <div class="loglines" id="rLog"></div>
            <button class="btn-danger btn-sm" id="rCancel" style="margin-top:12px">Batalkan</button>
          </div>
        </div>
      </div>
      <div class="card" id="rResultCard" style="display:none">
        <h2><span class="badge-dot"></span>Hasil</h2>
        <div class="tally" id="rTally"></div>
        <div class="row" style="margin-top:16px">
          <button class="btn-ghost" id="rOpenReport">Buka Laporan HTML</button>
          <button class="btn-ghost" id="rOpenFolder">Buka Folder Hasil</button>
        </div>
      </div>
    `;
    document.getElementById("rPickSource").onclick = async () => {
      const p = await api().pick_file();
      if (p) {
        recoverState.source = p; recoverState.deviceSizeHint = null;
        document.getElementById("rSource").value = p; checkReady();
      }
    };
    document.getElementById("rRefreshDevices").onclick = refreshDevices;
    refreshDevices();
    if (deviceTimer) clearInterval(deviceTimer);
    deviceTimer = setInterval(refreshDevices, 2500);
    document.getElementById("rPickOutput").onclick = async () => {
      const p = await api().pick_save_folder();
      if (p) { recoverState.output = p; document.getElementById("rOutput").value = p; checkReady(); }
    };
    document.querySelectorAll("#rModes .chip").forEach(c => {
      c.onclick = () => {
        c.classList.toggle("on");
        if (c.classList.contains("on")) recoverState.modes.add(c.dataset.m);
        else recoverState.modes.delete(c.dataset.m);
        checkReady();
      };
    });
    document.getElementById("rStart").onclick = startRecover;
    document.getElementById("rCancel").onclick = () => api().cancel();
    function checkReady() {
      document.getElementById("rStart").disabled = !(recoverState.source && recoverState.output && recoverState.modes.size);
    }
  }

  async function startRecover() {
    const opts = {
      source: recoverState.source, output: recoverState.output,
      device_size_hint: recoverState.deviceSizeHint,
      modes: Array.from(recoverState.modes),
      scope: document.getElementById("rScope").value,
      align: document.getElementById("rAlign").value,
      deep: document.getElementById("rDeep").checked,
      no_source_hash: document.getElementById("rNoHash").checked,
      case: document.getElementById("rCase").value,
      evidence: document.getElementById("rEvidence").value,
      examiner: document.getElementById("rExaminer").value,
    };
    document.getElementById("rResultCard").style.display = "none";
    document.getElementById("rProgressCard").classList.add("show");
    document.getElementById("rLog").textContent = "";
    document.getElementById("rStart").disabled = true;
    if (deviceTimer) { clearInterval(deviceTimer); deviceTimer = null; }
    const r = await api().start_recover(opts);
    if (!r.ok) { showToast(r.error); document.getElementById("rStart").disabled = false; return; }
  }

  function recoverEvent(name, data) {
    const stageEl = document.getElementById("rStage");
    const barEl = document.getElementById("rBar");
    const logEl = document.getElementById("rLog");
    if (!stageEl) return;
    if (name === "stage") stageEl.textContent = data.label;
    if (name === "progress" && data.total) {
      barEl.style.width = Math.min(100, (data.done / data.total) * 100) + "%";
    }
    if (name === "log") {
      logEl.textContent += data.text + "\n";
      logEl.scrollTop = logEl.scrollHeight;
    }
    if (name === "tally" || name === "finished") {
      renderTally(data.tally || {});
    }
    if (name === "finished") {
      document.getElementById("rProgressCard").classList.remove("show");
      document.getElementById("rResultCard").style.display = "block";
      document.getElementById("rStart").disabled = false;
      document.getElementById("rOpenReport").onclick = () => data.report && api().open_path(data.report);
      document.getElementById("rOpenFolder").onclick = () => api().reveal_folder(data.output);
      showToast("Pemulihan selesai. Lihat laporan untuk rincian.");
    }
    if (name === "done" && !document.getElementById("rResultCard").style.display) {
      document.getElementById("rStart").disabled = false;
    }
    if (name === "done" && view === "recover" && !deviceTimer) {
      refreshDevices();
      deviceTimer = setInterval(refreshDevices, 2500);
    }
  }

  function renderTally(tally) {
    const labels = { teruji: "Teruji utuh", belum_teruji: "Belum teruji", rusak: "Rusak",
                     duplikat: "Duplikat", metadata: "Metadata saja" };
    const el = document.getElementById("rTally");
    if (!el) return;
    el.innerHTML = Object.entries(tally).map(([k, v]) =>
      `<div class="pill ${k}"><b>${v}</b><span>${labels[k] || k}</span></div>`).join("");
  }

  // ======================================================================
  // PEMULIHAN PASSWORD
  // ======================================================================
  function renderSandi() {
    content.innerHTML = `
      <div class="hero" style="background:linear-gradient(120deg,#17C3B2,#8B3DFF)">
        <div>
          <h2>Pulihkan password milik Anda sendiri</h2>
          <p>Untuk ZIP, RAR5, PDF, Office, LUKS, BitLocker, VeraCrypt, atau hash NTLM. Bukan untuk membuka milik orang lain.</p>
        </div>
        ${icon('<rect x="4" y="11" width="16" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>')}
      </div>
      <div class="grid">
        <div class="card">
          <h2><span class="badge-dot"></span>Target</h2>
          <div class="chiprow">
            <div class="chip on" id="sModeFile" data-mode="file">Berkas / Volume</div>
            <div class="chip" id="sModeNtlm" data-mode="ntlm">Hash NTLM</div>
          </div>
          <div id="sFileBlock" style="margin-top:14px">
            <label>Berkas atau image volume</label>
            <div class="row path-row">
              <input type="text" id="sPath" placeholder="Pilih berkas…" readonly>
              <button class="pickbtn" id="sPick">Jelajah</button>
            </div>
            <div id="sDetect" style="margin-top:8px;font-size:13px;color:var(--sub)"></div>
          </div>
          <div id="sNtlmBlock" style="display:none;margin-top:14px">
            <label>Hash NTLM (32 hex, atau baris pwdump)</label>
            <input type="text" id="sNtlm" placeholder="31d6cfe0d16ae931b73c59d7e0c089c0">
          </div>

          <div class="owner-gate">
            <input type="checkbox" id="sOwner">
            <div>Saya menegaskan target ini <b>milik saya sendiri</b> dan saya berhak membukanya. Menggunakan alat ini pada milik orang lain tanpa izin melanggar hukum.</div>
          </div>
        </div>

        <div class="card">
          <h2><span class="badge-dot"></span>Sumber kandidat</h2>
          <label>Wordlist (opsional)</label>
          <div class="row path-row">
            <input type="text" id="sWordlist" placeholder="Pilih wordlist…" readonly>
            <button class="pickbtn" id="sPickWl">Jelajah</button>
          </div>
          <label>Mask (mis. rahasia?d?d — bisa diulang)</label>
          <div id="sMasks"></div>
          <button class="btn-ghost btn-sm" id="sAddMask" style="margin-top:8px">+ Tambah mask</button>
          <label>Coba password tertentu</label>
          <div id="sTries"></div>
          <button class="btn-ghost btn-sm" id="sAddTry" style="margin-top:8px">+ Tambah percobaan</button>
          <div class="row" style="margin-top:14px">
            <label style="margin:0"><input type="checkbox" id="sLeet"> Mutasi (angka/tahun/simbol di akhir, kapital, l33t)</label>
          </div>
          <button class="btn-primary" id="sStart" disabled>Mulai Pencarian</button>
        </div>
      </div>

      <div class="card progress-card" id="sProgressCard">
        <div class="stage"><span class="spinner"></span><span id="sStage">Mencoba kandidat…</span></div>
        <div class="bar"><div id="sBar" style="width:0%"></div></div>
        <div id="sCount" style="margin-top:10px;color:var(--sub);font-size:13px"></div>
        <button class="btn-danger btn-sm" id="sCancel" style="margin-top:12px">Batalkan</button>
      </div>

      <div class="card" id="sResultCard" style="display:none"></div>
    `;
    addMaskRow(); addTryRow();

    document.getElementById("sModeFile").onclick = () => switchSandiMode("file");
    document.getElementById("sModeNtlm").onclick = () => switchSandiMode("ntlm");
    document.getElementById("sPick").onclick = async () => {
      const p = await api().pick_file();
      if (p) {
        sandiState.path = p;
        document.getElementById("sPath").value = p;
        const r = await api().inspect_sandi(p, null);
        const d = document.getElementById("sDetect");
        d.textContent = r.ok ? ("Terdeteksi: " + r.desc) : ("Tidak dikenali: " + r.error);
        d.style.color = r.ok ? "var(--ok)" : "var(--bad)";
        checkSandiReady();
      }
    };
    document.getElementById("sPickWl").onclick = async () => {
      const p = await api().pick_file();
      if (p) { document.getElementById("sWordlist").value = p; }
    };
    document.getElementById("sAddMask").onclick = addMaskRow;
    document.getElementById("sAddTry").onclick = addTryRow;
    document.getElementById("sOwner").onchange = checkSandiReady;
    document.getElementById("sNtlm").oninput = checkSandiReady;
    document.getElementById("sStart").onclick = startSandi;
    document.getElementById("sCancel").onclick = () => api().cancel();
  }

  function switchSandiMode(mode) {
    document.getElementById("sModeFile").classList.toggle("on", mode === "file");
    document.getElementById("sModeNtlm").classList.toggle("on", mode === "ntlm");
    document.getElementById("sFileBlock").style.display = mode === "file" ? "block" : "none";
    document.getElementById("sNtlmBlock").style.display = mode === "ntlm" ? "block" : "none";
    sandiState.mode = mode;
    checkSandiReady();
  }

  function addMaskRow() {
    const wrap = document.getElementById("sMasks");
    const row = document.createElement("div");
    row.className = "row";
    row.style.marginTop = "6px";
    row.innerHTML = `<input type="text" class="sMaskInput" placeholder="mis. rahasia?d?d">`;
    wrap.appendChild(row);
  }
  function addTryRow() {
    const wrap = document.getElementById("sTries");
    const row = document.createElement("div");
    row.className = "row";
    row.style.marginTop = "6px";
    row.innerHTML = `<input type="text" class="sTryInput" placeholder="password yang Anda ingat">`;
    wrap.appendChild(row);
  }

  function checkSandiReady() {
    const owner = document.getElementById("sOwner").checked;
    const hasTarget = sandiState.mode === "ntlm"
      ? !!document.getElementById("sNtlm").value.trim()
      : !!sandiState.path;
    document.getElementById("sStart").disabled = !(owner && hasTarget);
  }

  async function startSandi() {
    const masks = Array.from(document.querySelectorAll(".sMaskInput")).map(i => i.value.trim()).filter(Boolean);
    const tries = Array.from(document.querySelectorAll(".sTryInput")).map(i => i.value.trim()).filter(Boolean);
    const opts = {
      path: sandiState.mode === "file" ? sandiState.path : null,
      ntlm: sandiState.mode === "ntlm" ? document.getElementById("sNtlm").value.trim() : null,
      wordlist: document.getElementById("sWordlist").value || null,
      masks, tries,
      leet: document.getElementById("sLeet").checked,
      owner_confirmed: document.getElementById("sOwner").checked,
    };
    document.getElementById("sResultCard").style.display = "none";
    document.getElementById("sProgressCard").classList.add("show");
    document.getElementById("sStart").disabled = true;
    const r = await api().start_sandi(opts);
    if (!r.ok) { showToast(r.error); document.getElementById("sProgressCard").classList.remove("show"); checkSandiReady(); return; }
  }

  function sandiEvent(name, data) {
    const stageEl = document.getElementById("sStage");
    if (!stageEl) return;
    if (name === "sandi_target") stageEl.textContent = "Format: " + data.desc;
    if (name === "sandi_progress") {
      const bar = document.getElementById("sBar");
      if (data.total) bar.style.width = Math.min(100, data.n / data.total * 100) + "%";
      document.getElementById("sCount").textContent =
        `${data.n.toLocaleString("id-ID")}${data.total ? " dari " + data.total.toLocaleString("id-ID") : ""} kandidat · ${Math.round(data.rate)}/detik`;
    }
    if (name === "sandi_result") {
      document.getElementById("sProgressCard").classList.remove("show");
      const card = document.getElementById("sResultCard");
      card.style.display = "block";
      if (data.found) {
        card.innerHTML = `<h2 style="color:var(--ok)">Password ditemukan</h2>
          <div class="pill teruji" style="display:inline-block"><b style="font-size:18px">${escapeHtml(data.found)}</b><span>${escapeHtml(data.desc)}</span></div>
          <div style="margin-top:12px;color:var(--sub);font-size:13px">${data.tried.toLocaleString("id-ID")} kandidat dicoba.</div>`;
        showToast("Password ditemukan!");
      } else {
        card.innerHTML = `<h2 style="color:var(--bad)">Belum ditemukan</h2>
          <div style="color:var(--sub)">${data.tried.toLocaleString("id-ID")} kandidat dicoba untuk ${escapeHtml(data.desc)}, password belum ketemu. Coba wordlist lebih besar, tambah mutasi, atau mask yang lebih luas.</div>`;
      }
      document.getElementById("sStart").disabled = false;
      checkSandiReady();
    }
  }

  function escapeHtml(s) {
    return (s || "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  // ======================================================================
  function renderAbout() {
    content.innerHTML = `
      <div class="card">
        <h2>Pulih</h2>
        <p>Alat forensik open-source untuk recovery data (undelete + carving dari image/device, hanya-baca) dan pemulihan password untuk data milik sendiri.</p>
        <p style="color:var(--sub)">Versi <span id="aboutVer">…</span>. Dibangun di atas The Sleuth Kit, pikepdf, cryptography, dan pustaka open-source lain.</p>
      </div>`;
    api().version().then(v => { const el = document.getElementById("aboutVer"); if (el) el.textContent = v; });
  }

  (async () => {
    const tryInit = () => {
      if (!api()) { setTimeout(tryInit, 100); return; }
      api().version().then(v => { document.getElementById("verText").textContent = "Pulih v" + v; });
      setView("recover");
    };
    tryInit();
  })();
})();
