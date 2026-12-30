"""Laporan HTML mandiri dari hasil pemulihan, dengan thumbnail gambar tertanam.

Membaca report.json dan manifest.csv sebuah folder kasus, lalu menulis laporan.html yang bisa dibuka langsung
di browser tanpa server. Thumbnail dibuat dari file hasil dan ditanam sebagai data URI agar laporan portabel.
"""
import base64
import html
import io
import json
import os

THUMB = 160


def _thumb(path, kind):
    if kind not in ("jpg", "png", "gif", "bmp", "webp", "tiff", "tif"):
        return None
    try:
        from PIL import Image
        with Image.open(path) as im:
            im.draft("RGB", (THUMB * 2, THUMB * 2))
            im = im.convert("RGB")
            im.thumbnail((THUMB, THUMB))
            b = io.BytesIO()
            im.save(b, "JPEG", quality=70)
        return "data:image/jpeg;base64," + base64.b64encode(b.getvalue()).decode()
    except Exception:
        return None


def _badge(level):
    return {"teruji": ("#137333", "#e6f4ea", "teruji"),
            "belum_teruji": ("#8a6d00", "#fef7e0", "belum teruji"),
            "rusak": ("#b00020", "#fce8e6", "rusak"),
            "duplikat": ("#5f6368", "#f1f3f4", "duplikat"),
            "": ("#5f6368", "#f1f3f4", "metadata")}.get(level, ("#5f6368", "#f1f3f4", level))


def build(case_dir, out=None, thumbs=True):
    case_dir = os.path.abspath(case_dir)
    with open(os.path.join(case_dir, "report.json"), encoding="utf-8") as f:
        rep = json.load(f)
    meta, items = rep["kasus"], rep["hasil"]
    out = out or os.path.join(case_dir, "laporan.html")
    counts = {}
    for r in items:
        counts[r["tingkat"] or "metadata"] = counts.get(r["tingkat"] or "metadata", 0) + 1
    rows = []
    for r in items:
        fg, bg, label = _badge(r["tingkat"])
        img = ""
        if thumbs and r["file"]:
            data = _thumb(os.path.join(case_dir, *r["file"].split("/")), r["jenis"])
            if data:
                img = f'<img loading="lazy" src="{data}" alt="">'
        name = html.escape(r["path_asli"] or r["file"] or "")
        pct = "" if r["keutuhan_persen"] == "" else f'{r["keutuhan_persen"]}%'
        rows.append(f"""<tr>
<td class=th>{img}</td>
<td><div class=nm>{name}</div><div class=sub>{html.escape(r['metode'])} · {html.escape(r['jenis'] or '')}</div></td>
<td><span class=badge style="color:{fg};background:{bg}">{label}</span></td>
<td class=num>{pct}</td>
<td class=num>{_sz(r['ukuran'])}</td>
<td class=mono title="{r['sha256']}">{r['sha256'][:16] or ''}</td>
<td class=sub>{html.escape(r['catatan'])}</td>
</tr>""")
    summary = " · ".join(f"{v} {_badge(k)[2]}" for k, v in sorted(counts.items()))
    verlist = "".join(f"<li>Volume {v['indeks']}: {html.escape(v.get('jenis') or '?')} "
                      f"{('('+html.escape(v['enkripsi'])+')') if v.get('enkripsi') else ''}</li>" for v in meta.get("volume", []))
    doc = _TMPL.format(
        judul=html.escape(meta.get("nomor_kasus") or "Laporan Pemulihan Pulih"),
        alat=html.escape(meta.get("alat", "")), mulai=html.escape(meta.get("mulai_utc", "")),
        selesai=html.escape(meta.get("selesai_utc", "")),
        kasus=html.escape(meta.get("nomor_kasus") or "-"), bukti=html.escape(meta.get("nomor_bukti") or "-"),
        pemeriksa=html.escape(meta.get("pemeriksa") or "-"), sumber=html.escape(meta.get("sumber", "")),
        jenis=html.escape(meta.get("jenis_sumber", "")), usize=_sz(meta.get("ukuran_sumber", 0)),
        hash_sumber=html.escape((meta.get("hash_sumber_awal") or {}).get("sha256", "tidak dihitung")),
        tetap="ya" if meta.get("sumber_tidak_berubah") else ("tidak diperiksa" if meta.get("hash_sumber_awal") is None else "TIDAK — sumber berubah!"),
        ringkas=html.escape(summary), jumlah=len(items), volume=verlist or "<li>(tidak ada)</li>",
        tetap_cls="warn" if meta.get("sumber_tidak_berubah") is False else "",
        baris="\n".join(rows))
    with open(out, "w", encoding="utf-8") as f:
        f.write(doc)
    return out


def _sz(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{int(n)} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


_TMPL = """<!doctype html><html lang=id><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>{judul}</title><style>
:root{{color-scheme:light dark}}
body{{font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#202124}}
@media(prefers-color-scheme:dark){{body{{background:#1b1c1d;color:#e8eaed}}.card{{background:#2a2b2d!important}}th{{background:#2a2b2d!important}}}}
.wrap{{max-width:1100px;margin:0 auto;padding:24px}}
h1{{font-size:20px;margin:0 0 4px}}
.card{{background:#fff;border-radius:10px;padding:16px 20px;margin:16px 0;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:4px 24px}}
.grid div{{padding:3px 0}} .k{{color:#5f6368;font-size:12px}} .warn{{color:#b00020;font-weight:600}}
table{{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #eceff1;vertical-align:top}}
th{{background:#f1f3f4;font-size:12px;position:sticky;top:0}}
.th{{width:170px}} .th img{{max-width:160px;max-height:160px;border-radius:6px;display:block}}
.nm{{font-weight:600;word-break:break-all}} .sub{{color:#5f6368;font-size:12px}}
.num{{text-align:right;white-space:nowrap}} .mono{{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;color:#5f6368}}
.badge{{padding:2px 8px;border-radius:12px;font-size:12px;font-weight:600;white-space:nowrap}}
.filter{{margin:0 0 12px}} .filter input,.filter select{{padding:6px 8px;border:1px solid #dadce0;border-radius:6px;font:inherit;margin-right:8px}}
</style></head><body><div class=wrap>
<h1>{judul}</h1><div class=sub>Dibuat oleh {alat} · {mulai} → {selesai} UTC</div>
<div class=card><div class=grid>
<div><div class=k>Nomor kasus</div>{kasus}</div>
<div><div class=k>Barang bukti</div>{bukti}</div>
<div><div class=k>Pemeriksa</div>{pemeriksa}</div>
<div><div class=k>Sumber</div>{sumber}</div>
<div><div class=k>Jenis / ukuran</div>{jenis} · {usize}</div>
<div><div class=k>SHA-256 sumber</div><span class=mono>{hash_sumber}</span></div>
<div><div class=k>Sumber tidak berubah</div><span class="{tetap_cls}">{tetap}</span></div>
</div><div class=k style=margin-top:10px>Volume</div><ul style=margin:4px0>{volume}</ul></div>
<div class=card><b>{jumlah} hasil</b> — {ringkas}</div>
<div class=filter><input id=q placeholder="Cari nama/catatan…" oninput=flt()>
<select id=lv onchange=flt()><option value="">Semua tingkat</option>
<option>teruji</option><option>belum teruji</option><option>rusak</option></select>
<select id=ty onchange=flt()><option value="">Semua jenis</option></select></div>
<table id=t><thead><tr><th>Pratinjau<th>Berkas<th>Tingkat<th class=num>Keutuhan<th class=num>Ukuran<th>SHA-256<th>Catatan</tr></thead>
<tbody>{baris}</tbody></table>
<div class=sub style=margin:16px>Pulih bersifat forensik; selalu buka dan periksa berkas sebelum menyimpulkan. Hanya tingkat "teruji" yang isinya telah diuji terhadap checksum atau decoder.</div>
</div><script>
var ty=document.getElementById('ty'),seen={{}};
for(var tr of document.querySelectorAll('#t tbody tr')){{var s=tr.children[1].children[1].textContent.split('·').pop().trim();if(s&&!seen[s]){{seen[s]=1;var o=document.createElement('option');o.textContent=s;ty.appendChild(o)}}}}
function flt(){{var q=document.getElementById('q').value.toLowerCase(),lv=document.getElementById('lv').value,t=ty.value;
for(var tr of document.querySelectorAll('#t tbody tr')){{var txt=tr.textContent.toLowerCase(),bd=tr.querySelector('.badge').textContent,jn=tr.children[1].children[1].textContent;
tr.style.display=(!q||txt.includes(q))&&(!lv||bd==lv)&&(!t||jn.includes(t))?'':'none'}}}}
</script></body></html>"""
