/* Activity page (activity.html). Data: api/activity?days=N[&mac=] (watch.py): per device, data moved (Deco speed
   samples) and DNS lookups sorted into categories (social, adult, P2P, VPN...). Keyed by MAC, never by IP. */
(function () {
  'use strict';
  var esc = LC.esc, $ = LC.$;
  LC.simpleTopbar('activity');

  var LV = { concern: 'var(--lv-concern)', watch: 'var(--lv-watch)', people: 'var(--lv-people)', info: 'var(--lv-info)', hidden: 'var(--lv-hidden)' };
  var STRONG_FLAGS = { new: 1, unknown: 1, dark: 1, night: 1 };
  var S = {
    days: [1, 7, 14, 30].indexOf(Number(LC.qs('days'))) >= 0 ? Number(LC.qs('days')) : 1,
    cat: LC.qs('cat') || '', tile: LC.qs('show') || '', q: LC.qs('q') || '', quiet: LC.qs('quiet') === '1',
    sort: ['score', -1], data: null, open: null, cats: {}
  };

  // ------------------------------------------------------------------ formatting
  function bytes(b) {
    if (b == null) return '–';
    if (b >= 1e12) return (b / 1e12).toFixed(2) + ' TB';
    if (b >= 1e9) return (b / 1e9).toFixed(b >= 1e10 ? 0 : 1) + ' GB';
    if (b >= 1e6) return (b / 1e6).toFixed(b >= 1e7 ? 0 : 1) + ' MB';
    if (b >= 1e3) return Math.round(b / 1e3) + ' kB';
    return b > 0 ? '<1 kB' : '0';
  }
  function mins(m) {
    if (!m) return '';
    return m >= 60 ? Math.floor(m / 60) + 'h' + (m % 60 ? ' ' + String(m % 60).padStart(2, '0') + 'm' : '') : m + 'm';
  }
  function num(n) { return LC.fmtInt(n); }
  function when(ts, withDay) {
    var d = new Date(ts * 1000);
    var t = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    return withDay ? d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' }) + ' ' + t : t;
  }
  function seen(iso) {
    if (!iso) return '–';
    var d = new Date(iso); if (isNaN(d)) return '–';
    return d.toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + LC.fmtTime(d);
  }
  function catOf(id) { return S.cats[id] || { id: id, label: id, level: 'info', desc: '' }; }
  function color(id) { return LV[catOf(id).level] || LV.info; }
  // where a device's data went (an estimate: watch.py _split): categories, companies/domains, no lookups, too old
  var CO_COLOR = 'color-mix(in srgb,var(--dn) 45%,var(--card))', NONE_COLOR = 'var(--red)', OLD_COLOR = 'var(--unlit)';
  function splitParts(d) {
    var parts = [], list = d.catList || Object.keys(d.cats).map(function (k) { return Object.assign({ id: k }, d.cats[k]); });
    list.forEach(function (c) {
      var b = c.data ? c.data[0] + c.data[1] : 0;
      if (b) parts.push({ label: catOf(c.id).label, b: b, c: color(c.id), kind: 'cat', svc: c.svc, id: c.id });
    });
    var sp = d.split || { dom: [], other: [0, 0], none: [0, 0], untimed: [0, 0] }, shown = 0;
    sp.dom.forEach(function (x) {
      shown += x[1] + x[2];
      parts.push({ label: x[0] === '(other)' ? 'Other sites & apps' : x[0], b: x[1] + x[2], c: CO_COLOR, kind: 'dom', regs: x[3] });
    });
    var rest = sp.other[0] + sp.other[1] - shown;
    if (rest >= 1e6) parts.push({ label: 'Other sites & apps', b: rest, c: CO_COLOR, kind: 'dom' });
    if (sp.none[0] + sp.none[1]) parts.push({ label: 'No lookups', b: sp.none[0] + sp.none[1], c: NONE_COLOR, kind: 'none' });
    if (sp.untimed[0] + sp.untimed[1]) parts.push({ label: 'Too old to split', b: sp.untimed[0] + sp.untimed[1], c: OLD_COLOR, kind: 'old' });
    // merge the two "Other" rows if both exist
    var o = parts.filter(function (p) { return p.label === 'Other sites & apps'; });
    if (o.length > 1) { o[0].b += o[1].b; parts.splice(parts.indexOf(o[1]), 1); }
    return parts.sort(function (a, b) { return b.b - a.b; });
  }
  function splitBar(d, big) {
    var tot = d.down + d.up, parts = splitParts(d);
    if (!tot || !parts.length) return '';
    var tip = '<b>Where the data went (estimate)</b><br>' + parts.slice(0, 8).map(function (p) {
      return esc(p.label) + ' · ' + bytes(p.b) + ' · ' + Math.round(100 * p.b / tot) + '%';
    }).join('<br>') + (parts.length > 8 ? '<br>…' : '');
    return '<div class="split' + (big ? ' big' : '') + '" data-tip="' + esc(tip) + '">' + parts.map(function (p) {
      return '<i style="width:' + (100 * p.b / tot).toFixed(2) + '%;background:' + p.c + '"></i>';
    }).join('') + '</div>';
  }
  function splitTable(d) {
    var tot = d.down + d.up, parts = splitParts(d);
    if (!tot) return '<p class="mut small">No data moved in this range.</p>';
    var top = parts.length ? parts[0].b : 1, LIM = 12;
    if (parts.length > LIM + 1) {
      var rest = parts.slice(LIM), rb = rest.reduce(function (a, p) { return a + p.b; }, 0);
      parts = parts.slice(0, LIM).concat([{ label: 'Everything else (' + rest.length + ')', b: rb, c: 'var(--line)', kind: 'rest',
        names: rest.map(function (p) { return p.label; }) }]);
    }
    return splitBar(d, true) + '<table class="mini"><thead><tr><th>Where</th><th class="r">Data</th><th class="r">Share</th><th></th></tr></thead><tbody>' +
      parts.map(function (p) {
        var what = p.kind === 'cat' ? p.svc.filter(function (s) { return s[3]; }).slice(0, 4).map(function (s) { return s[0] + ' ' + bytes(s[3]); }).join(', ') :
          p.kind === 'dom' && p.regs && p.label !== 'Other sites & apps' && (p.regs.length > 1 || p.regs[0][0] !== p.label) ? p.regs.slice(0, 4).map(function (r) { return r[0]; }).join(', ') :
          p.kind === 'none' ? 'no lookup through AdGuard Home at the time: own or encrypted DNS, Private Relay, a VPN, or one long download' :
          p.kind === 'old' ? 'before the ' + S.data.range.raw_keep_days + ' days of timed lookups' :
          p.kind === 'rest' ? p.names.slice(0, 8).join(', ') + (p.names.length > 8 ? '…' : '') : '';
        return '<tr><td class="wh" style="--c:' + p.c + '"><i></i>' + esc(p.label) + (what ? '<br><small class="mut">' + esc(what) + '</small>' : '') + '</td>' +
          '<td class="r">' + bytes(p.b) + '</td><td class="r">' + Math.round(100 * p.b / tot) + '%</td>' +
          '<td class="sh"><div class="bar" style="--c:' + p.c + ';width:' + (100 * p.b / top).toFixed(1) + '%"></div></td></tr>';
      }).join('') + '</tbody></table>';
  }
  function amount(c) {   // a category's size on a device: active time when timed, else lookups
    if (catOf(c.id).level === 'hidden') return c.mins ? 'on' : num(c.q) + ' lookups';
    return c.mins ? mins(c.mins) : num(c.q) + ' lookups';
  }

  // ------------------------------------------------------------------ tooltip
  var tip = $('tip');
  document.addEventListener('mousemove', function (e) {
    var t = e.target.closest && e.target.closest('[data-tip]');
    if (!t) { tip.hidden = true; return; }
    tip.innerHTML = t.getAttribute('data-tip');
    tip.hidden = false;
    var x = e.clientX + 14, y = e.clientY + 14, r = tip.getBoundingClientRect();
    if (x + r.width > innerWidth - 8) x = e.clientX - r.width - 14;
    if (y + r.height > innerHeight - 8) y = e.clientY - r.height - 14;
    tip.style.left = x + 'px'; tip.style.top = y + 'px';
  });

  // ------------------------------------------------------------------ url state
  function url() {
    var u = new URL(location.href), p = u.searchParams;
    p.set('days', S.days);
    [['cat', S.cat], ['show', S.tile], ['q', S.q], ['quiet', S.quiet ? '1' : '']].forEach(function (kv) {
      if (kv[1]) p.set(kv[0], kv[1]); else p.delete(kv[0]);
    });
    if (S.open) p.set('mac', S.open); else p.delete('mac');
    history.replaceState(null, '', u);
  }

  // ------------------------------------------------------------------ load
  function load() {
    document.body.classList.add('loading');
    LC.banner('');
    return LC.api('api/activity?days=' + S.days).then(function (j) {
      S.data = j;
      S.cats = {};
      j.categories.forEach(function (c, i) { c.order = i; S.cats[c.id] = c; });
      j.devices.forEach(function (d) {
        d.catList = Object.keys(d.cats).map(function (k) { return Object.assign({ id: k }, d.cats[k]); })
          .sort(function (a, b) { return catOf(a.id).order - catOf(b.id).order; });
        d.levels = {};
        d.catList.forEach(function (c) { d.levels[catOf(c.id).level] = 1; });
        d.flagIds = {}; d.flags.forEach(function (f) { d.flagIds[f[0]] = 1; });
        d.hay = [d.name, d.vendor, d.type, d.mac, d.ip, d.owner].concat(d.catList.map(function (c) {
          return catOf(c.id).label + ' ' + c.svc.map(function (s) { return s[0]; }).join(' ');
        })).join(' ').toLowerCase();
      });
      renderAll();
    }).catch(function (e) { LC.banner('Could not load activity: ' + e.message); })
      .then(function () { document.body.classList.remove('loading'); });
  }

  function renderAll() { renderTiles(); renderCats(); renderRows(); renderFoot(); TL.setRange(S.days); }

  // ------------------------------------------------------------------ tiles
  function inTile(d, t) {
    if (t === 'concern') return !!d.levels.concern;
    if (t === 'watch') return !!d.levels.concern || !!d.levels.watch;
    if (t === 'people') return !!d.levels.people;
    return !!d.flagIds[t];
  }
  function renderTiles() {
    var ds = S.data.devices, dn = 0, up = 0, social = 0;
    ds.forEach(function (d) {
      dn += d.down; up += d.up;
      if (d.cats.social) social += d.cats.social.mins;
    });
    function n(t) { return ds.filter(function (d) { return inTile(d, t); }).length; }
    var tiles = [
      ['', 'Data moved', bytes(dn + up), '↓ ' + bytes(dn) + ' · ↑ ' + bytes(up), ''],
      ['concern', 'Concerns', n('concern'), 'devices: adult, P2P, VPN, threats', n('concern') ? 'bad' : ''],
      ['watch', 'Concerns + gambling/dating', n('watch'), 'devices', n('watch') > n('concern') ? 'warn' : ''],
      ['people', 'Social & chat', n('people'), 'devices · social ' + (mins(social) || '0m'), ''],
      ['new', 'New devices', n('new'), 'first seen in this range', n('new') ? 'warn' : ''],
      ['unlabelled', 'Not labelled', n('unlabelled') + n('unknown'), 'active devices you have not labelled', ''],
      ['dark', 'Data without lookups', n('dark'), 'devices that may hide their traffic', n('dark') ? 'bad' : '']
    ];
    $('tiles').innerHTML = tiles.map(function (t) {
      return '<div class="tile ' + t[4] + '" role="button" tabindex="0" data-tile="' + t[0] + '" aria-pressed="' + (S.tile === t[0] && t[0] !== '') + '">' +
        '<div class="k">' + esc(t[1]) + '</div><div class="v">' + esc(String(t[2])) + '</div><div class="s">' + esc(t[3]) + '</div></div>';
    }).join('');
  }
  function tileClick(e) {
    var t = e.target.closest('[data-tile]'); if (!t) return;
    var k = t.getAttribute('data-tile');
    S.tile = S.tile === k ? '' : k;
    if (k === 'unlabelled' && S.tile) S.quiet = true, $('quiet').checked = true;
    url(); renderTiles(); renderRows();
  }
  $('tiles').addEventListener('click', tileClick);
  $('tiles').addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); tileClick(e); } });

  // ------------------------------------------------------------------ category chips
  function renderCats() {
    var cnt = {};
    S.data.devices.forEach(function (d) { d.catList.forEach(function (c) { cnt[c.id] = (cnt[c.id] || 0) + 1; }); });
    $('cats').innerHTML = S.data.categories.map(function (c) {
      return '<button type="button" class="cat' + (cnt[c.id] ? '' : ' zero') + '" style="--c:' + LV[c.level] + '" data-cat="' + c.id +
        '" aria-pressed="' + (S.cat === c.id) + '" data-tip="' + esc(esc(c.desc)) + '"><i></i>' + esc(c.label) + ' <b>' + (cnt[c.id] || 0) + '</b></button>';
    }).join('');
  }
  $('cats').addEventListener('click', function (e) {
    var b = e.target.closest('[data-cat]'); if (!b) return;
    var k = b.getAttribute('data-cat');
    S.cat = S.cat === k ? '' : k;
    url(); renderCats(); renderRows();
  });

  // ------------------------------------------------------------------ table
  function visible(all) {   // all: ignore the "nothing flagged" default, for the timeline
    var q = S.q.trim().toLowerCase();
    return S.data.devices.filter(function (d) {
      if (S.cat && !d.cats[S.cat]) return false;
      if (S.tile && !inTile(d, S.tile) && !(S.tile === 'unlabelled' && d.flagIds.unknown)) return false;
      if (q && d.hay.indexOf(q) < 0) return false;
      if (!all && !S.quiet && !S.cat && !S.tile && !q) {
        var interesting = d.levels.concern || d.levels.watch || d.levels.people || Object.keys(d.flagIds).some(function (f) { return STRONG_FLAGS[f]; });
        if (!interesting) return false;
      }
      return true;
    });
  }
  function sorted(rows) {
    var k = S.sort[0], dir = S.sort[1];
    return rows.sort(function (a, b) {
      var x, y;
      if (k === 'name') return dir * a.name.localeCompare(b.name);
      if (k === 'data') { x = a.down + a.up; y = b.down + b.up; } else { x = a[k]; y = b[k]; }
      return dir * ((x || 0) - (y || 0)) || (b.down + b.up) - (a.down + a.up);
    });
  }
  function chipsHtml(d) {
    var list = d.catList.slice();
    if (S.cat) list.sort(function (a, b) { return (b.id === S.cat) - (a.id === S.cat); });
    return '<div class="chips">' + list.map(function (c) {
      var cat = catOf(c.id), names = c.svc.slice(0, 3).map(function (s) { return s[0]; });
      var more = c.n_svc > 3 ? ' +' + (c.n_svc - 3) : '';
      var t = '<b>' + esc(cat.label) + '</b><br>' + c.svc.slice(0, 6).map(function (s) {
        return esc(s[0]) + ' · ' + num(s[1]) + ' lookups' + (s[2] ? ' · ' + mins(s[2]) : '');
      }).join('<br>') + (c.n_svc > 6 ? '<br>…and ' + (c.n_svc - 6) + ' more' : '') +
        (c.night ? '<br>' + mins(c.night * 10) + ' between 00:00 and 05:00' : '') + (c.b ? '<br>' + num(c.b) + ' blocked' : '');
      var bg = (cat.level === 'people' || cat.level === 'info') && !c.mins && !c.untimed;
      if (bg) t += '<br><i>Background lookups only: no 10-minute stretch looked like someone using it</i>';
      return '<span class="chip2' + (bg ? ' bg' : '') + '" style="--c:' + color(c.id) + '" data-tip="' + esc(t) + '"><b>' +
        esc(cat.level === 'hidden' || cat.level === 'info' ? cat.label : names.join(', ') + more) + '</b><span>' + esc(amount(c)) + '</span></span>';
    }).join('') + '</div>';
  }
  var SPARK_W = 168;
  function sparkHtml(d) {
    var r = S.data.range, b = r.bucket, daily = b >= 86400, start = Math.floor(r.since / b) * b;
    if (daily) { var d0 = new Date(r.since * 1000); d0.setHours(0, 0, 0, 0); start = d0.getTime() / 1000; }   // day buckets start at local midnight
    if (!d.series.length) return '';
    var n = Math.ceil((r.until - start) / b), end = start + n * b, vals = new Array(n).fill(null), hi = 0;
    d.series.forEach(function (p) {
      var i = Math.round((p[0] - start) / b);
      if (i >= 0 && i < n) { vals[i] = p; hi = Math.max(hi, p[1] + p[2]); }
    });
    if (!hi) return '';
    var w = SPARK_W, h = 20, bw = w / n;
    return '<svg width="' + w + '" height="' + h + '" viewBox="0 0 ' + w + ' ' + h + '" aria-hidden="true" style="display:block;margin-top:3px">' +
      vals.map(function (p, i) {
        if (!p || !(p[1] + p[2])) return '';
        var bh = Math.max(1, h * (p[1] + p[2]) / hi), x = (i * bw).toFixed(2), ww = Math.max(bw - 0.6, 0.6).toFixed(2);
        var t = daily ? new Date(p[0] * 1000).toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' }) : when(p[0], true) + ' – ' + when(p[0] + b);
        return '<g data-tip="' + esc(esc(t) + '<br>↓ ' + bytes(p[1]) + ' · ↑ ' + bytes(p[2])) + '"><rect x="' + x + '" y="0" width="' + ww + '" height="' + h + '" fill="transparent"/>' +
          '<rect x="' + x + '" y="' + (h - bh).toFixed(2) + '" width="' + ww + '" height="' + bh.toFixed(2) + '" fill="var(--dn)"/></g>';
      }).join('') + '</svg>' + LC.sparkAxis(start, end, w, daily ? (n > 8 ? 5 : 8) : 5, daily ? 'mid' : '');
  }
  function rowHtml(d) {
    var sub = [d.type, d.vendor !== d.name ? d.vendor : '', d.owner ? 'owner ' + d.owner : '', d.ip ? LC.shortIp(d.ip) : ''].filter(Boolean).join(' · ');
    var flags = d.flags.map(function (f) { return '<span class="flag ' + f[0] + '" data-tip="' + esc(esc(f[2])) + '">' + esc(f[1]) + '</span>'; }).join('');
    return '<tr class="rw' + (S.open === d.mac ? ' open' : '') + '" data-mac="' + esc(d.mac) + '" tabindex="0">' +
      '<td class="name"><div class="n"><span class="led' + (d.online ? ' on' : '') + '" title="' + (d.online ? 'online now' : 'offline') + '"></span>' + esc(d.name) + '</div>' +
      '<small>' + esc(sub || d.mac) + '</small>' + (flags ? '<div>' + flags + '</div>' : '') + '</td>' +
      '<td class="data"><span class="tot">' + bytes(d.down + d.up) + '</span><small>↓ ' + bytes(d.down) + ' ↑ ' + bytes(d.up) + '</small>' + sparkHtml(d) + splitBar(d) + '</td>' +
      '<td class="num">' + (d.q ? num(d.q) : '<span class="mut" title="No lookups through AdGuard Home">none</span>') + '</td>' +
      '<td>' + (d.catList.length ? chipsHtml(d) : '<span class="mut small">nothing categorised</span>') + '</td></tr>' +
      (S.open === d.mac ? '<tr class="drawer"><td colspan="4" id="drawer"><p class="none">Loading…</p></td></tr>' : '');
  }
  function renderRows() {
    var rows = sorted(visible());
    Array.prototype.forEach.call(document.querySelectorAll('#tbl th[data-k]'), function (th) {
      th.setAttribute('aria-sort', th.getAttribute('data-k') === S.sort[0] ? (S.sort[1] < 0 ? 'descending' : 'ascending') : 'none');
    });
    var hidden = S.data.devices.length - rows.length;
    $('rows').innerHTML = rows.length ? rows.map(rowHtml).join('') :
      '<tr><td colspan="4" class="none">No device matches.' + (hidden ? ' ' + hidden + ' hidden by the filters.' : '') + '</td></tr>';
    $('rangenote').textContent = 'Showing ' + rows.length + ' of ' + S.data.devices.length + ' active devices';
    TL.setFilter(S.cat || S.tile || S.q.trim() ? visible(true).map(function (d) { return d.mac; }) : null);
    if (S.open && rows.some(function (d) { return d.mac === S.open; })) loadDrawer(S.open);
  }
  $('tbl').querySelector('thead').addEventListener('click', function (e) {
    var th = e.target.closest('th[data-k]'); if (!th) return;
    var k = th.getAttribute('data-k');
    S.sort = S.sort[0] === k ? [k, -S.sort[1]] : [k, k === 'name' ? 1 : -1];
    renderRows();
  });
  function toggleRow(e) {
    if (e.target.closest('#drawer')) return;
    var tr = e.target.closest('tr.rw'); if (!tr) return;
    var m = tr.getAttribute('data-mac');
    S.open = S.open === m ? null : m;
    url(); renderRows();
  }
  $('rows').addEventListener('click', toggleRow);
  $('rows').addEventListener('keydown', function (e) { if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('tr.rw')) { e.preventDefault(); toggleRow(e); } });

  // the timeline's "Details": open the device's row, whatever the table is filtered to
  function openDevice(mac) {
    if (!S.data.devices.some(function (d) { return d.mac === mac; })) return;
    S.open = mac;
    if (!visible().some(function (d) { return d.mac === mac; })) { S.quiet = true; $('quiet').checked = true; }
    url(); renderRows();
    var tr = document.querySelector('tr.rw[data-mac="' + mac + '"]');
    if (tr) tr.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }

  // ------------------------------------------------------------------ drawer
  var drawerSeq = 0;
  function loadDrawer(mac) {
    var seq = ++drawerSeq;
    LC.api('api/activity?days=' + S.days + '&mac=' + encodeURIComponent(mac)).then(function (j) {
      if (seq !== drawerSeq || !$('drawer')) return;
      var d = j.devices[0];
      $('drawer').innerHTML = d ? drawerHtml(d, j) : '<p class="none">No data for this device in the range.</p>';
    }).catch(function (e) { if ($('drawer')) $('drawer').innerHTML = '<p class="none">Could not load: ' + esc(e.message) + '</p>'; });
  }

  function drawerHtml(d, j) {
    var cats = Object.keys(d.cats).map(function (k) { return Object.assign({ id: k }, d.cats[k]); })
      .sort(function (a, b) { return catOf(a.id).order - catOf(b.id).order; });
    var info = [['MAC', d.mac + (d.private_mac ? ' (private / randomised)' : '')], ['Type', [d.type, d.vendor].filter(Boolean).join(' · ')],
                ['IP', d.ip], ['First seen', seen(d.first_seen)], ['Last seen', seen(d.last_seen)], ['Lookups', num(d.q)],
                ['Data', '↓ ' + bytes(d.down) + ' · ↑ ' + bytes(d.up)]];
    var flags = '<ul class="flaglist">' + (d.flags.length ? d.flags.map(function (f) {
      return '<li><span class="flag ' + f[0] + '">' + esc(f[1]) + '</span>' + esc(f[2]) + '</li>';
    }).join('') : '<li class="mut">No flags.</li>') + '</ul>';
    var base = 'mac=' + encodeURIComponent(d.mac);
    return '<div class="dgrid">' +
      '<div class="dbox"><h4>Device</h4><table class="mini">' + info.map(function (r) {
        return r[1] ? '<tr><th>' + esc(r[0]) + '</th><td>' + esc(r[1]) + '</td></tr>' : '';
      }).join('') + '</table>' +
      '<div class="actions"><a class="btn" href="index.html?q=' + encodeURIComponent(d.mac) + '">Device page</a>' +
      '<a class="btn" href="dns.html?tab=lookups&' + base + '">Every lookup</a><a class="btn" href="dns.html?tab=domains&days=' + Math.min(S.days, 90) + '&' + base + '">All domains</a></div></div>' +
      '<div class="dbox"><h4>Flags</h4>' + flags + '</div>' +
      '<div class="dbox wide"><h4>Where the data went <span class="end small">estimate: each 10 minutes of data shared among what was in use then</span></h4>' + splitTable(d) + '</div>' +
      '<div class="dbox wide"><h4>Data moved per hour <span class="legend end"><span><i style="background:var(--dn)"></i>down</span>' +
        '<span><i style="background:var(--up)"></i>up</span><span><i style="background:var(--red)"></i>data with no lookups</span>' +
        '<span><i style="background:var(--line)"></i>had lookups</span></span></h4>' + dataChart(j) + '</div>' +
      (cats.length ? '<div class="dbox wide"><h4>When: active minutes by hour of day <span class="end small">summed over the range' +
        (j.range.timed_from ? ', from ' + esc(j.range.timed_from) : '') + '</span></h4>' + heatHtml(cats) + '</div>' : '') +
      (cats.length ? '<div class="dbox"><h4>Sessions <span class="end small">runs of activity, newest first</span></h4>' + sessionsHtml(cats) + '</div>' : '') +
      (cats.length ? '<div class="dbox"><h4>Services and domains</h4>' + cats.map(function (c) { return catBlock(c, d); }).join('') + '</div>' : '') +
      '</div>';
  }

  function dataChart(j) {
    var r = j.range, H = 120, strip = 8, start = Math.floor(r.since / 3600) * 3600, n = Math.ceil((r.until - start) / 3600);
    var W = 1000, bw = W / n, hi = 0, qh = {}, rows = {};
    (j.lookups_hourly || []).forEach(function (p) { qh[p[0]] = p[1]; });
    (j.hourly || []).forEach(function (p) { rows[p[0]] = p; if (p[1] + p[2] > hi) hi = p[1] + p[2]; });
    var timed = r.timed_from ? new Date(r.timed_from + 'T00:00:00').getTime() / 1000 : Infinity;
    var out = '';
    for (var i = 0; i < n; i++) {
      var t = start + i * 3600, p = rows[t], x = (i * bw).toFixed(2), w = Math.max(bw - (bw > 3 ? 0.6 : 0), 0.5).toFixed(2);
      var tp = esc(when(t, true)) + '<br>↓ ' + bytes(p ? p[1] : 0) + ' · ↑ ' + bytes(p ? p[2] : 0) + '<br>' + num(qh[t] || 0) + ' lookups';
      var g = '';
      if (p && hi) {
        var hd = (H - strip - 2) * p[1] / hi, hu = (H - strip - 2) * p[2] / hi;
        g += '<rect x="' + x + '" y="' + (H - strip - 2 - hd - hu).toFixed(2) + '" width="' + w + '" height="' + hu.toFixed(2) + '" fill="var(--up)"/>' +
             '<rect x="' + x + '" y="' + (H - strip - 2 - hd).toFixed(2) + '" width="' + w + '" height="' + hd.toFixed(2) + '" fill="var(--dn)"/>';
      }
      var dark = p && t >= timed && p[1] + p[2] >= 20e6 && !qh[t];
      if (qh[t] || dark) g += '<rect x="' + x + '" y="' + (H - strip) + '" width="' + w + '" height="' + strip + '" fill="' + (dark ? 'var(--red)' : 'var(--line)') + '"/>';
      out += '<g data-tip="' + esc(tp) + '"><rect x="' + x + '" y="0" width="' + w + '" height="' + H + '" fill="transparent"/>' + g + '</g>';
    }
    // day ticks
    var ticks = '', step = n > 24 * 8 ? 86400 * Math.ceil(n / 24 / 8) : n > 30 ? 86400 : 6 * 3600;
    var t0 = new Date(start * 1000); t0.setHours(0, 0, 0, 0);
    for (var tt = t0.getTime() / 1000; tt <= r.until; tt += step) {
      if (tt < start) continue;
      var lx = ((tt - start) / 3600 / n * 100).toFixed(2);
      out += '<line x1="' + ((tt - start) / 3600 * bw).toFixed(1) + '" x2="' + ((tt - start) / 3600 * bw).toFixed(1) + '" y1="0" y2="' + H + '" stroke="var(--line)" stroke-dasharray="2 3"/>';
      ticks += '<span style="left:' + lx + '%">' + esc(step >= 86400 ? new Date(tt * 1000).toLocaleDateString([], { month: 'short', day: 'numeric' }) : when(tt)) + '</span>';
    }
    return '<div style="position:relative"><span class="small mut" style="position:absolute;top:0;left:4px">peak ' + bytes(hi) + '/h</span>' +
      '<svg class="bars" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none">' + out + '</svg></div><div class="xax">' + ticks + '</div>';
  }

  function heatHtml(cats) {
    var rows = cats.filter(function (c) { return c.hours && c.hours.some(Boolean); });
    if (!rows.length) return '<p class="mut small">No timed lookups in this range (time of day is kept for the last ' + S.data.range.raw_keep_days + ' days).</p>';
    var head = '<tr><th></th>' + Array.from({ length: 24 }, function (_, h) { return '<th>' + (h % 3 ? '' : String(h).padStart(2, '0')) + '</th>'; }).join('') + '<th></th></tr>';
    return '<div class="heat"><table>' + head + rows.map(function (c) {
      var hi = Math.max.apply(null, c.hours);
      return '<tr><th class="rl" title="' + esc(catOf(c.id).label) + '">' + esc(catOf(c.id).label) + '</th>' + c.hours.map(function (m, h) {
        var a = m ? 0.18 + 0.82 * m / hi : 0;
        return '<td style="' + (m ? 'background:color-mix(in srgb,' + color(c.id) + ' ' + Math.round(a * 100) + '%,var(--card))' : '') +
          '" data-tip="' + esc(esc(catOf(c.id).label) + '<br>' + String(h).padStart(2, '0') + ':00–' + String(h + 1).padStart(2, '0') + ':00 · ' + (mins(m) || '0m')) + '"></td>';
      }).join('') + '<td class="tot">' + esc(mins(c.mins)) + '</td></tr>';
    }).join('') + '</table></div>';
  }

  function sessionsHtml(cats) {
    var all = [];
    cats.forEach(function (c) {
      if (catOf(c.id).level === 'hidden') return;
      (c.sessions || []).forEach(function (s) { all.push({ s: s, c: c }); });
    });
    all.sort(function (a, b) { return b.s[0] - a.s[0]; });
    if (!all.length) return '<p class="mut small">None with times in this range.</p>';
    var lim = 40;
    return '<table class="mini"><thead><tr><th>When</th><th>What</th><th class="r">Active</th></tr></thead><tbody>' +
      all.slice(0, lim).map(function (x) {
        var c = x.c, s = x.s, sameDay = new Date(s[0] * 1000).toDateString() === new Date((s[1] - 1) * 1000).toDateString();
        return '<tr><td class="when">' + esc(when(s[0], true)) + '–' + esc(sameDay ? when(s[1]) : when(s[1], true)) + '</td>' +
          '<td><span class="chip2" style="--c:' + color(c.id) + '"><b>' + esc(catOf(c.id).label) + '</b></span></td><td class="r">' + esc(mins(s[2])) + '</td></tr>';
      }).join('') + '</tbody></table>' + (all.length > lim ? '<p class="small mut">…and ' + (all.length - lim) + ' older.</p>' : '');
  }

  function catBlock(c, d) {
    var cat = catOf(c.id), base = 'dns.html?tab=lookups&mac=' + encodeURIComponent(d.mac) + '&reg=';
    return '<div class="catblock"><h5 style="--c:' + color(c.id) + '"><i></i>' + esc(cat.label) + ' <small>' + num(c.q) + ' lookups' +
      (c.mins ? ' · ' + mins(c.mins) + ' active' : '') + (c.data && c.data[0] + c.data[1] ? ' · ~' + bytes(c.data[0] + c.data[1]) : '') + (c.b ? ' · ' + num(c.b) + ' blocked' : '') +
      (c.first ? ' · ' + esc(when(c.first, true)) + ' → ' + esc(when(c.last, true)) : '') + '</small></h5>' +
      '<div class="cols2"><table class="mini"><thead><tr><th>Service</th><th class="r">Lookups</th><th class="r">Active</th><th class="r">Data*</th></tr></thead><tbody>' +
      c.svc.slice(0, 12).map(function (s) { return '<tr><td>' + esc(s[0]) + '</td><td class="r">' + num(s[1]) + '</td><td class="r">' + esc(mins(s[2])) + '</td><td class="r">' + (s[3] ? bytes(s[3]) : '') + '</td></tr>'; }).join('') +
      '</tbody></table><table class="mini"><thead><tr><th>Domain</th><th class="r">Lookups</th></tr></thead><tbody>' +
      (c.dom || []).slice(0, 12).map(function (x) {
        return '<tr><td><a href="' + base + encodeURIComponent(x[0]) + '" title="Every lookup of ' + esc(x[0]) + ' by this device">' + esc(x[0]) + '</a></td><td class="r">' + num(x[1]) + '</td></tr>';
      }).join('') + '</tbody></table></div></div>';
  }

  // ------------------------------------------------------------------ footer
  function renderFoot() {
    var j = S.data, L = j.lists || {}, names = { agh_services: 'AdGuard services catalogue', adult: 'NSFW', gambling: 'Gambling', bypass: 'VPN/proxy/DoH' };
    var lists = Object.keys(names).map(function (k) {
      var s = L[k];
      if (!s) return names[k] + ': not downloaded yet';
      return names[k] + (s.n ? ' (' + num(s.n) + ')' : '') + (s.at ? ' ' + new Date(s.at * 1000).toLocaleDateString([], { month: 'short', day: 'numeric' }) : '') +
        (s.ok === false ? ' – last download failed: ' + s.error : '');
    }).join(' · ');
    var timed = j.range.timed_from;
    $('foot').innerHTML =
      '<p><b>How to read this.</b> A lookup means the device reached a service, which is a hint, not proof. Apps embed other companies\' code, so a game can look up a TikTok name. ' +
      '"Active" counts 10-minute slots where the device looked up at least 3 different names in that category. Apps check in quietly in the background with 1–2 names, ' +
      'so dimmed chips mean background lookups only. For adult, P2P, VPN, gambling and dating, any lookup counts. A rough guide to <em>when</em>, not screen time.</p>' +
      '<p><b>What it cannot see.</b> Lookups that skip AdGuard Home: the Deco\'s second DNS server (9.9.9.9), encrypted DNS, iCloud Private Relay (Safari) and VPNs. ' +
      '"Data without lookups" points at devices doing that. Data moved is estimated from the Deco\'s speed readings every 5 minutes (unit assumed kB/s, unconfirmed).</p>' +
      '<p><b>Where the data went</b> (the coloured bar under each total, and in a device\'s detail) is an estimate. The router counts bytes per device only, never per app, ' +
      'so each 10 minutes of data is shared among the services in active use in those 10 minutes, by how many different names each one looked up. ' +
      'Uncategorised lookups are grouped by company (Apple, Microsoft, Amazon / Ring…) or shown by domain; "CDN" is shared delivery networks any app can use. ' +
      'It is reliable when one thing fills the time (a video, a game download) and rough when several things run at once. One stream can need very few lookups, ' +
      'so a busy chat app beside it can take more than its share. "No lookups" is data with nothing looked up through AdGuard Home at the time.</p>' +
      '<p>Time of day is kept for the last ' + j.range.raw_keep_days + ' days' + (timed ? ' (from ' + esc(timed) + ')' : '') +
      '; older days count lookups only. Category lists: ' + esc(lists) + '. Refreshed daily.</p>' +
      (j.excluded ? '<p>' + j.excluded + ' device address' + (j.excluded > 1 ? 'es are' : ' is') + ' left out on purpose (ACTIVITY_EXCLUDE in router.env).</p>' : '');
  }

  // ------------------------------------------------------------------ controls
  function setRange() {
    Array.prototype.forEach.call($('range').querySelectorAll('button'), function (b) { b.setAttribute('aria-pressed', String(Number(b.getAttribute('data-d')) === S.days)); });
  }
  $('range').addEventListener('click', function (e) {
    var b = e.target.closest('button'); if (!b) return;
    S.days = Number(b.getAttribute('data-d')); setRange(); url(); load();
  });
  var qt;
  $('q').value = S.q;
  $('q').addEventListener('input', function () { clearTimeout(qt); qt = setTimeout(function () { S.q = $('q').value; url(); renderRows(); }, 150); });
  $('quiet').checked = S.quiet;
  $('quiet').addEventListener('change', function () { S.quiet = $('quiet').checked; url(); renderRows(); });
  document.addEventListener('keydown', function (e) {
    if (e.key === '/' && document.activeElement !== $('q')) { e.preventDefault(); $('q').focus(); }
    if (e.key === 'Escape' && document.activeElement === $('q')) { $('q').value = ''; S.q = ''; url(); renderRows(); }
  });

  S.open = (LC.qs('mac') || '').toLowerCase() || null;
  setRange();
  TL.init($('timeline'), { bytes: bytes, open: openDevice, days: S.days });
  load();
  setInterval(function () { if (!document.hidden && !S.open) load(); }, 5 * 60 * 1000);
})();
