/* DNS explorer (dns.html). Data: api/dns/overview | domains | domain | lookups (dns_explore.py).
   Everything is keyed by MAC: a lookup belongs to the device that held the address at that moment.
   Views share one day range (Devices, Domains, Timeline, Blocked, New); Lookups has its own time window (raw is kept 14 days). */
(function () {
  'use strict';
  var esc = LC.esc, $ = LC.$;
  LC.simpleTopbar('dns');

  var TABS = ['devices', 'domains', 'timeline', 'lookups', 'blocked', 'new'];
  var S = {
    tab: TABS.indexOf(LC.qs('tab')) >= 0 ? LC.qs('tab') : 'devices',
    days: Number(LC.qs('days')) || 7, end: LC.qs('end') || '',
    ov: null, dom: null, domKey: '', thr: null,
    devSort: ['q', -1], domSort: ['q', -1], domKind: '', heatMode: 'auto',
    lrange: 86400, lstatus: '', lgroup: '', lreg: LC.qs('reg') || '', last: null
  };
  var initMac = (LC.qs('mac') || '').toLowerCase();

  // ------------------------------------------------------------------ small helpers
  function num(n) { return n == null ? '–' : LC.fmtInt(n); }
  function short(n) { return n >= 10000 ? (n / 1000).toFixed(n >= 100000 ? 0 : 1) + 'k' : String(n); }
  function pct(a, b) { return b ? (100 * a / b < 1 && a ? '<1' : Math.round(100 * a / b)) + '%' : ''; }
  function dt(iso) {
    var d = typeof iso === 'number' ? new Date(iso * 1000) : new Date(iso);
    return isNaN(d) ? '' : d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }
  function dayLabel(s, long) {
    var d = new Date(s + 'T12:00:00');
    return d.toLocaleDateString([], long ? { weekday: 'short', month: 'short', day: 'numeric' } : { month: 'short', day: 'numeric' });
  }
  function ago(iso) {
    if (!iso) return '–';
    var s = (Date.now() - new Date(iso)) / 1000;
    return s < 90 ? 'just now' : LC.fmtDur(s) + ' ago';
  }
  function nameOf(mac) {
    if (!mac) return '';
    var d = S.ov && S.ov.byMac[mac];
    return d ? d.name : mac;
  }
  function regHtml(q, reg) {   // full name with its registrable part in bold
    if (reg && q.length > reg.length && q.slice(-reg.length - 1) === '.' + reg) return esc(q.slice(0, -reg.length)) + '<b>' + esc(reg) + '</b>';
    return '<b>' + esc(q) + '</b>';
  }
  function registrable(q) {   // display-only guess; the server does the real Public Suffix work
    var p = q.split('.'); if (p.length <= 2) return q;
    var sl = p[p.length - 2];
    return (p[p.length - 1].length === 2 && /^(co|com|net|org|gov|edu|ac|ne|or|go)$/.test(sl) ? p.slice(-3) : p.slice(-2)).join('.');
  }
  function sortBy(rows, key, dir) {
    return rows.sort(function (a, b) {
      var x = a[key], y = b[key];
      if (x == null) x = typeof y === 'string' ? '' : -Infinity;
      if (y == null) y = typeof x === 'string' ? '' : -Infinity;
      if (typeof x === 'string') return dir * x.localeCompare(y);
      return dir * (x - y);
    });
  }
  function setPressed(group, el) {
    Array.prototype.forEach.call(group.querySelectorAll('button'), function (b) { b.setAttribute('aria-pressed', String(b === el)); });
  }
  function url() {
    var u = new URL(location.href), p = u.searchParams;
    p.set('tab', S.tab); p.set('days', S.days);
    if (S.end) p.set('end', S.end); else p.delete('end');
    var m = S.tab === 'lookups' ? $('ldev').value : S.tab === 'domains' ? $('domdev').value : '';
    if (m) p.set('mac', m); else p.delete('mac');
    if (S.tab === 'lookups' && S.lreg) p.set('reg', S.lreg); else p.delete('reg');
    history.replaceState(null, '', u);
  }

  // ------------------------------------------------------------------ tooltip (any element with data-tip)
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
  document.addEventListener('scroll', function () { tip.hidden = true; }, true);

  // ------------------------------------------------------------------ charts
  // Stacked bars: allowed (petrol) under blocked (amber), one baseline, one y scale.
  function bars(el, items, opts) {
    opts = opts || {};
    var W = Math.max(280, el.clientWidth || 600), H = opts.h || 130, padL = 44, padB = 20, padT = 6;
    var n = items.length || 1, slot = (W - padL) / n, bw = Math.max(1, Math.min(28, slot - (slot > 6 ? 2 : 0.5)));
    var hi = Math.max.apply(null, items.map(function (x) { return x.a + x.b; }).concat([1]));
    var ih = H - padB - padT, y = function (v) { return padT + ih - v / hi * ih; };
    var s = '<svg viewBox="0 0 ' + W + ' ' + H + '" height="' + H + '" role="img" aria-label="' + esc(opts.label || 'chart') + '">';
    s += '<g class="grid">' + [0, 0.5, 1].map(function (f) {
      return '<line x1="' + padL + '" x2="' + W + '" y1="' + y(hi * f).toFixed(1) + '" y2="' + y(hi * f).toFixed(1) + '"/>';
    }).join('') + '</g>';
    s += [0, 0.5, 1].map(function (f) {
      return '<text class="ax" x="' + (padL - 6) + '" y="' + (y(hi * f) + 4).toFixed(1) + '" text-anchor="end">' + short(Math.round(hi * f)) + '</text>';
    }).join('');
    var every = Math.ceil(n / Math.max(1, Math.floor((W - padL) / 64)));
    items.forEach(function (it, i) {
      var x = padL + i * slot + (slot - bw) / 2, tot = it.a + it.b;
      s += '<g data-tip="' + esc(it.tip) + '"' + (it.click ? ' data-click="' + esc(it.click) + '" style="cursor:pointer"' : '') + '>' +
        '<rect x="' + (padL + i * slot) + '" y="' + padT + '" width="' + slot + '" height="' + ih + '" fill="transparent"/>';
      if (it.a) s += '<rect x="' + x.toFixed(1) + '" y="' + y(tot).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + (ih * it.a / hi).toFixed(1) + '" rx="' + Math.min(2, bw / 3) + '" fill="var(--q-ok)"/>';
      if (it.b) s += '<rect x="' + x.toFixed(1) + '" y="' + y(it.b).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + (ih * it.b / hi).toFixed(1) + '" rx="' + Math.min(2, bw / 3) + '" fill="var(--q-blk)"/>';
      s += '</g>';
      if (it.label && (i % every === 0)) s += '<text class="ax" x="' + (padL + i * slot + slot / 2).toFixed(1) + '" y="' + (H - 5) + '" text-anchor="middle">' + esc(it.label) + '</text>';
    });
    el.innerHTML = s + '</svg>';
  }
  function spark(daily, dailyB, dates) {
    var n = daily.length, W = Math.min(150, Math.max(48, n * 6)), H = 22, hi = Math.max.apply(null, daily.concat([1])), sl = W / n;
    var s = '<svg class="mini" width="' + W + '" height="' + H + '" viewBox="0 0 ' + W + ' ' + H + '" aria-hidden="true">';
    daily.forEach(function (v, i) {
      if (!v) return;
      var h = Math.max(1, v / hi * H), hb = (dailyB[i] || 0) / hi * H, bw = Math.max(1, sl - 1);
      s += '<rect x="' + (i * sl).toFixed(1) + '" y="' + (H - h).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + h.toFixed(1) + '" fill="var(--q-ok)"/>';
      if (hb) s += '<rect x="' + (i * sl).toFixed(1) + '" y="' + (H - hb).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + hb.toFixed(1) + '" fill="var(--q-blk)"/>';
    });
    return s + '</svg>';
  }
  function barList(rows, cls) {   // rows: [label html, count, tip, click]
    if (!rows.length) return '<li class="mut" style="padding:4px">None.</li>';
    var hi = rows[0][1] || 1;
    return rows.map(function (r) {
      return '<li class="' + (cls || '') + '"' + (r[3] ? ' data-click="' + esc(r[3]) + '" style="cursor:pointer"' : '') + (r[2] ? ' data-tip="' + esc(r[2]) + '"' : '') +
        '><span class="b" style="width:' + (r[1] / hi * 100).toFixed(1) + '%"></span><span class="n">' + r[0] + '</span><span class="c">' + num(r[1]) + '</span></li>';
    }).join('');
  }
  var HEAT = [14, 30, 48, 68, 90];
  function heatColor(v, hi) {
    if (!v) return '';
    var i = Math.min(HEAT.length - 1, Math.floor(Math.log(v + 1) / Math.log(hi + 1) * HEAT.length));
    return 'background:color-mix(in srgb, var(--q-ok) ' + HEAT[i] + '%, var(--card))';
  }
  $('heatscale').innerHTML = HEAT.map(function (p) { return '<i style="background:color-mix(in srgb, var(--q-ok) ' + p + '%, var(--card))"></i>'; }).join('');

  // Delegated clicks on chart bars / list rows carrying data-click="action:arg|arg"
  document.addEventListener('click', function (e) {
    var t = e.target.closest && e.target.closest('[data-click]');
    if (!t) return;
    var a = t.getAttribute('data-click').split(':'), arg = a.slice(1).join(':');
    if (a[0] === 'lk-dev') goLookups({ mac: arg });
    else if (a[0] === 'lk-reg') goLookups({ reg: arg });
    else if (a[0] === 'lk-win') { var p = arg.split('|'); goLookups({ mac: p[0], from: Number(p[1]), to: Number(p[2]) }); }
    else if (a[0] === 'day') { S.days = 1; S.end = arg; syncRange(); loadAgg(); }
    else if (a[0] === 'dom-dev') { switchTab('domains'); $('domdev').value = arg; loadDomains(true); }
    else if (a[0] === 'dom') { switchTab('domains'); $('domq').value = arg; renderDomains(); }
  });

  // ------------------------------------------------------------------ tabs & range
  function switchTab(t) {
    S.tab = t;
    Array.prototype.forEach.call($('tabs').querySelectorAll('a'), function (a) {
      if (a.dataset.tab === t) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    });
    Array.prototype.forEach.call(document.querySelectorAll('[data-view]'), function (s) { s.hidden = s.dataset.view !== t; });
    $('aggtools').hidden = t === 'lookups';
    $('tiles').hidden = t === 'lookups';
    url();
    if (t === 'domains' || t === 'blocked' || t === 'new') loadDomains();
    if (t === 'blocked') loadThreats();
    if (t === 'lookups') loadLookups();
    if (t === 'timeline') renderHeat();
    if (t === 'devices' && S.ov) renderNet();
  }
  $('tabs').addEventListener('click', function (e) { var a = e.target.closest('a'); if (a) { e.preventDefault(); switchTab(a.dataset.tab); } });

  function syncRange() {
    var b = $('range').querySelector('[data-d="' + S.days + '"]');
    Array.prototype.forEach.call($('range').querySelectorAll('button'), function (x) { x.setAttribute('aria-pressed', String(x === b)); });
    $('end').value = S.end || (S.ov ? S.ov.range.today : '');
  }
  $('range').addEventListener('click', function (e) { var b = e.target.closest('button'); if (!b) return; S.days = Number(b.dataset.d); syncRange(); loadAgg(); });
  $('end').addEventListener('change', function () { S.end = this.value && S.ov && this.value === S.ov.range.today ? '' : this.value; loadAgg(); });
  $('today').addEventListener('click', function () { S.end = ''; syncRange(); loadAgg(); });

  function rangeQ() { return 'days=' + S.days + (S.end ? '&end=' + S.end : ''); }

  // ------------------------------------------------------------------ overview: tiles, network chart, device table
  function loadAgg() {
    url();
    S.dom = null;
    return LC.api('api/dns/overview?' + rangeQ() + '&silent=' + ($('silent').checked ? 1 : 0)).then(function (j) {
      j.byMac = {};
      j.devices.forEach(function (d) {
        j.byMac[d.mac] = d; d.bpct = d.q ? d.blocked / d.q : 0; d.lastSort = d.last || '';
        var ans = (d.cache || 0) + (d.upstream || 0);
        d.cpct = ans ? d.cache / ans : -1;  // -1: nothing answered in range, or only days before cache counting began
      });
      S.ov = j;
      LC.banner('');
      syncRange();
      fillDeviceSelects();
      renderTiles(); renderNet(); renderDevices(); renderHeat();
      if (S.tab === 'domains' || S.tab === 'blocked' || S.tab === 'new') loadDomains();
      if (S.tab === 'blocked') renderBlockedDevices();
    }, function (e) { LC.banner('Could not load DNS data: ' + e.message); });
  }

  function renderTiles() {
    var t = S.ov.totals, r = S.ov.range, na = 0;
    Object.keys(t.na).forEach(function (k) { if (k !== 'loopback') na += t.na[k]; });
    var thr = S.ov.devices.reduce(function (a, d) { return a + d.threats; }, 0);
    var tile = function (k, v, s, cls) { return '<div class="tile ' + (cls || '') + '"><div class="k">' + k + '</div><div class="v">' + v + '</div><div class="s">' + (s || '') + '</div></div>'; };
    $('tiles').innerHTML =
      tile('Queries', num(t.q), r.days === 1 ? dayLabel(r.end, true) : dayLabel(r.start) + ' – ' + dayLabel(r.end)) +
      tile('Blocked', num(t.blocked), pct(t.blocked, t.q) + ' of queries') +
      tile('From cache', (t.cache + t.upstream) ? pct(t.cache, t.cache + t.upstream) : '–',
        (t.cache + t.upstream) ? num(t.cache) + ' cached · ' + num(t.upstream) + ' fetched' : 'counted since 2 Dec 2026') +
      tile('Devices', num(t.devices), S.ov.devices.filter(function (d) { return d.silent; }).length + ' online with none seen') +
      tile('Domains', num(t.domains), 'distinct registrable names') +
      tile('Threat hits', num(thr), thr ? 'domains on a threat list' : 'none in range', thr ? 'bad' : '') +
      tile('Not attributed', num(na + t.unresolved), (t.unresolved ? num(t.unresolved) + ' unresolved, ' : '') + 'IPv6/bench ' + num(na) +
        '<br><span class="mut">+ ' + short(t.na.loopback || 0) + ' router self-lookups</span>');
    $('rangenote').textContent = 'Lookups kept ' + S.ov.raw_keep_days + ' days, daily totals ' + S.ov.keep_days + ' days';
  }

  function renderNet() {
    var r = S.ov.range, t = S.ov.totals, items;
    $('netunit').textContent = r.days === 1 ? 'hour' : 'day';
    Array.prototype.forEach.call(document.querySelectorAll('.unit'), function (u) { u.textContent = r.days === 1 ? 'hour' : 'day'; });
    if (r.days === 1) {
      var base = new Date(r.end + 'T00:00:00').getTime() / 1000;
      items = t.hours.map(function (q, h) {
        return { a: q - t.hb[h], b: t.hb[h], label: (h < 10 ? '0' : '') + h + 'h',
          tip: dayLabel(r.end) + ' ' + (h < 10 ? '0' : '') + h + ':00<br>' + num(q) + ' queries' + (t.hb[h] ? ', ' + num(t.hb[h]) + ' blocked' : ''),
          click: q ? 'lk-win:|' + (base + h * 3600) + '|' + (base + h * 3600 + 3600) : null };
      });
    } else {
      items = t.daily.map(function (d) {
        return { a: d.q - d.blocked, b: d.blocked, label: dayLabel(d.date), click: 'day:' + d.date,
          tip: dayLabel(d.date, true) + '<br>' + num(d.q) + ' queries, ' + num(d.blocked) + ' blocked<br>' + d.devices + ' devices<br><span class="mut">click: that day</span>' };
      });
    }
    bars($('netchart'), items, { label: 'Queries per ' + (r.days === 1 ? 'hour' : 'day') });
  }

  function devMatch(d, q) {
    return !q || [d.name, d.vendor, d.mac, d.ip, d.type, d.owner].join(' ').toLowerCase().indexOf(q) >= 0;
  }
  function renderDevices() {
    var q = $('devq').value.trim().toLowerCase(), r = S.ov.range;
    var rows = sortBy(S.ov.devices.filter(function (d) { return devMatch(d, q); }), S.devSort[0] === 'last' ? 'lastSort' : S.devSort[0], S.devSort[1]);
    Array.prototype.forEach.call($('devtable').querySelectorAll('th[data-k]'), function (th) {
      th.setAttribute('aria-sort', th.dataset.k === S.devSort[0] ? (S.devSort[1] < 0 ? 'descending' : 'ascending') : 'none');
    });
    $('devrows').innerHTML = rows.map(function (d) {
      var series = r.days === 1 ? d.hours : d.daily, seriesB = r.days === 1 ? d.hb : d.daily_b;
      return '<tr class="rw" data-mac="' + esc(d.mac) + '"><td class="name"><span class="dot ' + (d.online ? 'ok' : '') + '" title="' + (d.online ? 'online' : 'offline') + '"></span> ' +
        esc(d.name) + (d.silent ? '<span class="tag">none seen</span>' : '') +
        '<small>' + esc([d.type, d.vendor && d.vendor !== d.name ? d.vendor : '', d.ip, d.mac].filter(Boolean).join(' · ')) + '</small></td>' +
        '<td class="num">' + num(d.q) + '</td><td class="num">' + (d.blocked ? '<span class="blk">' + num(d.blocked) + '</span><span class="pct">' + pct(d.blocked, d.q) + '</span>' : '<span class="mut">0</span>') + '</td>' +
        '<td class="num"' + (d.cpct >= 0 ? ' title="' + num(d.cache) + ' cached · ' + num(d.upstream) + ' fetched upstream"' : '') + '>' +
          (d.cpct >= 0 ? pct(d.cache, d.cache + d.upstream) : '<span class="mut">–</span>') + '</td>' +
        '<td class="num">' + num(d.domains) + '</td><td class="num">' + (d.threats ? '<span class="thr">' + d.threats + '</span>' : '<span class="mut">0</span>') + '</td>' +
        '<td class="num">' + (d.new || '<span class="mut">0</span>') + '</td><td class="small" title="' + esc(d.last ? dt(d.last) : '') + '">' + ago(d.last) + '</td>' +
        '<td>' + (d.q ? spark(series, seriesB) : '') + '</td></tr>';
    }).join('') || '<tr><td colspan="9" class="none">No devices match.</td></tr>';
    var silent = S.ov.devices.filter(function (d) { return d.silent; }).length;
    $('devfoot').textContent = rows.length + ' devices' + (silent ? ' (' + silent + ' online with no lookups seen: they may use a DNS server of their own, or are still on the old one)' : '') +
      '. Click a row for detail.';
  }
  $('devq').addEventListener('input', renderDevices);
  $('silent').addEventListener('change', loadAgg);
  $('devtable').querySelector('thead').addEventListener('click', function (e) {
    var th = e.target.closest('th[data-k]'); if (!th) return;
    var k = th.dataset.k;
    S.devSort = [k, S.devSort[0] === k ? -S.devSort[1] : (k === 'name' ? 1 : -1)];
    renderDevices();
  });
  $('devrows').addEventListener('click', function (e) {
    var tr = e.target.closest('tr.rw'); if (!tr || e.target.closest('.drawer')) return;
    toggleDrawer(tr, 9, function (box) { deviceDrawer(box, S.ov.byMac[tr.dataset.mac]); });
  });

  function toggleDrawer(tr, cols, fill) {
    var next = tr.nextElementSibling;
    if (next && next.classList.contains('drawer')) { next.remove(); tr.classList.remove('open'); return; }
    var d = document.createElement('tr'); d.className = 'drawer';
    d.innerHTML = '<td colspan="' + cols + '"></td>';
    tr.after(d); tr.classList.add('open');
    fill(d.firstChild);
  }

  function deviceDrawer(box, d) {
    var r = S.ov.range;
    box.innerHTML = '<div class="cardhead"><h2>' + esc(d.name) + '</h2><span class="small mut">' + esc(d.mac) + (d.ip ? ' · ' + esc(d.ip) : '') +
      ' · ' + Object.keys(d.src).map(function (k) { return esc(k) + ' ' + num(d.src[k]); }).join(' · ') + '</span>' +
      '<span class="legend end">hour of day, summed over ' + (r.days === 1 ? 'the day' : r.days + ' days') + '</span></div>' +
      '<div class="chart-wrap" data-c="hod"></div>' +
      '<div class="dgrid" style="margin-top:12px"><div><h4>Top domains</h4><ol class="bars" data-c="top"><li class="mut">Loading…</li></ol></div>' +
      '<div><h4>Blocked</h4><ol class="bars" data-c="blk"></ol></div><div><h4>New to this device</h4><ol class="bars" data-c="new"></ol></div></div>' +
      '<div class="actions"><button class="btn" data-click="lk-dev:' + esc(d.mac) + '">Every lookup from this device</button>' +
      '<button class="btn" data-click="dom-dev:' + esc(d.mac) + '">Its domains</button>' +
      '<a class="btn" href="index.html?q=' + encodeURIComponent(d.mac) + '">Open in Devices</a></div>';
    bars(box.querySelector('[data-c=hod]'), d.hours.map(function (q, h) {
      return { a: q - d.hb[h], b: d.hb[h], label: (h < 10 ? '0' : '') + h + 'h', tip: (h < 10 ? '0' : '') + h + ':00–' + (h < 9 ? '0' : '') + (h + 1) + ':00<br>' + num(q) + ' queries' + (d.hb[h] ? ', ' + num(d.hb[h]) + ' blocked' : '') };
    }), { h: 90, label: 'Queries by hour of day' });
    LC.api('api/dns/domains?' + rangeQ() + '&mac=' + encodeURIComponent(d.mac)).then(function (j) {
      var top = j.domains.slice(0, 15).map(function (x) { return [esc(x.d) + (x.thr ? ' <span class="tag thr">threat</span>' : ''), x.q, x.n_dev > 1 ? 'also used by ' + (x.n_dev - 1) + ' other device(s)' : 'only this device', 'lk-reg:' + x.d]; });
      var blk = j.domains.filter(function (x) { return x.b; }).sort(function (a, b) { return b.b - a.b; }).slice(0, 15)
        .map(function (x) { return [esc(x.d) + (x.thr ? ' <span class="tag thr">threat</span>' : ''), x.b, null, 'lk-reg:' + x.d]; });
      var nw = [];
      j.domains.forEach(function (x) { x.new.forEach(function (n) { if (n[0] === d.mac) nw.push([x, n[1]]); }); });
      nw.sort(function (a, b) { return a[1] < b[1] ? 1 : -1; });
      box.querySelector('[data-c=top]').innerHTML = barList(top);
      box.querySelector('[data-c=blk]').innerHTML = barList(blk, 'am');
      box.querySelector('[data-c=new]').innerHTML = nw.length ? nw.slice(0, 15).map(function (n) {
        return '<li data-click="lk-reg:' + esc(n[0].d) + '" style="cursor:pointer"><span class="n">' + esc(n[0].d) + '</span><span class="c">' + esc(dt(n[1])) + '</span></li>';
      }).join('') : '<li class="mut" style="padding:4px">None.</li>';
      // Domain clicks from a device drawer should stay on this device
      Array.prototype.forEach.call(box.querySelectorAll('[data-click^="lk-reg:"]'), function (li) {
        li.setAttribute('data-click', 'lk-devreg:' + d.mac + '|' + li.getAttribute('data-click').slice(7));
      });
    }, function (e) { box.querySelector('[data-c=top]').innerHTML = '<li class="mut">' + esc(e.message) + '</li>'; });
  }
  document.addEventListener('click', function (e) {
    var t = e.target.closest && e.target.closest('[data-click^="lk-devreg:"]');
    if (!t) return;
    var p = t.getAttribute('data-click').slice(10).split('|');
    goLookups({ mac: p[0], reg: p[1] });
  });

  // ------------------------------------------------------------------ device selects
  function fillDeviceSelects() {
    var opts = S.ov.devices.filter(function (d) { return d.q; }).slice().sort(function (a, b) { return a.name.localeCompare(b.name); })
      .map(function (d) { return '<option value="' + esc(d.mac) + '">' + esc(d.name) + ' (' + short(d.q) + ')</option>'; }).join('');
    ['domdev', 'ldev', 'newdev'].forEach(function (id) {
      var el = $(id), v = el.value || (initMac && id !== 'newdev' ? initMac : '');
      el.innerHTML = '<option value="">All devices</option>' + opts;
      if (v && !el.querySelector('option[value="' + v + '"]')) el.insertAdjacentHTML('beforeend', '<option value="' + esc(v) + '">' + esc(nameOf(v)) + '</option>');
      el.value = v;
    });
    initMac = '';
  }

  // ------------------------------------------------------------------ domains
  function loadDomains(force) {
    var mac = $('domdev').value, key = rangeQ() + '|' + mac;
    if (!S.ov) return;
    if (!force && S.dom && S.domKey === key) { renderDomains(); renderBlocked(); renderNew(); return; }
    $('domrows').innerHTML = '<tr><td colspan="8" class="none">Loading…</td></tr>';
    return LC.api('api/dns/domains?' + rangeQ() + (mac ? '&mac=' + encodeURIComponent(mac) : '')).then(function (j) {
      S.dom = j; S.domKey = key;
      renderDomains(); renderBlocked(); renderNew();
    }, function (e) { LC.banner('Could not load domains: ' + e.message); });
  }
  function renderDomains() {
    if (!S.dom) return;
    var q = $('domq').value.trim().toLowerCase(), k = S.domKind;
    var rows = S.dom.domains.filter(function (x) {
      if (q && x.d.indexOf(q) < 0) return false;
      if (k === 'blocked') return x.b > 0;
      if (k === 'threat') return x.thr > 0;
      if (k === 'new') return x.new.length > 0;
      if (k === 'one') return x.n_dev === 1;
      return true;
    });
    sortBy(rows, S.domSort[0], S.domSort[1]);
    Array.prototype.forEach.call($('domtable').querySelectorAll('th[data-k]'), function (th) {
      th.setAttribute('aria-sort', th.dataset.k === S.domSort[0] ? (S.domSort[1] < 0 ? 'descending' : 'ascending') : 'none');
    });
    var shown = rows.slice(0, 1000);
    $('domrows').innerHTML = shown.map(function (x) {
      return '<tr class="rw" data-d="' + esc(x.d) + '"><td class="dom">' + esc(x.d) +
        (x.thr ? '<span class="tag thr">threat</span>' : '') + (x.new.length ? '<span class="tag new">new</span>' : '') + '</td>' +
        '<td class="num">' + num(x.q) + '</td><td class="num">' + x.n_dev + '</td>' +
        '<td class="small name">' + x.devs.slice(0, 3).map(function (d) { return esc(d[2]); }).join(', ') + (x.n_dev > 3 ? ' +' + (x.n_dev - 3) : '') + '</td>' +
        '<td class="num">' + (x.b ? '<span class="blk">' + num(x.b) + '</span>' : '<span class="mut">0</span>') + '</td>' +
        '<td class="num">' + x.n_days + '</td><td class="small">' + dayLabel(x.first) + '</td><td class="small">' + dayLabel(x.last) + '</td></tr>';
    }).join('') || '<tr><td colspan="8" class="none">No domains match.</td></tr>';
    $('domfoot').textContent = rows.length + ' of ' + S.dom.count + ' domains' + (rows.length > shown.length ? ' (first 1000 shown; filter to narrow)' : '') +
      ' · grouped by registrable name (www.example.co.uk → example.co.uk). Click a row for subdomains and devices.';
  }
  $('domq').addEventListener('input', renderDomains);
  $('domdev').addEventListener('change', function () { url(); loadDomains(true); });
  $('domkind').addEventListener('click', function (e) { var b = e.target.closest('button'); if (!b) return; S.domKind = b.dataset.k; setPressed(this, b); renderDomains(); });
  $('domtable').querySelector('thead').addEventListener('click', function (e) {
    var th = e.target.closest('th[data-k]'); if (!th) return;
    var k = th.dataset.k;
    S.domSort = [k, S.domSort[0] === k ? -S.domSort[1] : (k === 'd' ? 1 : -1)];
    renderDomains();
  });
  $('domrows').addEventListener('click', function (e) {
    var tr = e.target.closest('tr.rw'); if (!tr) return;
    var x = S.dom.domains.find(function (r) { return r.d === tr.dataset.d; });
    toggleDrawer(tr, 8, function (box) { domainDrawer(box, x); });
  });

  function domainDrawer(box, x) {
    box.innerHTML = '<div class="cardhead"><h2 class="mono">' + esc(x.d) + '</h2><span class="small mut">' + num(x.q) + ' queries from ' + x.n_dev + ' device(s) on ' + x.n_days + ' day(s)</span></div>' +
      '<div class="dgrid"><div><h4>Devices</h4><ol class="bars" data-c="dev"></ol></div>' +
      '<div><h4>Names looked up</h4><ol class="bars" data-c="sub"><li class="mut">Loading…</li></ol></div>' +
      '<div><h4>Record types · servers · lists</h4><div data-c="meta" class="small"></div>' +
      (x.new.length ? '<h4 style="margin-top:12px">New for</h4><ol class="bars">' + x.new.map(function (n) {
        return '<li><span class="n">' + esc(n[2]) + '</span><span class="c">' + esc(dt(n[1])) + '</span></li>'; }).join('') + '</ol>' : '') + '</div></div>' +
      '<div class="actions"><button class="btn" data-click="lk-reg:' + esc(x.d) + '">Every lookup of ' + esc(x.d) + '</button></div>';
    LC.api('api/dns/domain?' + rangeQ() + '&name=' + encodeURIComponent(x.d)).then(function (j) {
      box.querySelector('[data-c=dev]').innerHTML = barList(j.devices.map(function (d) {
        return [esc(d.name), d.q, d.mac, 'lk-devreg:' + d.mac + '|' + x.d];
      }));
      box.querySelector('[data-c=sub]').innerHTML = j.raw.lookups ? barList(j.raw.subdomains.slice(0, 20).map(function (s) {
        return [regHtml(s[0], x.d) + (s[2] ? ' <span class="tag blk">' + s[2] + ' blocked</span>' : ''), s[1]];
      })) : '<li class="mut" style="padding:4px">No individual lookups kept for this range (kept ' + S.ov.raw_keep_days + ' days).</li>';
      var kv = function (o) { return Object.keys(o).map(function (k) { return esc(k) + ' <b class="mono">' + num(o[k]) + '</b>'; }).join(' · ') || '–'; };
      box.querySelector('[data-c=meta]').innerHTML = '<p>Types: ' + kv(j.raw.types) + '</p><p>Servers: ' + kv(j.raw.sources) + '</p>' +
        '<p>Blocked by list: ' + kv(j.raw.blocked_by_list) + '</p><p class="mut">From ' + num(j.raw.lookups) + ' lookups over the last ' + j.raw.days + ' day(s) of kept detail.</p>';
    }, function (e) { box.querySelector('[data-c=sub]').innerHTML = '<li class="mut">' + esc(e.message) + '</li>'; });
  }

  // ------------------------------------------------------------------ timeline heatmap
  function renderHeat() {
    if (!S.ov || S.tab !== 'timeline') return;
    var r = S.ov.range, hod = S.heatMode === 'hod' || r.days === 1, q = $('heatq').value.trim().toLowerCase();
    var devs = S.ov.devices.filter(function (d) { return d.q && devMatch(d, q); }).slice(0, Number($('heatn').value));
    var cols, get, getB, colTip, colClick;
    if (hod) {
      var single = r.days === 1, base = new Date(r.end + 'T00:00:00').getTime() / 1000;
      cols = Array.apply(null, Array(24)).map(function (_, h) { return (h < 10 ? '0' : '') + h; });
      get = function (d, i) { return d.hours[i]; }; getB = function (d, i) { return d.hb[i]; };
      colTip = function (i) { return (single ? dayLabel(r.end) + ' ' : 'every day, ') + cols[i] + ':00–' + (i < 9 ? '0' : '') + (i + 1) + ':00'; };
      colClick = single && withinRaw(base) ? function (d, i) { return 'lk-win:' + d.mac + '|' + (base + i * 3600) + '|' + (base + i * 3600 + 3600); } : null;
    } else {
      cols = r.dates.map(function (x) { return dayLabel(x).replace(/ /, ' '); });
      get = function (d, i) { return d.daily[i]; }; getB = function (d, i) { return d.daily_b[i]; };
      colTip = function (i) { return dayLabel(r.dates[i], true); };
      colClick = function (d, i) {
        var b = new Date(r.dates[i] + 'T00:00:00').getTime() / 1000;
        return withinRaw(b + 86400) ? 'lk-win:' + d.mac + '|' + b + '|' + (b + 86400) : null;
      };
    }
    var hi = 1;
    devs.forEach(function (d) { cols.forEach(function (_, i) { hi = Math.max(hi, get(d, i)); }); });
    var every = cols.length > 31 ? 7 : cols.length > 14 ? 2 : 1;
    var h = '<table><thead><tr><th></th>' + cols.map(function (c, i) { return '<th>' + (i % every ? '' : esc(hod ? c : c)) + '</th>'; }).join('') + '<th></th></tr></thead><tbody>';
    devs.forEach(function (d) {
      var tot = 0;
      h += '<tr><th class="rl" scope="row" title="' + esc(d.name + ' · ' + d.mac) + '">' + esc(d.name) + '</th>';
      cols.forEach(function (_, i) {
        var v = get(d, i), b = getB(d, i), c = v && colClick ? colClick(d, i) : null;
        tot += v;
        h += '<td class="' + (!v ? 'z' : b ? 'b' : '') + '" style="' + heatColor(v, hi) + '"' + (c ? ' data-click="' + esc(c) + '"' : '') +
          ' data-tip="' + esc('<b>' + esc(d.name) + '</b><br>' + colTip(i) + '<br>' + num(v) + ' queries' + (b ? ', ' + num(b) + ' blocked' : '') + (c ? '<br><span class=mut>click: these lookups</span>' : '')) + '"></td>';
      });
      h += '<td class="tot">' + short(tot) + '</td></tr>';
    });
    $('heat').innerHTML = devs.length ? h + '</tbody></table>' : '<p class="none">No DNS activity in this range.</p>';
    $('heatfoot').textContent = (hod ? (r.days === 1 ? 'Hours of ' + dayLabel(r.end, true) : 'Hour of day, summed over ' + r.days + ' days') : 'Days, ' + dayLabel(r.start) + ' – ' + dayLabel(r.end)) +
      '. Shade = queries (log scale); amber underline = some blocked. ' + (colClick ? 'Click a cell to open those lookups.' : '');
    $('heatmode').querySelector('[data-m=hod]').disabled = r.days === 1;
  }
  function withinRaw(t) { return t > Date.now() / 1000 - S.ov.raw_keep_days * 86400; }
  $('heatmode').addEventListener('click', function (e) { var b = e.target.closest('button'); if (!b || b.disabled) return; S.heatMode = b.dataset.m; setPressed(this, b); renderHeat(); });
  $('heatn').addEventListener('change', renderHeat);
  $('heatq').addEventListener('input', renderHeat);

  // ------------------------------------------------------------------ lookups
  function goLookups(o) {
    $('ldev').value = o.mac || '';
    if (o.mac && !$('ldev').value) { $('ldev').insertAdjacentHTML('beforeend', '<option value="' + esc(o.mac) + '">' + esc(nameOf(o.mac)) + '</option>'); $('ldev').value = o.mac; }
    S.lreg = o.reg || '';
    $('lq').value = '';
    if (o.from) {
      S.lrange = 'custom'; setPressed($('lrange'), $('lrange').querySelector('[data-s=custom]'));
      $('lcustom').hidden = false; $('lfrom').value = localInput(o.from); $('lto').value = localInput(o.to);
    }
    S.lgroup = ''; setPressed($('lgroup'), $('lgroup').querySelector('[data-g=""]'));
    switchTab('lookups');
  }
  function localInput(t) {
    var d = new Date(t * 1000), p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function lookupQuery() {
    var now = Date.now() / 1000, since, until;
    if (S.lrange === 'custom') {
      since = $('lfrom').value ? new Date($('lfrom').value).getTime() / 1000 : now - 86400;
      until = $('lto').value ? new Date($('lto').value).getTime() / 1000 : now;
    } else { since = now - S.lrange; until = null; }
    var p = ['since=' + Math.floor(since), 'limit=' + $('llimit').value];
    if (until) p.push('until=' + Math.ceil(until));
    if ($('ldev').value) p.push('mac=' + encodeURIComponent($('ldev').value));
    if ($('lq').value.trim()) p.push('q=' + encodeURIComponent($('lq').value.trim()));
    if (S.lstatus) p.push('status=' + S.lstatus);
    if ($('lsrc').value) p.push('src=' + encodeURIComponent($('lsrc').value));
    if ($('lna').checked) p.push('na=1');
    if (S.lreg) p.push('reg=' + encodeURIComponent(S.lreg));
    return p.join('&');
  }
  var lseq = 0;
  function loadLookups() {
    url();
    $('lreg').hidden = !S.lreg;
    $('lreg').innerHTML = S.lreg ? 'domain: ' + esc(S.lreg) + ' <button class="linkish" id="lregx" aria-label="Clear domain filter">✕</button>' : '';
    var my = ++lseq;
    $('lfoot').textContent = 'Loading…';
    return LC.api('api/dns/lookups?' + lookupQuery()).then(function (j) {
      if (my !== lseq) return;
      S.last = j; LC.banner(''); renderLookups();
    }, function (e) { if (my === lseq) { $('lfoot').textContent = ''; LC.banner('Could not load lookups: ' + e.message); } });
  }
  function rowName(mac, r) { return mac ? esc(S.last.names[mac] || nameOf(mac)) : '<span class="mut">' + esc(r && r.na ? r.na : 'unattributed') + '</span>'; }
  function renderLookups() {
    var j = S.last, f = j.facets, g = S.lgroup;
    $('lfacets').innerHTML = '<span><b>' + num(j.matched) + '</b> lookups</span><span><b>' + num(f.status.allowed) + '</b> allowed</span>' +
      '<span><b class="blk">' + num(f.status.blocked) + '</b> blocked</span>' + (f.status.threat ? '<span><b class="thr">' + num(f.status.threat) + '</b> threat</span>' : '') +
      '<span><b>' + num(f.n_devices) + '</b> devices</span><span><b>' + num(f.n_domains) + '</b> domains</span>';
    // one bar per hour (per day past 4 days) across the whole window, empty ones included, so the axis is to scale
    var span = (j.until - j.since) / 3600, step = span > 96 ? 24 : 1, items = [], m = {};
    var key = function (t) { return step === 24 ? new Date(t * 1000).toDateString() : Math.floor(t / 3600) * 3600; };
    for (var t = Math.floor(j.since / 3600) * 3600; t <= j.until; t += 3600) {
      var k = key(t);
      if (!m[k]) { m[k] = { t: step === 24 ? new Date(new Date(t * 1000).toDateString()).getTime() / 1000 : t, a: 0, b: 0 }; items.push(m[k]); }
    }
    f.hours.forEach(function (h) { var o = m[key(h[0])]; if (o) { o.a += h[1] - h[2]; o.b += h[2]; } });
    bars($('lchart'), items.map(function (it) {
      var d = new Date(it.t * 1000);
      var lab = step === 24 ? d.toLocaleDateString([], { month: 'short', day: 'numeric' }) : d.toLocaleTimeString([], { hour: '2-digit' });
      return { a: it.a, b: it.b, label: lab, tip: (step === 24 ? d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' }) : dt(it.t)) +
        '<br>' + num(it.a + it.b) + ' lookups' + (it.b ? ', ' + num(it.b) + ' blocked' : '') };
    }), { h: 90, label: 'Lookups over time' });

    var head, body;
    if (!g) {
      head = '<tr><th>Time</th><th>Device</th><th>Name</th><th>Type</th><th>Server</th><th>Result</th></tr>';
      var last = '';
      body = j.rows.map(function (r) {
        var d = new Date(r.ts * 1000), day = d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' }), pre = '';
        if (day !== last) { pre = '<tr class="day"><td colspan="6">' + esc(day) + '</td></tr>'; last = day; }
        var reg = registrable(r.q);
        return pre + '<tr><td class="when" title="' + esc(r.t) + '">' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) + '</td>' +
          '<td class="name">' + (r.mac ? '<button class="linkish" data-click="lk-dev:' + esc(r.mac) + '">' + rowName(r.mac) + '</button>' : rowName(null, r)) + '<small>' + esc(r.ip) + '</small></td>' +
          '<td class="dom"><button class="linkish" style="color:inherit" data-click="lk-reg:' + esc(reg) + '" title="Only ' + esc(reg) + '">' + regHtml(r.q, reg) + '</button></td>' +
          '<td class="small mono">' + esc(r.type) + '</td><td class="small">' + esc(r.src) + '</td>' +
          '<td class="small">' + (r.threat ? '<span class="tag thr">threat</span>' : r.blocked ? '<span class="tag blk">blocked</span>' : '<span class="mut">allowed</span>') +
          (r.blocked && r.lists.length ? ' <span class="mut">list ' + esc(r.lists.join(',')) + '</span>' : '') + '</td></tr>';
      }).join('');
    } else if (g === 'domain' || g === 'device') {
      var list = g === 'domain' ? f.domains : f.devices, hi = list.length ? list[0][1] : 1;
      head = '<tr><th>' + (g === 'domain' ? 'Domain' : 'Device') + '</th><th class="num">Lookups</th><th class="num">Share</th><th style="width:40%"></th></tr>';
      body = list.map(function (x) {
        var isMac = g === 'device' && /^[0-9a-f:]{17}$/.test(x[0]);
        var click = g === 'domain' ? 'lk-reg:' + x[0] : isMac ? 'lk-dev:' + x[0] : '';
        return '<tr class="rw"' + (click ? ' data-click="' + esc(click) + '"' : '') + '><td class="' + (g === 'domain' ? 'dom' : 'name') + '">' +
          (g === 'domain' ? esc(x[0]) : isMac ? esc(j.names[x[0]] || nameOf(x[0])) + '<small>' + esc(x[0]) + '</small>' : '<span class="mut">' + esc(x[0]) + '</span>') +
          '</td><td class="num">' + num(x[1]) + '</td><td class="num">' + pct(x[1], j.matched) + '</td><td><div class="meter" style="margin:0"><div style="width:' + (x[1] / hi * 100).toFixed(1) + '%"></div></div></td></tr>';
      }).join('');
    } else {
      var by = {};
      j.rows.forEach(function (r) { var o = by[r.q] || (by[r.q] = { q: r.q, n: 0, b: 0, devs: {}, last: r.ts }); o.n++; if (r.blocked) o.b++; o.devs[r.mac || '-'] = 1; });
      var arr = Object.keys(by).map(function (k) { return by[k]; }).sort(function (a, b) { return b.n - a.n; });
      head = '<tr><th>Name</th><th class="num">Lookups</th><th class="num">Blocked</th><th class="num">Devices</th><th>Last</th></tr>';
      body = arr.map(function (o) {
        return '<tr class="rw" data-click="lk-reg:' + esc(registrable(o.q)) + '"><td class="dom">' + regHtml(o.q, registrable(o.q)) + '</td><td class="num">' + num(o.n) + '</td><td class="num">' +
          (o.b ? '<span class="blk">' + o.b + '</span>' : '<span class="mut">0</span>') + '</td><td class="num">' + Object.keys(o.devs).length + '</td><td class="when">' + esc(dt(o.last)) + '</td></tr>';
      }).join('');
    }
    $('lhead').innerHTML = head;
    $('lrows').innerHTML = body || '<tr><td colspan="6" class="none">No lookups match.</td></tr>';
    $('lfoot').textContent = (g === 'domain' || g === 'device' ? 'Counts cover all ' + num(j.matched) + ' matching lookups.'
      : 'Showing the newest ' + num(j.returned) + ' of ' + num(j.matched) + ' matching lookups' + (g === 'name' ? ', grouped by full name' : '') + '.') +
      ' Individual lookups are kept ' + j.raw_keep_days + ' days. Lookups the router makes for itself (client-name reverse lookups) are not kept.';
  }
  $('lrange').addEventListener('click', function (e) {
    var b = e.target.closest('button'); if (!b) return;
    setPressed(this, b);
    if (b.dataset.s === 'custom') {
      S.lrange = 'custom'; $('lcustom').hidden = false;
      if (!$('lfrom').value) { $('lfrom').value = localInput(Date.now() / 1000 - 86400); $('lto').value = localInput(Date.now() / 1000); }
    } else { S.lrange = Number(b.dataset.s); $('lcustom').hidden = true; }
    loadLookups();
  });
  $('lstatus').addEventListener('click', function (e) { var b = e.target.closest('button'); if (!b) return; S.lstatus = b.dataset.v; setPressed(this, b); loadLookups(); });
  $('lgroup').addEventListener('click', function (e) { var b = e.target.closest('button'); if (!b) return; S.lgroup = b.dataset.g; setPressed(this, b); if (S.last) renderLookups(); });
  ['ldev', 'lsrc', 'lna', 'llimit', 'lfrom', 'lto'].forEach(function (id) { $(id).addEventListener('change', loadLookups); });
  var lqt; $('lq').addEventListener('input', function () { clearTimeout(lqt); lqt = setTimeout(loadLookups, 350); });
  $('lreg').addEventListener('click', function (e) { if (e.target.id === 'lregx') { S.lreg = ''; loadLookups(); } });
  $('lcsv').addEventListener('click', function () {
    if (!S.last) return;
    var q = function (v) { v = v == null ? '' : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    var lines = ['time,mac,device,client_ip,name,type,server,result,lists'].concat(S.last.rows.map(function (r) {
      return [r.t, r.mac || '', r.mac ? (S.last.names[r.mac] || '') : (r.na || ''), r.ip, r.q, r.type, r.src,
        r.threat ? 'threat' : r.blocked ? 'blocked' : 'allowed', r.lists.join(' ')].map(q).join(',');
    }));
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([lines.join('\n') + '\n'], { type: 'text/csv' }));
    a.download = 'dns-lookups-' + new Date().toISOString().slice(0, 16).replace(/[:T]/g, '') + '.csv';
    document.body.appendChild(a); a.click(); a.remove();
  });

  // ------------------------------------------------------------------ blocked & threats
  function loadThreats() {
    var now = Date.now() / 1000;
    LC.api('api/dns/lookups?status=threat&limit=500&since=' + Math.floor(now - 14 * 86400)).then(function (j) {
      S.thr = j;
      $('thrnote').textContent = num(j.matched) + ' in the last ' + j.raw_keep_days + ' days (individual lookups kept that long)';
      $('thrrows').innerHTML = j.rows.map(function (r) {
        return '<tr><td class="when">' + esc(dt(r.ts)) + '</td><td class="name">' + (r.mac ? '<button class="linkish" data-click="lk-dev:' + esc(r.mac) + '">' + esc(j.names[r.mac] || nameOf(r.mac)) + '</button>' : esc(r.ip)) +
          '</td><td class="dom thr">' + esc(r.q) + '</td><td class="small">' + esc(r.src) + '</td><td class="small mono">' + esc(r.lists.join(',')) + '</td></tr>';
      }).join('') || '<tr><td colspan="5" class="none">No threat-list hits. A hit means a device tried a domain on a known-malicious list (the lookup was blocked).</td></tr>';
    }, function (e) { $('thrrows').innerHTML = '<tr><td colspan="5" class="none">' + esc(e.message) + '</td></tr>'; });
    renderBlockedDevices();
  }
  function renderBlocked() {
    if (!S.dom) return;
    var rows = S.dom.domains.filter(function (x) { return x.b; }).sort(function (a, b) { return b.b - a.b; }).slice(0, 30);
    $('blkdom').innerHTML = barList(rows.map(function (x) {
      return [esc(x.d) + (x.thr ? ' <span class="tag thr">threat</span>' : ''), x.b, x.n_dev + ' device(s): ' + esc(x.devs.slice(0, 5).map(function (d) { return d[2]; }).join(', ')), 'lk-reg:' + x.d];
    }), 'am');
  }
  function renderBlockedDevices() {
    if (!S.ov) return;
    var rows = S.ov.devices.filter(function (d) { return d.blocked; }).sort(function (a, b) { return b.blocked - a.blocked; }).slice(0, 30);
    $('blkdev').innerHTML = barList(rows.map(function (d) {
      return [esc(d.name), d.blocked, pct(d.blocked, d.q) + ' of its ' + num(d.q) + ' queries', 'lk-dev:' + d.mac];
    }), 'am');
  }

  // ------------------------------------------------------------------ new domains
  function renderNew() {
    if (!S.dom) return;
    var mac = $('newdev').value, q = $('newq').value.trim().toLowerCase(), items = [];
    S.dom.domains.forEach(function (x) {
      if (q && x.d.indexOf(q) < 0) return;
      x.new.forEach(function (n) { if (!mac || n[0] === mac) items.push({ d: x, mac: n[0], at: n[1], name: n[2] }); });
    });
    items.sort(function (a, b) { return a.at < b.at ? 1 : -1; });
    var last = '';
    $('newrows').innerHTML = items.slice(0, 1000).map(function (it) {
      var d = new Date(it.at), day = d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' }), pre = '';
      if (day !== last) { pre = '<tr class="day"><td colspan="5">' + esc(day) + '</td></tr>'; last = day; }
      return pre + '<tr><td class="when">' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + '</td>' +
        '<td class="name"><button class="linkish" data-click="lk-dev:' + esc(it.mac) + '">' + esc(it.name) + '</button></td>' +
        '<td class="dom"><button class="linkish" style="color:inherit" data-click="lk-devreg:' + esc(it.mac) + '|' + esc(it.d.d) + '">' + esc(it.d.d) + '</button>' +
        (it.d.thr ? '<span class="tag thr">threat</span>' : '') + '</td><td class="num">' + num(it.d.q) + '</td><td class="num">' + it.d.n_dev + '</td></tr>';
    }).join('') || '<tr><td colspan="5" class="none">No new domains in this range.</td></tr>';
  }
  $('newdev').addEventListener('change', renderNew);
  $('newq').addEventListener('input', renderNew);

  // ------------------------------------------------------------------ blocking on/off (AdGuard protection, all servers)
  var blk = { state: null, at: 0 };
  function mmss(s) { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ':' + (s % 60 < 10 ? '0' : '') + (s % 60); }
  function paintBlk() {
    var st = blk.state; if (!st) return;
    var names = Object.keys(st), el = $('blkstate'), card = $('blockcard');
    var on = names.filter(function (n) { return st[n].enabled === true; });
    var off = names.filter(function (n) { return st[n].enabled === false; });
    var gone = (Date.now() - blk.at) / 1000;
    el.innerHTML = names.map(function (n) {
      var x = st[n];
      if (x.enabled == null) return '<span><span class="dot warn"></span> <b>' + esc(n) + '</b> unreachable</span>';
      var left = x.resumes_in != null ? x.resumes_in - gone : null;
      return '<span><span class="dot ' + (x.enabled ? 'ok' : 'bad') + '"></span> <b>' + esc(n) + '</b> ' +
        (x.enabled ? 'on' : 'OFF' + (left != null ? ', back on in ' + mmss(left) : ' until turned on')) + '</span>';
    }).join('');
    card.classList.toggle('off', off.length > 0 && !on.length);
    card.classList.toggle('mixed', off.length > 0 && on.length > 0);
    Array.prototype.forEach.call($('blkbtns').querySelectorAll('button'), function (b) {
      b.setAttribute('aria-pressed', String(b.dataset.on ? !off.length && on.length > 0 : false));
    });
    // a timed pause just ran out: re-read instead of showing 0:00
    if (names.some(function (n) { return st[n].resumes_in != null && st[n].resumes_in - gone < -2; })) loadBlk();
  }
  function loadBlk() {
    return LC.api('api/dns/protection').then(function (j) { blk.state = j.state; blk.at = Date.now(); paintBlk(); },
      function (e) { $('blkstate').textContent = 'Could not read: ' + e.message; });
  }
  $('blkbtns').addEventListener('click', function (e) {
    var b = e.target.closest('button'); if (!b) return;
    var on = !!b.dataset.on, min = Number(b.dataset.min || 0);
    var btns = this.querySelectorAll('button');
    Array.prototype.forEach.call(btns, function (x) { x.disabled = true; });
    $('blkstate').textContent = on ? 'Turning blocking on…' : 'Turning blocking off…';
    LC.api('api/dns/protection', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: on, minutes: on || !min ? null : min }) })
      .then(function (j) { blk.state = j.state; blk.at = Date.now(); paintBlk(); LC.banner(''); },
        function (e) { LC.banner('Blocking change failed: ' + e.message); loadBlk(); })
      .then(function () { Array.prototype.forEach.call(btns, function (x) { x.disabled = false; }); });
  });
  loadBlk();
  setInterval(function () { if (!document.hidden) loadBlk(); }, 20000);
  setInterval(paintBlk, 1000);

  // ------------------------------------------------------------------ start
  var src = ['erx', 'gw'];
  LC.api('api/dns/status').then(function (j) { src = j.configured || src; })
    .catch(function () {}).then(function () {
      $('lsrc').innerHTML = '<option value="">All servers</option>' + src.map(function (s) { return '<option>' + esc(s) + '</option>'; }).join('');
    });
  var rz; addEventListener('resize', function () { clearTimeout(rz); rz = setTimeout(function () { if (S.ov) renderNet(); if (S.last && S.tab === 'lookups') renderLookups(); }, 200); });
  syncRange();
  loadAgg().then(function () { switchTab(S.tab); });
  setInterval(function () {
    if (document.hidden) return;
    if (S.tab === 'lookups') { if (S.lrange !== 'custom') loadLookups(); }
    else if (!S.end) loadAgg();
  }, 180000);
})();
