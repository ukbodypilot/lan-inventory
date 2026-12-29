/* The Activity page's timeline: every device that moved data on one time axis. Data: api/timeline (watch.timeline).
   Top: total rate (or the picked device against the total). Below: one row per device, brighter = faster.
   Drag = zoom (re-read at a finer step, down to the 5-minute samples), click = list who was busy at that moment,
   click a name = show that device in the top graph. Drawn on canvas: 50 devices x 300 steps is too many SVG nodes. */
(function () {
  'use strict';
  var TL = window.TL = {}, esc = LC.esc;
  var ROW = 20, TOP = 150, AX = 20, SMALL = 1e6;       // px, px, px; bytes under which a device is folded away
  var LO = 2000, HI = 20e6;                            // B/s: the row colours run (log) between these; slower = idle
  var RAMP = [[23, 50, 60], [44, 115, 137], [82, 184, 212], [225, 247, 253]];   // one hue, dark to light: --c-24, --c-5g
  var root, o, el = {}, C = {}, D = null, seq = 0, timer = null;
  var V = { days: 1, from: null, to: null, filter: null, sort: 'data', all: false, focus: null, pin: null, hover: null, drag: null };
  var rows = [], G = {};                               // devices drawn, geometry

  function rate(v) {
    if (v >= 1e6) return (v / 1e6).toFixed(v >= 1e7 ? 0 : 1) + ' MB/s';
    if (v >= 1e3) return Math.round(v / 1e3) + ' kB/s';
    return v > 0 ? '<1 kB/s' : '0';
  }
  function hm(t) { return LC.fmtTime(new Date(t * 1000)); }
  function day(t) { return new Date(t * 1000).toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' }); }
  function span(a, b) { return day(a) + ' ' + hm(a) + ' – ' + (day(a) === day(b) ? '' : day(b) + ' ') + hm(b); }
  function slot(i) { return [D.start + i * D.bucket, Math.min(D.start + (i + 1) * D.bucket, D.until)]; }
  function heat(v) {
    var x = Math.max(0, Math.min(1, Math.log(v / LO) / Math.log(HI / LO))) * (RAMP.length - 1), i = Math.min(Math.floor(x), RAMP.length - 2), f = x - i;
    return 'rgb(' + RAMP[i].map(function (c, k) { return Math.round(c + (RAMP[i + 1][k] - c) * f); }).join(',') + ')';
  }

  // ------------------------------------------------------------------ set-up
  TL.init = function (node, opts) {
    root = node; o = opts; V.days = opts.days;
    root.innerHTML =
      '<div class="tl-head"><h2>Timeline</h2><span class="small mut" data-e="when"></span><div class="end">' +
        '<label class="small">Sort <select data-e="sort"><option value="data">Most data</option><option value="recent">Most recent</option><option value="name">Name</option></select></label>' +
        '<button type="button" class="btn" data-a="back" title="Earlier" aria-label="Earlier">◀</button>' +
        '<button type="button" class="btn" data-a="fwd" title="Later" aria-label="Later">▶</button>' +
        '<button type="button" class="btn" data-a="in">Zoom in</button><button type="button" class="btn" data-a="out">Zoom out</button>' +
        '<button type="button" class="btn" data-a="reset">Whole range</button></div></div>' +
      '<p class="tl-help">Drag across the graph to zoom in. Click a moment to list every device that was busy then. Click a name to see that device in the top graph.</p>' +
      '<div class="tl-box" data-e="box" tabindex="0" role="application" aria-label="Timeline graph. Left and right arrows move through time, plus and minus zoom, Escape clears.">' +
        '<canvas data-e="cv"></canvas><canvas class="ov" data-e="ov"></canvas></div>' +
      '<div class="tl-key"><span>10 kB/s <i class="ramp" data-e="ramp"></i> 10 MB/s and up</span><span><i class="idle"></i>connected, idle</span>' +
        '<span>blank: not connected</span><span data-e="small"></span></div>' +
      '<div class="tl-pin" data-e="pin" aria-live="polite" hidden></div><div class="tl-tip" data-e="tip" hidden></div>';
    Array.prototype.forEach.call(root.querySelectorAll('[data-e]'), function (n) { el[n.getAttribute('data-e')] = n; });
    el.ramp.style.background = 'linear-gradient(90deg,' + [0, .25, .5, .75, 1].map(function (f) { return heat(1e4 * Math.pow(1e3, f)); }).join(',') + ')';
    root.addEventListener('click', onButton);
    el.sort.addEventListener('change', function () { V.sort = el.sort.value; layout(); });
    var b = el.box;
    b.addEventListener('pointerdown', onDown);
    b.addEventListener('pointermove', onMove);
    b.addEventListener('pointerup', onUp);
    b.addEventListener('pointercancel', function () { V.drag = null; hover(null); });
    b.addEventListener('pointerleave', function () { if (!V.drag) hover(null); });
    b.addEventListener('keydown', onKey);
    if (window.ResizeObserver) {
      var w0 = 0;
      new ResizeObserver(function () { if (D && b.clientWidth !== w0) { w0 = b.clientWidth; layout(); } }).observe(b);
    }
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { if (D) layout(); });
  };

  // days: the page's range. Called after every page load, so it is also the refresh; a zoomed view stays put.
  TL.setRange = function (days) {
    if (days !== V.days) { V.days = days; V.from = V.to = V.pin = null; }
    load();
  };
  TL.setFilter = function (macs) { V.filter = macs; if (D) layout(); };

  function load() {
    var s = ++seq;
    root.style.opacity = D ? .6 : 1;
    return LC.api('api/timeline?' + (V.from ? 'from=' + Math.round(V.from) + '&to=' + Math.round(V.to) : 'hours=' + V.days * 24)).then(function (j) {
      if (s !== seq) return;
      D = j;
      D.n = Math.max(1, Math.ceil((j.until - j.start) / j.bucket));
      var same = {};
      j.devices.forEach(function (d) { same[d.name] = (same[d.name] || 0) + 1; });
      j.devices.forEach(function (d) {
        if (same[d.name] > 1) d.name = (d.ip ? LC.shortIp(d.ip) : d.mac.slice(-5)) + ' ' + d.name;   // first, so a cut-off name keeps it
        d.at = new Array(D.n).fill(null);
        d.rows.forEach(function (r) { if (r[0] >= 0 && r[0] < D.n) { d.at[r[0]] = r; if (d.recent == null || busy(r)) d.recent = r[0]; } });
      });
      layout();
    }).catch(function (e) {
      if (s === seq) el.when.textContent = 'Could not load the timeline: ' + e.message;
    }).then(function () { if (s === seq) root.style.opacity = 1; });
  }
  function bps(r) { return r && r[3] ? (r[1] + r[2]) / r[3] : 0; }
  function busy(r) { return bps(r) >= LO; }

  // ------------------------------------------------------------------ drawing
  function css(v) {   // a theme token as a colour canvas understands
    var p = document.createElement('i'); p.style.color = 'var(' + v + ')'; root.appendChild(p);
    var c = getComputedStyle(p).color; p.remove(); return c;
  }
  function fit(cv) {
    var r = window.devicePixelRatio || 1;
    cv.width = Math.round(G.w * r); cv.height = Math.round(G.h * r); cv.style.height = G.h + 'px';
    var g = cv.getContext('2d'); g.setTransform(r, 0, 0, r, 0, 0); return g;
  }
  function clip(g, s, w) {
    if (g.measureText(s).width <= w) return s;
    while (s && g.measureText(s + '…').width > w) s = s.slice(0, -1);
    return s + '…';
  }
  function X(t) { return G.l + (t - D.since) / (D.until - D.since) * G.pw; }

  function layout() {
    var want = V.filter && V.filter.reduce(function (a, m) { a[m] = 1; return a; }, {});
    var list = D.devices.filter(function (d) { return d.down + d.up > 0 && (!want || want[d.mac]); });
    var big = list.filter(function (d) { return V.all || d.down + d.up >= SMALL; });
    rows = big.slice().sort(function (a, b) {
      return V.sort === 'name' ? a.name.localeCompare(b.name) : (V.sort === 'recent' ? b.recent - a.recent : 0) || (b.down + b.up) - (a.down + a.up);
    });
    if (V.focus && !rows.some(function (d) { return d.mac === V.focus; })) V.focus = null;
    var small = list.length - big.length;
    el.small.innerHTML = small ? small + ' more under 1 MB <button type="button" data-a="all">show</button>' :
      V.all ? '<button type="button" data-a="all">hide devices under 1 MB</button>' : '';
    var w = el.box.clientWidth, slim = w < 640;
    G = { w: w, l: slim ? 104 : 190, r: slim ? 8 : 70, slim: slim };
    G.pw = w - G.l - G.r;
    G.y0 = TOP + AX + 6;                               // first device row
    G.h = G.y0 + Math.max(1, rows.length) * ROW + AX;
    ['--fg', '--mut', '--line', '--grid', '--card', '--acc', '--dn'].forEach(function (k) { C[k] = css(k); });
    C.font = getComputedStyle(root).fontFamily; C.mono = getComputedStyle(el.when).getPropertyValue('--font-mono') || 'monospace';
    el.when.textContent = span(D.since, D.until) + ' · ' + rows.length + ' device' + (rows.length === 1 ? '' : 's') + (want ? ' (filtered)' : '') +
      ' · each step ' + (D.bucket >= 3600 ? D.bucket / 3600 + ' h' : D.bucket / 60 + ' min');
    var q = function (a) { return root.querySelector('[data-a=' + a + ']'); };
    q('reset').disabled = q('out').disabled = !V.from;
    q('fwd').disabled = D.until >= D.now - 60; q('back').disabled = D.since <= D.oldest + 60; q('in').disabled = D.until - D.since <= 1800;
    draw(); overlay(); pinned();
  }

  function nice(v) {   // the next round rate above v, for the top graph's scale
    var p = Math.pow(10, Math.floor(Math.log(v) / Math.LN10)), f = v / p;
    return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 4 ? 4 : 10) * p;
  }
  function draw() {
    var g = fit(el.cv), i, j, bot = G.y0 + rows.length * ROW;
    g.textBaseline = 'middle';
    // time grid through both parts, labels under the top graph and at the bottom
    var ticks = LC.timeTicks(D.since, D.until, Math.max(3, Math.floor(G.pw / 62)));
    ticks.forEach(function (k) {
      var x = Math.round(X(k.t)) + .5;
      g.fillStyle = k.day ? C['--mut'] : C['--grid'];
      g.fillRect(x - .5, 0, 1, TOP); g.fillRect(x - .5, G.y0, 1, bot - G.y0);
      g.fillStyle = k.day ? C['--fg'] : C['--mut']; g.font = (k.day ? '600 ' : '') + '12px ' + C.font; g.textAlign = 'center';
      var hw = g.measureText(k.label).width / 2, lx = Math.min(Math.max(x, G.l + hw), G.l + G.pw - hw);
      g.fillText(k.label, lx, TOP + AX / 2 + 1); g.fillText(k.label, lx, bot + AX / 2 + 1);
    });
    // top graph: total of the rows shown; the picked device in colour, on its own scale
    var foc = rows.filter(function (d) { return d.mac === V.focus; })[0], sum = [], hi = 0;
    for (i = 0; i < D.n; i++) {
      sum[i] = 0;
      if (foc) sum[i] = bps(foc.at[i]); else for (j = 0; j < rows.length; j++) sum[i] += bps(rows[j].at[i]);
      if (sum[i] > hi) hi = sum[i];
    }
    G.sum = sum;
    hi = nice(Math.max(hi, 1000));
    var top = 24, H = TOP - top;
    [.25, .5, .75, 1].forEach(function (f) {
      var y = Math.round(TOP - f * H) + .5;
      g.fillStyle = C['--grid']; g.fillRect(G.l, y - .5, G.pw, 1);
      g.fillStyle = C['--mut']; g.font = '11px ' + C.font; g.textAlign = 'right'; g.fillText(rate(hi * f), G.l - 8, y);
    });
    g.fillStyle = C['--line']; g.fillRect(G.l, TOP, G.pw, 1);
    g.fillStyle = C['--fg']; g.font = '600 13px ' + C.font; g.textAlign = 'left';
    g.fillText(clip(g, foc ? foc.name : 'All devices together', G.pw), G.l, 9);
    g.save(); g.beginPath(); g.rect(G.l, 0, G.pw, G.h); g.clip();
    g.fillStyle = C['--dn'];
    for (i = 0; i < D.n; i++) if (sum[i]) {
      var s = slot(i), x0 = X(s[0]), ww = X(s[1]) - x0, bh = Math.max(1, H * sum[i] / hi);
      g.fillRect(x0, TOP - bh, Math.max(ww - (ww > 4 ? 1 : 0), .7), bh);
    }
    // device rows
    rows.forEach(function (d, k) {
      var y = G.y0 + k * ROW;
      for (var i = 0; i < D.n; i++) {
        var r = d.at[i]; if (!r || !r[3]) continue;
        var s = slot(i), x0 = X(s[0]), ww = X(s[1]) - x0, v = bps(r);
        if (v < LO) { g.fillStyle = C['--line']; g.fillRect(x0, y + ROW / 2 - 1, ww + .3, 2); }
        else { g.fillStyle = heat(v); g.fillRect(x0, y + 2, ww + .3, ROW - 4); }
      }
    });
    g.restore();
    rows.forEach(function (d, k) {
      var y = G.y0 + k * ROW + ROW / 2 + 1, on = d.mac === V.focus;
      g.fillStyle = on ? C['--acc'] : C['--fg']; g.font = (on ? '600 ' : '') + '13px ' + C.font; g.textAlign = 'left';
      g.fillText(clip(g, d.name, G.l - 12), 0, y);
      if (!G.slim) { g.fillStyle = C['--mut']; g.font = '12px ' + C.font; g.textAlign = 'right'; g.fillText(o.bytes(d.down + d.up), G.w, y); }
    });
    if (!rows.length) { g.fillStyle = C['--mut']; g.font = '13px ' + C.font; g.textAlign = 'left'; g.fillText('No device moved data here with these filters.', G.l, G.y0 + ROW / 2); }
  }

  function overlay() {   // crosshair, hovered row, pinned moment, the drag's selection
    var g = fit(el.ov), h = V.hover, bot = G.y0 + rows.length * ROW;
    function col(i, c) {
      var s = slot(i), x = Math.max(X(s[0]), G.l), w = Math.max(X(s[1]) - x, 1);
      g.strokeStyle = c; g.lineWidth = 1; g.strokeRect(Math.round(x) - .5, .5, Math.round(w) + 1, bot);
    }
    if (h && h.row != null) { g.fillStyle = 'rgba(255,255,255,.07)'; g.fillRect(0, G.y0 + h.row * ROW, G.w, ROW); }
    if (V.pin != null) { var i = at(V.pin); if (i >= 0 && i < D.n) col(i, C['--acc']); }
    if (V.drag && V.drag.moved) {
      var a = Math.min(V.drag.x0, V.drag.x), b = Math.max(V.drag.x0, V.drag.x);
      g.fillStyle = 'rgba(255,255,255,.14)'; g.fillRect(a, 0, b - a, bot);
      g.fillStyle = C['--fg']; g.fillRect(a, 0, 1, bot); g.fillRect(b, 0, 1, bot);
    } else if (h && h.i != null) col(h.i, C['--mut']);
  }

  // ------------------------------------------------------------------ pointer and keys
  function at(t) { return Math.floor((t - D.start) / D.bucket); }
  function T(x) { return D.since + Math.max(0, Math.min(1, (x - G.l) / G.pw)) * (D.until - D.since); }
  function where(e) {
    var r = el.box.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top, k = Math.floor((y - G.y0) / ROW);
    return { x: x, y: y, row: k >= 0 && k < rows.length ? k : null, i: x >= G.l && x <= G.l + G.pw ? Math.max(0, Math.min(D.n - 1, at(T(x)))) : null };
  }
  function busyAt(i) {
    return rows.filter(function (d) { return busy(d.at[i]); }).sort(function (a, b) { return bps(b.at[i]) - bps(a.at[i]); });
  }
  function onDown(e) {
    if (!D || e.button) return;
    var p = where(e);
    V.drag = { x0: p.x, x: p.x, moved: false, p: p };
    if (p.i != null) try { el.box.setPointerCapture(e.pointerId); } catch (_) { /* pointer already gone */ }
  }
  function onMove(e) {
    if (!D) return;
    var p = where(e), d = V.drag;
    if (d && d.p.i != null) {
      d.x = Math.max(G.l, Math.min(G.l + G.pw, p.x));
      if (Math.abs(d.x - d.x0) > 5) d.moved = true;
      if (d.moved) {
        var a = T(Math.min(d.x0, d.x)), b = T(Math.max(d.x0, d.x));
        el.tip.innerHTML = '<div class="t">Zoom to</div>' + esc(span(a, b)); place(e); overlay(); return;
      }
    }
    el.box.style.cursor = p.i != null ? 'crosshair' : p.row != null ? 'pointer' : 'default';
    hover(p.i != null || p.row != null ? p : null, e);
  }
  function onUp(e) {
    var d = V.drag; V.drag = null;
    if (!D || !d) return;
    if (d.moved) { hover(null); zoom(T(Math.min(d.x0, d.x)), T(Math.max(d.x0, d.x))); return; }
    if (d.p.i != null) { var s = slot(d.p.i); setPin((s[0] + s[1]) / 2); if (e.pointerType === 'touch') hover(null); }
    else if (d.p.row != null) focus(rows[d.p.row].mac);
  }
  function hover(p, e) {
    V.hover = p;
    if (D) overlay();
    if (!p) { el.tip.hidden = true; return; }
    var d = p.row != null ? rows[p.row] : null, line = function (n, v, c) { return '<div class="r ' + (c || '') + '"><span>' + esc(n) + '</span><span>' + v + '</span></div>'; };
    var h = '';
    if (p.i == null) h = line(d.name, '', 'me') + line('In this range', '↓ ' + o.bytes(d.down) + ' ↑ ' + o.bytes(d.up)) + '<div class="t">Click to ' + (V.focus === d.mac ? 'show all devices' : 'show it in the top graph') + '</div>';
    else {
      var s = slot(p.i), r = d && d.at[p.i], top = busyAt(p.i);
      h = '<div class="t">' + esc(span(s[0], s[1])) + '</div>';
      if (d) h += line(d.name, r && r[3] ? (busy(r) ? rate(bps(r)) : 'idle') : 'not connected', 'me') + (r && r[1] + r[2] ? line('Moved', '↓ ' + o.bytes(r[1]) + ' ↑ ' + o.bytes(r[2])) : '');
      else h += line(V.focus ? 'This device' : 'All together', rate(G.sum[p.i]), 'me');
      if (top.length) h += '<div class="sep">Busiest then</div>' + top.slice(0, 5).map(function (x) { return line(x.name, rate(bps(x.at[p.i]))); }).join('') +
        (top.length > 5 ? '<div class="t">and ' + (top.length - 5) + ' more: click to list</div>' : '');
    }
    el.tip.innerHTML = h; place(e);
  }
  function place(e) {
    var t = el.tip; t.hidden = false;
    var r = t.getBoundingClientRect(), x = e.clientX + 16, y = e.clientY + 16;
    if (x + r.width > innerWidth - 8) x = Math.max(8, e.clientX - r.width - 16);
    if (y + r.height > innerHeight - 8) y = Math.max(8, e.clientY - r.height - 16);
    t.style.left = x + 'px'; t.style.top = y + 'px';
  }
  function focus(mac) { V.focus = V.focus === mac ? null : mac; draw(); overlay(); pinned(); }
  function setPin(t) { V.pin = t; overlay(); pinned(); }
  function zoom(a, b) {
    var now = D.now, w = Math.max(1800, b - a), mid = (a + b) / 2;
    w = Math.min(w, now - D.oldest);
    a = Math.max(D.oldest, Math.min(mid - w / 2, now - w));
    V.from = a; V.to = a + w;
    load();
  }
  function onKey(e) {
    if (!D) return;
    var k = e.key, d = k === 'ArrowLeft' ? -1 : k === 'ArrowRight' ? 1 : 0;
    if (d) { var i = V.pin == null ? D.n - 1 : Math.max(0, Math.min(D.n - 1, at(V.pin) + d)), s = slot(i); setPin((s[0] + s[1]) / 2); }
    else if (k === '+' || k === '=') act('in'); else if (k === '-') act('out');
    else if (k === 'Escape') { V.focus = V.pin = null; draw(); overlay(); pinned(); } else return;
    e.preventDefault();
  }
  function onButton(e) {
    var b = e.target.closest('[data-a]'); if (b) return act(b.getAttribute('data-a'));
    b = e.target.closest('[data-dev]'); if (b) return focus(b.getAttribute('data-dev'));
    b = e.target.closest('[data-open]'); if (b) o.open(b.getAttribute('data-open'));
  }
  function act(a) {
    if (!D) return;
    var w = D.until - D.since, mid = V.pin != null && V.pin > D.since && V.pin < D.until ? V.pin : (D.since + D.until) / 2;
    if (a === 'back') zoom(D.since - w / 2, D.until - w / 2);
    else if (a === 'fwd') zoom(D.since + w / 2, D.until + w / 2);
    else if (a === 'in') zoom(mid - w / 4, mid + w / 4);
    else if (a === 'out') { if (2 * w >= V.days * 86400) act('reset'); else zoom(mid - w, mid + w); }
    else if (a === 'reset') { V.from = V.to = null; load(); }
    else if (a === 'all') { V.all = !V.all; layout(); }
    else if (a === 'unpin') setPin(null);
  }

  // ------------------------------------------------------------------ the clicked moment
  function pinned() {
    var i = V.pin == null ? -1 : at(V.pin);
    if (i < 0 || i >= D.n) { el.pin.hidden = true; return; }
    var s = slot(i), list = busyAt(i), tot = list.reduce(function (a, d) { return a + d.at[i][1] + d.at[i][2]; }, 0);
    el.pin.hidden = false;
    el.pin.innerHTML = '<h3>' + esc(span(s[0], s[1])) + ' <span class="mut small">' + list.length + ' busy device' + (list.length === 1 ? '' : 's') + ', ' + o.bytes(tot) +
      '</span><span class="end"><button type="button" class="btn" data-a="unpin">Close</button></span></h3>' +
      (list.length ? '<div class="tw"><table class="mini"><thead><tr><th>Device</th><th class="r">Rate</th><th class="r">Down</th><th class="r">Up</th><th></th></tr></thead><tbody>' +
        list.map(function (d) {
          var r = d.at[i];
          return '<tr><td>' + esc(d.name) + '</td><td class="r">' + rate(bps(r)) + '</td><td class="r">' + o.bytes(r[1]) + '</td><td class="r">' + o.bytes(r[2]) + '</td>' +
            '<td class="r"><button type="button" class="btn" data-dev="' + esc(d.mac) + '">' + (V.focus === d.mac ? 'All devices' : 'Show in graph') + '</button> ' +
            '<button type="button" class="btn" data-open="' + esc(d.mac) + '">Details</button></td></tr>';
        }).join('') + '</tbody></table></div>' : '<p class="mut small">Every device was idle.</p>');
  }
})();
