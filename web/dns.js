/* Per-device DNS section for the Devices page (index.html). Data: api/dns?mac=&days=7 (dns_activity.device).
   Keyed by MAC: a device that changed address mid-day is one continuous record. Standalone, like bandwidth.js. */
(function () {
  'use strict';
  var DNS = window.DNS = {};
  var cache = {}, TTL = 3 * 60 * 1000, DAYS = 7;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function num(n) { return n == null ? '–' : n >= 10000 ? (n / 1000).toFixed(n >= 100000 ? 0 : 1) + 'k' : String(n); }
  function when(iso) {
    var d = new Date(iso);
    return isNaN(d) ? '' : d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  DNS.load = function (mac) {
    mac = mac.toLowerCase();
    var c = cache[mac];
    if (c && (c.data || c.pending) && Date.now() - c.at < TTL) return c.pending || Promise.resolve(c.data);
    var p = fetch('api/dns?days=' + DAYS + '&mac=' + encodeURIComponent(mac), { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }).then(function (j) {
      if (!j.ok) throw new Error(j.error || 'error');
      cache[mac] = { data: j, at: Date.now() };
      return j;
    }, function (e) { delete cache[mac]; throw e; });
    cache[mac] = { pending: p, at: Date.now() };
    return p;
  };

  // 24 hourly bars, blocked share drawn on top in amber
  function hourly(h, hourNow) {
    var hi = Math.max.apply(null, h.map(function (x) { return x[0]; }).concat([1]));
    var W = 24 * 14, H = 54, bw = 10;
    var bars = h.map(function (x, i) {
      var tot = x[0] / hi * (H - 4), blk = x[1] / hi * (H - 4), X = i * 14 + 2;
      var hr = (hourNow - 23 + i + 24) % 24;
      return '<g><title>' + (hr < 10 ? '0' : '') + hr + ':00  ' + x[0] + ' queries' + (x[1] ? ', ' + x[1] + ' blocked' : '') + '</title>' +
        '<rect x="' + X + '" y="0" width="' + bw + '" height="' + H + '" fill="transparent"/>' +
        (x[0] ? '<rect x="' + X + '" y="' + (H - tot).toFixed(1) + '" width="' + bw + '" height="' + tot.toFixed(1) + '" rx="1.5" fill="var(--c-5g)"/>' : '') +
        (x[1] ? '<rect x="' + X + '" y="' + (H - blk).toFixed(1) + '" width="' + bw + '" height="' + blk.toFixed(1) + '" rx="1.5" fill="var(--amber)"/>' : '') + '</g>';
    }).join('');
    var labels = [0, 6, 12, 18, 23].map(function (i) {
      var hr = (hourNow - 23 + i + 24) % 24;
      return '<span style="left:' + (i / 24 * 100).toFixed(1) + '%">' + (i === 23 ? 'now' : (hr < 10 ? '0' : '') + hr + ':00') + '</span>';
    }).join('');
    return '<div class="dns-chart"><div class="bw-max">' + num(hi) + '/h</div><svg width="100%" height="' + H + '" viewBox="0 0 ' + W + ' ' + H +
      '" preserveAspectRatio="none" role="img" aria-label="DNS queries per hour, last 24 hours">' + bars + '</svg><div class="bw-x">' + labels + '</div></div>';
  }

  // Answered lookups split into AdGuard cache hits and fetches from an upstream. Tracked since 2026-12-02, so older days have neither.
  function cacheShare(o) {
    var n = (o.cache || 0) + (o.upstream || 0);
    return n ? Math.round(o.cache / n * 100) : null;
  }

  function list(rows, cls) {
    return rows.length ? '<ol class="dns-list ' + (cls || '') + '">' + rows.join('') + '</ol>' : '<p class="bw-note">None.</p>';
  }

  DNS.html = function (j) {
    var h = j.h24, t = j.total, st = j.status || {};
    var head = '<div class="bw-head"><h3>DNS, last 24 hours</h3><span class="bw-legend"><i style="background:var(--c-5g)"></i>queries ' +
      '<i style="background:var(--amber)"></i>blocked · ' + num(t.q) + ' queries, ' + num(t.blocked) + ' blocked in ' + DAYS + ' days · ' +
      j.unique_domains + ' domains</span></div>';
    var pc = cacheShare(h);
    var kpi = '<div class="dns-kpi"><span><b>' + num(h.q) + '</b> queries</span><span><b>' + num(h.blocked) + '</b> blocked</span>' +
      (pc == null ? '' : '<span title="Answered lookups (not blocked): from AdGuard\'s cache vs fetched from an upstream DNS server">' +
        '<b>' + pc + '%</b> from cache <span class="mut">(' + num(h.cache) + ' cached · ' + num(h.upstream) + ' fetched)</span></span>') +
      (j.threats.length ? '<span class="dns-thr"><b>' + j.threats.length + '</b> threat-list hit' + (j.threats.length > 1 ? 's' : '') + '</span>' : '') +
      '<span class="mut">' + Object.keys(j.sources).map(function (k) { return esc(k) + ' ' + num(j.sources[k]); }).join(' · ') + '</span></div>';
    if (!t.q) {
      return head + '<p class="bw-note">No DNS lookups seen from this device in ' + DAYS + ' days. If it was online, it may use a DNS server ' +
        'of its own (hardcoded) or ask the router directly; neither reaches AdGuard Home.' +
        (st.last_pull ? '' : ' The DNS log has not been pulled yet.') + '</p>';
    }
    var max = j.top.length ? j.top[0][1] : 1;
    var top = j.top.slice(0, 12).map(function (d) {
      return '<li><span class="dns-bar" style="width:' + (d[1] / max * 100).toFixed(1) + '%"></span><span class="dns-name">' + esc(d[0]) + '</span><span class="dns-n">' + num(d[1]) + '</span></li>';
    });
    var blk = j.blocked.slice(0, 12).map(function (d) {
      return '<li><span class="dns-name">' + esc(d[0]) + '</span><span class="dns-n" title="list ' + esc(d[2]) + '">' + num(d[1]) + '</span></li>';
    });
    var thr = j.threats.map(function (x) {
      return '<li><span class="dns-name">' + esc(x.name) + '</span><span class="dns-n">' + x.n + '×</span><span class="dns-when">' +
        esc(when(x.last)) + ' · list ' + esc(x.list) + ' (' + esc(x.src) + ')</span></li>';
    });
    var nw = j.new.slice(0, 12).map(function (x) {
      return '<li><span class="dns-name">' + esc(x.domain) + '</span><span class="dns-when">' + esc(when(x.at)) + '</span></li>';
    });
    var days = j.days.map(function (d) {
      var hi = Math.max.apply(null, j.days.map(function (x) { return x.q; }).concat([1]));
      return '<tr><td>' + esc(new Date(d.date + 'T12:00:00').toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' })) + '</td>' +
        '<td class="bw-bar"><i style="width:' + ((d.q - d.blocked) / hi * 100).toFixed(1) + '%;background:var(--c-5g)"></i><i style="width:' +
        (d.blocked / hi * 100).toFixed(1) + '%;background:var(--amber)"></i></td><td class="bw-num">' + num(d.q) + '</td><td class="bw-sub">' +
        [d.blocked ? num(d.blocked) + ' blocked' : '', cacheShare(d) == null ? '' : cacheShare(d) + '% cache'].filter(Boolean).join(' · ') + '</td></tr>';
    }).join('');
    return head + kpi + hourly(j.hourly, j.hour_now) +
      '<div class="dns-grid">' +
        '<div><h4>Top domains, ' + DAYS + ' days</h4>' + list(top, 'bars') + '</div>' +
        '<div><h4>Blocked</h4>' + list(blk) + '</div>' +
        '<div><h4>Threat-list hits</h4>' + (thr.length ? list(thr, 'thr') : '<p class="bw-note">None. A hit means it tried a domain on a known-malicious list (the lookup was blocked).</p>') +
        '<h4 style="margin-top:12px">First seen</h4>' + (nw.length ? list(nw) : '<p class="bw-note">No domains new to this device (needs ' +
          '2 days of history before anything counts as new).</p>') + '</div>' +
      '</div>' +
      '<h3 class="bw-h3">Per day</h3><div class="bw-wrap"><table class="bw-days"><tbody>' + days + '</tbody></table></div>' +
      '<p class="bw-note">From AdGuard Home query logs, matched to this device by the address it held at the moment of each lookup. ' +
      'Domains are grouped by registrable name. "From cache" counts answered lookups AdGuard served from its cache rather than fetching upstream (tracked since 2 Dec 2026). Lookups sent straight to the router, or to a DNS server of the device\'s own, are not seen. ' +
      '<a href="dns.html?tab=lookups&mac=' + encodeURIComponent(j.mac) + '">Every lookup</a> · <a href="dns.html?tab=domains&mac=' + encodeURIComponent(j.mac) + '">All its domains</a> in the DNS explorer.</p>';
  };

  DNS.fill = function (root) {
    Array.prototype.forEach.call((root || document).querySelectorAll('[data-dns]'), function (el) {
      var mac = el.getAttribute('data-dns'), c = cache[mac.toLowerCase()];
      if (c && c.data) el.innerHTML = DNS.html(c.data);
      else if (!el.innerHTML) el.innerHTML = '<p class="bw-note">Loading DNS…</p>';
      DNS.load(mac).then(function (d) {
        if (el.isConnected) el.innerHTML = DNS.html(d);
      }, function (e) {
        if (el.isConnected) el.innerHTML = '<p class="bw-note">DNS unavailable (' + esc(e.message) + ').</p>';
      });
    });
  };

  var css = document.createElement('style');
  css.textContent =
    '.dns-kpi{display:flex;flex-wrap:wrap;gap:4px 18px;margin:8px 0 2px;font-size:13px}.dns-kpi b{font-family:var(--font-mono);font-size:15px}' +
    '.dns-kpi .mut{color:var(--mut);font-size:12px;align-self:center}.dns-thr{color:var(--red)}' +
    '.dns-chart{position:relative;margin-top:8px;border-bottom:1px solid var(--line)}.dns-chart svg{display:block}' +
    '.dns-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-top:12px}' +
    '@media (max-width:980px){.dns-grid{grid-template-columns:1fr}}' +
    '.dns-grid h4{font-size:12.5px;margin:0 0 6px;color:var(--mut);font-weight:600;text-transform:uppercase;letter-spacing:.04em}' +
    'ol.dns-list{display:block;columns:auto;list-style:none;margin:0;padding:0;font-size:12.5px}' +
    'ol.dns-list li{position:relative;display:flex;width:100%;box-sizing:border-box;gap:8px;align-items:baseline;padding:2px 4px;min-width:0}' +
    '.dns-bar{position:absolute;left:0;top:2px;bottom:2px;background:color-mix(in srgb,var(--c-5g) 22%,var(--card));border-radius:2px;z-index:0}' +
    '.dns-name{position:relative;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:var(--font-mono)}' +
    '.dns-n{position:relative;font-family:var(--font-mono);color:var(--mut)}' +
    '.dns-when{position:relative;color:var(--mut);font-size:11.5px;white-space:nowrap}' +
    'ol.thr .dns-name{color:var(--red)}';
  document.head.appendChild(css);
})();
