(() => {
  'use strict';

  const POLL_MS = 3000;
  let latestStats = null;
  let activeNetID = null;
  let activeDedicatedSetupTab = 'ded-conf';
  let renderedTabSignature = '';
  let autoRefresh = true;
  let pollTimer = null;
  let etaSeconds = 0;
  let refreshCycleMin = 0;
  let cachedCertPEM = '';
  let cachedPubKeyPEM = '';
  let currentKeyTab = 'cert';
  let currentSU3URL = '';
  let toastTimer = null;

  const heatmapCache = new Map();
  const flashTimers = new WeakMap();

  function el(id) {
    return document.getElementById(id);
  }

  function formatNumber(n) {
    return Number(n || 0).toLocaleString();
  }

  function formatUptime(seconds) {
    const total = Math.max(0, Math.floor(seconds || 0));
    if (total < 60) return total + 's';
    const m = Math.floor(total / 60);
    const s = total % 60;
    if (m < 60) return m + 'm ' + s + 's';
    const h = Math.floor(m / 60);
    if (h < 24) return h + 'h ' + (m % 60) + 'm';
    const d = Math.floor(h / 24);
    return d + 'd ' + (h % 24) + 'h';
  }

  function formatETA(sec) {
    if (!sec || sec <= 0) return 'Building';
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
  }

  function isValidTimestamp(iso) {
    if (!iso || typeof iso !== 'string') return false;
    const d = new Date(iso);
    return !Number.isNaN(d.getTime()) && d.getUTCFullYear() > 1970;
  }

  function pickTimestamp(primary, fallback) {
    if (isValidTimestamp(primary)) return primary;
    if (isValidTimestamp(fallback)) return fallback;
    return '';
  }

  function formatHHMM(iso) {
    if (!isValidTimestamp(iso)) return 'Pending';
    const d = new Date(iso);
    return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  }

  function formatHHMMSS(iso) {
    if (!isValidTimestamp(iso)) return 'Pending';
    const d = new Date(iso);
    return (
      String(d.getHours()).padStart(2, '0') +
      ':' +
      String(d.getMinutes()).padStart(2, '0') +
      ':' +
      String(d.getSeconds()).padStart(2, '0')
    );
  }

  function formatBytesKB(bytes) {
    if (!bytes || bytes <= 0) return 'Pending';
    if (bytes < 1024) return bytes + ' B';
    return (bytes / 1024).toFixed(1) + ' KB';
  }

  function formatBandwidth(bytesPerSec, transitEnabled) {
    if (!transitEnabled) return 'Disabled';
    if (!bytesPerSec || bytesPerSec <= 0) return 'Uncapped';
    const mbps = (bytesPerSec * 8) / 1e6;
    const mbs = bytesPerSec / 1e6;
    const mbpsLabel = mbps >= 100 ? mbps.toFixed(0) : mbps.toFixed(1);
    return mbpsLabel + ' Mbps (' + mbs.toFixed(1) + ' MB/s)';
  }

  function formatPercent(covered, total) {
    if (!total || !covered || covered <= 0) return '0%';
    const pct = (covered / total) * 100;
    if (pct > 0 && pct < 1) return '<1%';
    return Math.round(pct) + '%';
  }

  function formatVersionLabel(ver) {
    const raw = (ver || 'dev').trim();
    if (/^\d/.test(raw)) return 'v' + raw;
    return raw;
  }

  function formatDedicatedLabel(name, netID, verbose) {
    const base = (name || 'IVNP Net ' + netID).trim();
    const idToken = String(netID);
    if (base.endsWith(' ' + idToken) || base.includes('(' + idToken + ')') || base.includes('netId ' + idToken)) {
      return base;
    }
    return verbose ? base + ' (netId ' + idToken + ')' : base + ' (' + idToken + ')';
  }

  function safeRelativePath(path, fallback) {
    if (typeof path === 'string' && path.startsWith('/') && !path.startsWith('//')) {
      return path;
    }
    return fallback;
  }

  function signerCertName(signerID) {
    const clean = (signerID || 'reseed')
      .replace(/@/g, '_at_')
      .replace(/[/\\:]/g, '_');
    return clean + '.crt';
  }

  function setLedgerValue(id, mainText, subText) {
    const node = el(id);
    if (!node) return;
    node.textContent = mainText;
    if (subText) {
      const sub = document.createElement('span');
      sub.className = 'ledger-sub';
      sub.textContent = subText;
      node.appendChild(sub);
    }
  }

  function readRequestedNetID() {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('netid');
    if (q && /^\d+$/.test(q)) return Number(q);
    const hash = window.location.hash || '';
    const m = /^#net-(\d+)$/.exec(hash);
    if (m) return Number(m[1]);
    return null;
  }

  function syncURLWithNetID(netID, primaryID) {
    if (!window.history || !window.history.replaceState) return;
    const url = new URL(window.location.href);
    if (netID === primaryID) {
      url.searchParams.delete('netid');
      url.hash = '';
    } else {
      url.searchParams.set('netid', String(netID));
      url.hash = '';
    }
    window.history.replaceState(null, '', url.pathname + url.search);
  }

  function getNetworkList(data) {
    const primaryID = data.network_id || 2;
    const list = [
      {
        id: primaryID,
        kind: 'public',
        label: 'Public I2P',
        published: (data.package && data.package.peer_count) || data.published_peers || 0,
      },
    ];
    const dedicated = Array.isArray(data.dedicated_networks) ? data.dedicated_networks : [];
    for (let i = 0; i < dedicated.length; i++) {
      const d = dedicated[i];
      list.push({
        id: d.network_id,
        kind: 'dedicated',
        label: formatDedicatedLabel(d.name, d.network_id, false),
        published: (d.package && d.package.peer_count) || d.published_peers || 0,
        data: d,
      });
    }
    return list;
  }

  function bindTablistKeyboard(container, selector, onActivate) {
    if (!container || container.dataset.kbBound === '1') return;
    container.dataset.kbBound = '1';
    container.addEventListener('keydown', (e) => {
      const keys = ['ArrowLeft', 'ArrowRight', 'Home', 'End'];
      if (!keys.includes(e.key)) return;
      const tabs = Array.from(container.querySelectorAll(selector));
      const idx = tabs.indexOf(document.activeElement);
      if (idx === -1 || tabs.length === 0) return;
      e.preventDefault();
      let nextIdx = idx;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabs.length - 1;
      onActivate(tabs[nextIdx]);
      tabs[nextIdx].focus();
    });
  }

  function renderNetworkTabs(data) {
    const nav = el('network-tabs');
    if (!nav) return;
    const list = getNetworkList(data);
    if (list.length <= 1) {
      nav.hidden = true;
      renderedTabSignature = '';
      nav.textContent = '';
      return;
    }
    nav.hidden = false;

    const sig = list.map((item) => String(item.id)).join(',');
    if (sig !== renderedTabSignature) {
      renderedTabSignature = sig;
      nav.textContent = '';
      for (let i = 0; i < list.length; i++) {
        const item = list[i];
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'net-tab';
        btn.setAttribute('role', 'tab');
        btn.dataset.netid = String(item.id);

        const labelSpan = document.createElement('span');
        labelSpan.className = 'net-tab-label';
        btn.appendChild(labelSpan);

        const countSpan = document.createElement('span');
        countSpan.className = 'net-tab-count';
        btn.appendChild(countSpan);

        btn.addEventListener('click', () => selectNetwork(item.id));
        nav.appendChild(btn);
      }
      bindTablistKeyboard(nav, '.net-tab', (tabEl) => {
        selectNetwork(Number(tabEl.dataset.netid));
      });
    }

    const buttons = nav.querySelectorAll('.net-tab');
    for (let i = 0; i < list.length && i < buttons.length; i++) {
      const item = list[i];
      const btn = buttons[i];
      const isSelected = item.id === activeNetID;
      btn.classList.toggle('is-active', isSelected);
      btn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
      btn.tabIndex = isSelected ? 0 : -1;
      const labelNode = btn.querySelector('.net-tab-label');
      const countNode = btn.querySelector('.net-tab-count');
      if (labelNode) labelNode.textContent = item.label;
      if (countNode) countNode.textContent = formatNumber(item.published);
    }
  }

  function selectNetwork(netID) {
    if (!latestStats) return;
    const primaryID = latestStats.network_id || 2;
    activeNetID = netID;
    syncURLWithNetID(netID, primaryID);
    heatmapCache.forEach((entry) => {
      if (entry.inspectNode) entry.inspectNode.textContent = '';
      entry.cells.forEach((c) => c.classList.remove('is-selected'));
    });
    renderDashboard(latestStats);
  }

  function initHeatmap(containerId, inspectId) {
    if (heatmapCache.has(containerId)) return heatmapCache.get(containerId);
    const container = el(containerId);
    if (!container) return null;
    container.textContent = '';

    const cells = new Array(256);
    const tooltip = el('tooltip');
    const inspectNode = el(inspectId);

    function showCellInfo(cell, event) {
      if (inspectNode) inspectNode.textContent = cell.dataset.tip;
      if (event && tooltip) {
        tooltip.textContent = cell.dataset.tip;
        tooltip.style.display = 'block';
        moveTooltip(event);
      }
    }

    for (let i = 0; i < 256; i++) {
      const cell = document.createElement('button');
      cell.type = 'button';
      cell.className = 'bucket-cell';
      cell.dataset.level = '0';
      cell.dataset.bucket = '0x' + i.toString(16).padStart(2, '0').toUpperCase();
      cell.dataset.tip = cell.dataset.bucket + ': 0 peers';
      cell.setAttribute('aria-label', cell.dataset.tip);
      cell.tabIndex = -1;

      cell.addEventListener('mouseenter', (e) => showCellInfo(cell, e));
      cell.addEventListener('mousemove', moveTooltip);
      cell.addEventListener('mouseleave', () => {
        if (tooltip) tooltip.style.display = 'none';
      });
      cell.addEventListener('focus', () => showCellInfo(cell, null));
      cell.addEventListener('click', () => {
        container.querySelectorAll('.bucket-cell.is-selected').forEach((n) => n.classList.remove('is-selected'));
        cell.classList.add('is-selected');
        showCellInfo(cell, null);
      });

      container.appendChild(cell);
      cells[i] = cell;
    }

    heatmapCache.set(containerId, { cells, inspectNode });
    return heatmapCache.get(containerId);
  }

  function quantizeHeatLevel(count, maxCount) {
    if (count <= 0 || maxCount <= 0) return '0';
    const ratio = count / maxCount;
    if (ratio <= 0.25) return '1';
    if (ratio <= 0.5) return '2';
    if (ratio <= 0.78) return '3';
    return '4';
  }

  function updateHeatmap(containerId, legendId, inspectId, distribution, ffDistribution, labelPrefix) {
    const entry = initHeatmap(containerId, inspectId);
    if (!entry) return;
    const { cells, inspectNode } = entry;
    const container = el(containerId);

    let maxCount = 0;
    let covered = 0;
    if (distribution) {
      for (let i = 0; i < 256; i++) {
        const c = distribution[i] || 0;
        if (c > 0) covered++;
        if (c > maxCount) maxCount = c;
      }
    }
    const maxEl = el(legendId);
    if (maxEl) maxEl.textContent = 'Max ' + formatNumber(maxCount);
    if (container) {
      container.setAttribute(
        'aria-label',
        labelPrefix + ': ' + covered + ' of 256 buckets covered, peak ' + maxCount
      );
    }

    let firstPopulatedAssigned = false;
    for (let i = 0; i < 256; i++) {
      const cell = cells[i];
      const count = distribution && distribution[i] ? distribution[i] : 0;
      const ff = ffDistribution && ffDistribution[i] ? ffDistribution[i] : 0;

      cell.dataset.level = quantizeHeatLevel(count, maxCount);
      cell.classList.toggle('no-ff', Boolean(ffDistribution && count > 0 && ff === 0));

      const tip =
        cell.dataset.bucket +
        ': ' +
        formatNumber(count) +
        (count === 1 ? ' peer' : ' peers') +
        (ffDistribution ? ' (' + formatNumber(ff) + ' floodfill)' : '');
      cell.dataset.tip = tip;
      cell.setAttribute('aria-label', tip);

      if (count > 0) {
        cell.tabIndex = 0;
        firstPopulatedAssigned = true;
      } else {
        cell.tabIndex = !firstPopulatedAssigned && i === 0 ? 0 : -1;
      }
    }

    if (inspectNode && !inspectNode.textContent) {
      inspectNode.textContent = covered + ' active buckets';
    }
  }

  function moveTooltip(e) {
    const tooltip = el('tooltip');
    if (!tooltip) return;
    const pad = 12;
    const tw = tooltip.offsetWidth || 180;
    const th = tooltip.offsetHeight || 36;
    const x = Math.min(window.innerWidth - tw - pad, e.clientX + 14);
    const y = Math.min(window.innerHeight - th - pad, e.clientY + 14);
    tooltip.style.left = Math.max(pad, x) + 'px';
    tooltip.style.top = Math.max(pad, y) + 'px';
  }

  function updateStackBar(v4Id, dualId, v6Id, v4, dual, v6) {
    const total = Math.max(v4 + dual + v6, 1);
    const setSeg = (id, count) => {
      const node = el(id);
      if (!node) return;
      node.hidden = !count || count <= 0;
      node.style.width = count > 0 ? ((count / total) * 100).toFixed(1) + '%' : '0%';
    };
    setSeg(v4Id, v4);
    setSeg(dualId, dual);
    setSeg(v6Id, v6);
  }

  function updateSetupURLBarVisibility(isDedicated) {
    const bar = el('setup-url-bar');
    if (!bar) return;
    if (!isDedicated) {
      bar.hidden = false;
      return;
    }
    bar.hidden = activeDedicatedSetupTab !== 'ded-cli';
  }

  function renderArchiveConsole(opts) {
    const origin = window.location.origin;
    const archivePath = safeRelativePath(opts.archivePath, '/i2pseeds.su3?netid=' + opts.netID);
    const altPath = opts.altPath ? safeRelativePath(opts.altPath, '') : '';
    currentSU3URL = origin + archivePath;

    el('su3-name').textContent = archivePath.replace(/^\//, '');
    el('su3-netid').textContent = String(opts.netID);
    el('su3-peers').textContent = formatNumber(opts.published);
    el('su3-size').textContent = formatBytesKB(opts.su3Bytes);
    el('su3-etag').textContent = opts.etag || 'Pending';
    el('su3-generated').textContent = formatHHMMSS(opts.generatedAt);

    const altRow = el('row-su3-alt');
    if (altPath) {
      altRow.hidden = false;
      el('su3-alt-path').textContent = altPath;
    } else {
      altRow.hidden = true;
    }

    const dlBtn = el('btn-dl-su3');
    if (!opts.su3Bytes) {
      dlBtn.removeAttribute('href');
      dlBtn.tabIndex = -1;
      dlBtn.classList.add('is-disabled');
      dlBtn.setAttribute('aria-disabled', 'true');
      dlBtn.textContent = 'Archive building...';
    } else {
      dlBtn.href = archivePath;
      dlBtn.removeAttribute('tabindex');
      dlBtn.classList.remove('is-disabled');
      dlBtn.removeAttribute('aria-disabled');
      dlBtn.textContent = 'Download signed archive';
    }

    const urlConsole = el('su3-url-console');
    urlConsole.textContent = currentSU3URL;
    urlConsole.title = currentSU3URL;
    const urlText = el('su3-url-text');
    urlText.textContent = currentSU3URL;
    urlText.title = currentSU3URL;
    document.querySelectorAll('.js-su3-url').forEach((n) => {
      n.textContent = currentSU3URL;
    });
    document.querySelectorAll('.js-su3-alt').forEach((n) => {
      n.textContent = altPath ? origin + altPath : currentSU3URL;
    });
  }

  function renderNextStat() {
    const sub = refreshCycleMin > 0 ? 'Every ' + refreshCycleMin + 'm' : '';
    setLedgerValue('stat-next', formatETA(etaSeconds), sub);
    const etaEl = el('epoch-eta');
    if (etaEl) etaEl.textContent = 'Next rebuild ' + formatETA(etaSeconds);
  }

  function renderSigner(data) {
    if (data.signer_id) {
      el('signer-id-display').textContent = data.signer_id;
      const certName = signerCertName(data.signer_id);
      el('cert-filename').textContent = certName;
      document.querySelectorAll('.js-cert-name').forEach((n) => {
        n.textContent = certName;
      });
      el('btn-dl-cert').setAttribute('download', certName);
    }
    if (data.certificate_pem) cachedCertPEM = data.certificate_pem;
    if (data.public_key_pem) cachedPubKeyPEM = data.public_key_pem;
  }

  function renderFooter(data, activeDed) {
    el('footer-version').textContent = formatVersionLabel(data.version);
    const nets = ['netId ' + (data.network_id || 2)];
    const dedicated = Array.isArray(data.dedicated_networks) ? data.dedicated_networks : [];
    for (let i = 0; i < dedicated.length; i++) {
      nets.push('netId ' + dedicated[i].network_id);
    }
    el('footer-networks').textContent = nets.join(', ');

    const dedLink = el('footer-ded-stats-link');
    if (activeDed) {
      const path = '/stats?netid=' + activeDed.network_id;
      dedLink.href = path;
      dedLink.textContent = path;
      dedLink.hidden = false;
    } else {
      dedLink.hidden = true;
    }
  }

  function setPublicRTTRowsVisible(visible) {
    el('row-rtt-p50').hidden = !visible;
    el('row-rtt-p90').hidden = !visible;
    el('row-rtt-p99').hidden = !visible;
    el('telemetry-left-title').textContent = visible ? 'Reachability and latency' : 'Reachability and health';
  }

  function barWidthPct(val, maxVal) {
    if (!val || val <= 0 || !maxVal || maxVal <= 0) return '0%';
    return Math.max(1.5, Math.min(100, (val / maxVal) * 100)).toFixed(1) + '%';
  }

  function renderPublicView(data) {
    const pkg = data.package || {};
    const netid = data.network_id || 2;
    const published = pkg.peer_count || data.published_peers || 0;
    const indexed = data.total_indexed || 0;
    const reachable = data.reachable_peers || 0;
    const floodfills = data.floodfill_peers || 0;

    el('network-heading').textContent = 'Public I2P reseed pool';
    el('network-summary').textContent =
      'Signed bootstrap archive refreshed on each epoch from the live floodfill crawl on netId ' + netid + '.';
    el('hero-figure').textContent = formatNumber(published);
    el('hero-unit').textContent = published === 1 ? 'peer in current signed archive' : 'peers in current signed archive';

    setLedgerValue('stat-indexed', formatNumber(indexed), 'In peer store');
    setLedgerValue('stat-reachable', formatNumber(reachable), formatPercent(reachable, indexed) + ' verified');
    setLedgerValue('stat-floodfills', formatNumber(floodfills), formatPercent(floodfills, indexed) + ' of store');

    etaSeconds = pkg.next_refresh_eta_seconds || 0;
    refreshCycleMin = Math.round((pkg.refresh_interval_seconds || 0) / 60);
    renderNextStat();

    renderArchiveConsole({
      netID: netid,
      archivePath: '/i2pseeds.su3?netid=' + netid,
      altPath: '',
      published: published,
      su3Bytes: pkg.su3_size_bytes || 0,
      etag: pkg.etag || '',
      generatedAt: pickTimestamp(pkg.last_generated_at, data.last_generated_at),
    });

    el('view-public-posture').hidden = false;
    el('view-dedicated-posture').hidden = true;
    el('setup-public-group').hidden = false;
    el('setup-dedicated-group').hidden = true;
    updateSetupURLBarVisibility(false);
    setPublicRTTRowsVisible(true);

    if (isValidTimestamp(pkg.epoch_started_at)) {
      const start = new Date(pkg.epoch_started_at);
      const end = new Date(start.getTime() + (pkg.refresh_interval_seconds || 600) * 1000);
      el('epoch-window').textContent = 'Epoch ' + formatHHMM(start.toISOString()) + ' to ' + formatHHMM(end.toISOString());
    } else {
      el('epoch-window').textContent = 'Epoch pending';
    }

    const qualified = pkg.qualified_count || 0;
    const diverse = pkg.diverse_pool_count || 0;
    const selected = pkg.peer_count || 0;
    const base = Math.max(qualified, selected, 1);

    el('funnel-qualified').style.width = barWidthPct(qualified, base);
    el('funnel-diverse').style.width = barWidthPct(diverse, base);
    el('funnel-selected').style.width = barWidthPct(selected, base);
    el('funnel-qualified-n').textContent = formatNumber(qualified);
    el('funnel-diverse-n').textContent = formatNumber(diverse);
    el('funnel-selected-n').textContent = formatNumber(selected);

    const v4Only = pkg.ipv4_only_count || 0;
    const dual = pkg.dual_stack_count || 0;
    const v6Only = pkg.ipv6_only_count || 0;
    updateStackBar('pub-seg-v4', 'pub-seg-dual', 'pub-seg-v6', v4Only, dual, v6Only);
    el('comp-v4').textContent = formatNumber(v4Only);
    el('comp-dual').textContent = formatNumber(dual);
    el('comp-v6').textContent = formatNumber(v6Only);
    el('comp-reach').textContent = formatNumber(pkg.directly_reachable_count || 0);

    const bundleFFPct = published > 0 ? Math.round((pkg.floodfill_ratio || 0) * 100) : 0;
    el('b-floodfill').textContent = formatNumber(pkg.floodfill_count || 0) + ' (' + bundleFFPct + '%)';
    el('b-gap').textContent = selected > 0 ? (pkg.coverage_gap_lz || 0) + ' shared bits' : 'Pending';
    el('b-v2').textContent = formatNumber(pkg.v2_transport_count || 0);
    el('b-sub4').textContent = formatNumber(pkg.unique_ipv4_subnets_16 || 0);
    el('b-sub6').textContent = formatNumber(pkg.unique_ipv6_subnets_48 || 0);
    el('b-fam').textContent = formatNumber(pkg.unique_families || 0);

    const kb = data.kbuckets || { total_buckets: 256, covered_buckets: 0, distribution: [] };
    const totalB = kb.total_buckets || 256;
    const covPctStr = formatPercent(kb.covered_buckets, totalB);
    el('heatmap-store-title').textContent = 'Indexed peer store';
    el('heatmap-bundle-title').textContent = 'Current signed archive';
    el('coverage-summary').textContent =
      formatNumber(kb.covered_buckets) + ' / ' + formatNumber(totalB) + ' buckets (' + covPctStr + ')';
    updateHeatmap('heatmap-grid', 'legend-max', 'heatmap-inspect-store', kb.distribution || [], null, 'Indexed peer store');
    updateHeatmap('bundle-heatmap-grid', 'bundle-legend-max', 'heatmap-inspect-bundle', pkg.bucket_distribution || [], pkg.bucket_floodfill || null, 'Current signed archive');

    const rtt = data.rtt || {};
    el('d-reachable').textContent = formatNumber(reachable) + ' of ' + formatNumber(indexed);
    el('d-floodfill').textContent = formatNumber(floodfills) + ' (' + formatPercent(floodfills, indexed) + ')';
    el('d-rtt-p50').textContent = rtt.p50_ms ? rtt.p50_ms + ' ms' : 'Not sampled';
    el('d-rtt-p90').textContent = rtt.p90_ms ? rtt.p90_ms + ' ms' : 'Not sampled';
    el('d-rtt-p99').textContent = rtt.p99_ms ? rtt.p99_ms + ' ms' : 'Not sampled';
    el('d-avail').textContent = selected > 0 && pkg.average_availability > 0
      ? Math.round(pkg.average_availability * 100) + '%'
      : 'Not sampled';
    el('d-dual').textContent = selected > 0 ? Math.round((pkg.dual_stack_ratio || 0) * 100) + '%' : '0%';

    const div = data.diversity || {};
    el('d-coverage').textContent =
      formatNumber(kb.covered_buckets) + ' / ' + formatNumber(totalB) + ' (' + covPctStr + ')';
    el('d-subnets').textContent = formatNumber(div.unique_ipv4_subnets_16 || 0);
    el('d-subnets-24').textContent = formatNumber(div.unique_ipv4_subnets_24 || 0);
    el('d-ipv6').textContent = formatNumber(div.unique_ipv6_count || 0);
    el('d-families').textContent = formatNumber(div.unique_families || 0);
    el('d-mode-label').textContent = 'Crawl mode';
    el('d-mode').textContent = data.exploration_mode
      ? data.exploration_mode.charAt(0).toUpperCase() + data.exploration_mode.slice(1)
      : 'Pending';
    el('d-epoch').textContent = formatHHMM(pickTimestamp(pkg.epoch_started_at, pkg.last_generated_at));
  }

  function renderDedicatedView(data, ded) {
    const pkg = ded.package || {};
    const crawler = ded.crawler || {};
    const netid = ded.network_id;
    const published = pkg.peer_count || ded.published_peers || 0;
    const indexed = ded.total_indexed || 0;
    const reachable = ded.reachable_peers || 0;
    const floodfills = ded.floodfill_peers || 0;

    el('network-heading').textContent = formatDedicatedLabel(ded.name, netid, true);
    el('network-summary').textContent =
      'Isolated dedicated overlay reseed archive and floodfill relay on netId ' +
      netid +
      ' with strict peer store separation from public I2P.';
    el('hero-figure').textContent = formatNumber(published);
    el('hero-unit').textContent = published === 1 ? 'peer in signed dedicated archive' : 'peers in signed dedicated archive';

    setLedgerValue('stat-indexed', formatNumber(indexed), indexed === 1 ? 'Verified peer' : 'Verified peers');
    setLedgerValue('stat-reachable', formatNumber(reachable), formatPercent(reachable, indexed) + ' of indexed');
    setLedgerValue('stat-floodfills', formatNumber(floodfills), formatPercent(floodfills, indexed) + ' of store');

    etaSeconds = pkg.next_refresh_eta_seconds || 0;
    refreshCycleMin = Math.round((pkg.refresh_interval_seconds || 0) / 60);
    renderNextStat();

    const archivePath = safeRelativePath(ded.archive_path, '/i2pseeds.su3?netid=' + netid);
    const altPath = safeRelativePath(ded.alt_archive_path, '/net/' + netid + '/i2pseeds.su3');
    renderArchiveConsole({
      netID: netid,
      archivePath: archivePath,
      altPath: altPath,
      published: published,
      su3Bytes: pkg.su3_size_bytes || 0,
      etag: pkg.etag || '',
      generatedAt: pickTimestamp(pkg.last_generated_at, ded.last_generated_at),
    });

    el('view-public-posture').hidden = true;
    el('view-dedicated-posture').hidden = false;
    el('setup-public-group').hidden = true;
    el('setup-dedicated-group').hidden = false;
    updateSetupURLBarVisibility(true);
    setPublicRTTRowsVisible(false);

    if (isValidTimestamp(pkg.epoch_started_at)) {
      const start = new Date(pkg.epoch_started_at);
      const end = new Date(start.getTime() + (pkg.refresh_interval_seconds || 600) * 1000);
      el('ded-epoch-window').textContent = 'Epoch ' + formatHHMM(start.toISOString()) + ' to ' + formatHHMM(end.toISOString());
    } else {
      el('ded-epoch-window').textContent = 'Next rebuild ' + formatETA(etaSeconds);
    }

    const stateEl = el('ded-crawler-state');
    stateEl.classList.remove('status-ok', 'status-warn');
    if (!crawler.enabled) {
      stateEl.textContent = 'Static archive only';
      el('ded-crawler-summary').textContent = 'Seed directory mode';
    } else if (crawler.running && crawler.ready) {
      stateEl.textContent = 'Running and ready';
      stateEl.classList.add('status-ok');
      el('ded-crawler-summary').textContent = 'Embedded floodfill active';
    } else if (crawler.running) {
      stateEl.textContent = 'Running (warming up)';
      stateEl.classList.add('status-warn');
      el('ded-crawler-summary').textContent = 'Bootstrapping tunnels';
    } else {
      stateEl.textContent = 'Stopped';
      stateEl.classList.add('status-warn');
      el('ded-crawler-summary').textContent = 'Crawler stopped';
    }

    const reachEl = el('ded-router-reach');
    reachEl.classList.remove('status-ok', 'status-warn');
    if (crawler.router_reachable) {
      reachEl.textContent = 'Reachable';
      reachEl.classList.add('status-ok');
    } else if (crawler.running) {
      reachEl.textContent = 'Advertising';
    } else {
      reachEl.textContent = 'Not active';
    }

    const roles = [];
    if (crawler.floodfill) roles.push('Floodfill');
    if (crawler.transit) roles.push('Transit relay');
    el('ded-relay-role').textContent = roles.length > 0 ? roles.join(' + ') : 'Archive only';

    el('ded-transit-bps').textContent = formatBandwidth(crawler.max_transit_bps, crawler.transit);
    el('ded-max-sessions').textContent = crawler.enabled && crawler.max_sessions > 0
      ? formatNumber(crawler.max_sessions)
      : 'Not active';
    el('ded-netdb-routers').textContent = formatNumber(crawler.netdb_routers || 0);
    el('ded-expl-tunnels').textContent =
      formatNumber(crawler.exploratory_inbound_tunnels || 0) +
      ' in / ' +
      formatNumber(crawler.exploratory_outbound_tunnels || 0) +
      ' out';

    const activeTunnels = crawler.participating_tunnels || 0;
    const maxTunnels = crawler.max_transit_tunnels || 0;
    if (!crawler.transit) {
      el('ded-transit-tunnels').textContent = 'Disabled';
      el('ded-transit-fill').style.width = '0%';
    } else if (maxTunnels > 0) {
      el('ded-transit-tunnels').textContent = formatNumber(activeTunnels) + ' / ' + formatNumber(maxTunnels);
      el('ded-transit-fill').style.width = barWidthPct(activeTunnels, maxTunnels);
    } else {
      el('ded-transit-tunnels').textContent = formatNumber(activeTunnels) + ' / 2,048 (default)';
      el('ded-transit-fill').style.width = barWidthPct(activeTunnels, 2048);
    }

    const tr = ded.transports || {};
    const enabledSet = new Set(Array.isArray(ded.enabled_transports) ? ded.enabled_transports : []);
    const trBase = Math.max(indexed, published, 1);
    const items = [
      { key: 'vquic', name: 'VQUIC', count: tr.vquic || 0 },
      { key: 'vtls', name: 'VTLS', count: tr.vtls || 0 },
      { key: 'ntcp2', name: 'NTCP2', count: tr.ntcp2 || 0 },
      { key: 'ssu2', name: 'SSU2', count: tr.ssu2 || 0 },
    ];
    for (let i = 0; i < items.length; i++) {
      const it = items[i];
      const stateNode = el('tr-state-' + it.key);
      if (stateNode) {
        stateNode.textContent = enabledSet.size === 0
          ? ''
          : enabledSet.has(it.name) ? '(enabled)' : '(disabled)';
      }
      el('tr-val-' + it.key).textContent = formatNumber(it.count) + (it.count === 1 ? ' peer' : ' peers');
      el('tr-fill-' + it.key).style.width = barWidthPct(it.count, trBase);
    }

    const v4Only = pkg.ipv4_only_count || 0;
    const dual = pkg.dual_stack_count || 0;
    const v6Only = pkg.ipv6_only_count || 0;
    updateStackBar('ded-seg-v4', 'ded-seg-dual', 'ded-seg-v6', v4Only, dual, v6Only);
    el('ded-comp-v4').textContent = formatNumber(v4Only);
    el('ded-comp-dual').textContent = formatNumber(dual);
    el('ded-comp-v6').textContent = formatNumber(v6Only);
    el('ded-comp-ff').textContent = published > 0 ? Math.round((pkg.floodfill_ratio || 0) * 100) + '%' : '0%';

    const kb = ded.kbuckets || { total_buckets: 256, covered_buckets: 0, distribution: [] };
    const totalB = kb.total_buckets || 256;
    const covPctStr = formatPercent(kb.covered_buckets, totalB);
    el('heatmap-store-title').textContent = 'Indexed dedicated peers';
    el('heatmap-bundle-title').textContent = 'Dedicated archive distribution';
    el('coverage-summary').textContent =
      formatNumber(kb.covered_buckets) + ' / ' + formatNumber(totalB) + ' buckets (' + covPctStr + ')';
    updateHeatmap('heatmap-grid', 'legend-max', 'heatmap-inspect-store', kb.distribution || [], null, 'Indexed dedicated peers');
    updateHeatmap('bundle-heatmap-grid', 'bundle-legend-max', 'heatmap-inspect-bundle', pkg.bucket_distribution || [], pkg.bucket_floodfill || null, 'Dedicated archive distribution');

    el('d-reachable').textContent = formatNumber(reachable) + ' of ' + formatNumber(indexed);
    el('d-floodfill').textContent = formatNumber(floodfills) + ' (' + formatPercent(floodfills, indexed) + ')';
    el('d-avail').textContent = published > 0 && pkg.average_availability > 0
      ? Math.round(pkg.average_availability * 100) + '%'
      : 'Not sampled';
    el('d-dual').textContent = published > 0 ? Math.round((pkg.dual_stack_ratio || 0) * 100) + '%' : '0%';

    const div = ded.diversity || {};
    el('d-coverage').textContent =
      formatNumber(kb.covered_buckets) + ' / ' + formatNumber(totalB) + ' (' + covPctStr + ')';
    el('d-subnets').textContent = formatNumber(div.unique_ipv4_subnets_16 || 0);
    el('d-subnets-24').textContent = formatNumber(div.unique_ipv4_subnets_24 || 0);
    el('d-ipv6').textContent = formatNumber(div.unique_ipv6_count || 0);
    el('d-families').textContent = formatNumber(div.unique_families || 0);
    el('d-mode-label').textContent = 'Socket stack';
    el('d-mode').textContent = !crawler.enabled
      ? 'Static archive'
      : crawler.ipv6 ? 'IPv4 + IPv6 dual-stack' : 'IPv4';
    el('d-epoch').textContent = formatHHMM(pickTimestamp(pkg.epoch_started_at, ded.last_generated_at));

    const fullURL = window.location.origin + archivePath;
    el('ded-snippet-conf').textContent =
      '[network]\n' +
      'id = ' + netid + '\n' +
      'profile = dedicated\n\n' +
      '[reseed]\n' +
      'enabled = true\n' +
      'endpoints = ' + fullURL;

    el('ded-snippet-go').textContent =
      'netCfg := ivnp.NewDedicatedNetwork("dedicated", ' + netid + ',\n' +
      '    ivnp.WithReseedURLs("' + fullURL + '"),\n' +
      ')\n' +
      'router, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg))';
  }

  function renderDashboard(data) {
    if (!data) return;
    latestStats = data;
    const primaryID = data.network_id || 2;
    const dedicated = Array.isArray(data.dedicated_networks) ? data.dedicated_networks : [];

    if (activeNetID === null) {
      const requested = readRequestedNetID();
      const matchesDedicated = dedicated.some((d) => d.network_id === requested);
      activeNetID = matchesDedicated ? requested : primaryID;
    } else if (activeNetID !== primaryID && !dedicated.some((d) => d.network_id === activeNetID)) {
      activeNetID = primaryID;
    }

    const uptimeStr = 'Uptime ' + formatUptime(data.uptime_seconds || 0);
    el('header-uptime').textContent = uptimeStr;
    const footerUptime = el('footer-uptime');
    if (footerUptime) footerUptime.textContent = uptimeStr;

    renderSigner(data);
    renderNetworkTabs(data);

    const activeDed = activeNetID === primaryID
      ? null
      : dedicated.find((d) => d.network_id === activeNetID) || null;

    if (activeDed) {
      renderDedicatedView(data, activeDed);
    } else {
      renderPublicView(data);
    }
    renderFooter(data, activeDed);
  }

  function showToast(msg) {
    const toast = el('toast');
    if (!toast) return;
    toast.textContent = msg;
    toast.style.display = 'block';
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toast.style.display = 'none';
    }, 3200);
  }

  function flashButton(btn, label) {
    if (!btn) return;
    const prevTimer = flashTimers.get(btn);
    if (prevTimer) clearTimeout(prevTimer);
    if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent;
    btn.textContent = label || 'Copied';
    const id = setTimeout(() => {
      btn.textContent = btn.dataset.origLabel;
      flashTimers.delete(btn);
    }, 2000);
    flashTimers.set(btn, id);
  }

  function copyText(text, btn) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        () => flashButton(btn, 'Copied'),
        () => showToast('Clipboard permission denied')
      );
      return;
    }
    showToast('Clipboard API unavailable');
  }

  function copyPublicKey(btn) {
    const pem = cachedCertPEM || cachedPubKeyPEM;
    if (pem) {
      copyText(pem, btn);
      return;
    }
    fetch('/reseed-rsa.crt')
      .then((r) => {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.text();
      })
      .then((t) => {
        cachedCertPEM = t;
        copyText(t, btn);
      })
      .catch(() => showToast('Signer certificate not ready yet'));
  }

  function loadKeyTab(tab) {
    currentKeyTab = tab;
    const copyBtn = el('btn-copy-displayed');
    const display = el('key-pem-display');

    document.querySelectorAll('#key-modal .tab-btn').forEach((t) => {
      const active = t.dataset.mtab === tab;
      t.classList.toggle('is-active', active);
      t.setAttribute('aria-selected', active ? 'true' : 'false');
      t.tabIndex = active ? 0 : -1;
      if (active) display.setAttribute('aria-labelledby', t.id);
    });

    const cached = tab === 'cert' ? cachedCertPEM : cachedPubKeyPEM;
    if (cached) {
      display.textContent = cached;
      copyBtn.disabled = false;
      return;
    }
    copyBtn.disabled = true;
    display.textContent = 'Loading...';
    const url = tab === 'cert' ? '/reseed-rsa.crt' : '/reseed-rsa.pub.pem';
    fetch(url)
      .then((r) => {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.text();
      })
      .then((t) => {
        if (tab === 'cert') cachedCertPEM = t;
        else cachedPubKeyPEM = t;
        if (currentKeyTab === tab) {
          display.textContent = t;
          copyBtn.disabled = false;
        }
      })
      .catch(() => {
        if (currentKeyTab === tab) {
          display.textContent = 'Key material is not available yet.';
          copyBtn.disabled = true;
        }
      });
  }

  function fetchLatest() {
    return fetch('/stats', { cache: 'no-store' })
      .then((r) => {
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.json();
      })
      .then((data) => {
        renderDashboard(data);
        return true;
      })
      .catch(() => false);
  }

  function setPolling(enabled) {
    autoRefresh = enabled;
    const btnAuto = el('btn-poll-auto');
    const btnPause = el('btn-poll-pause');
    btnAuto.classList.toggle('is-active', enabled);
    btnAuto.setAttribute('aria-pressed', enabled ? 'true' : 'false');
    btnPause.classList.toggle('is-active', !enabled);
    btnPause.setAttribute('aria-pressed', !enabled ? 'true' : 'false');

    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (enabled) {
      pollTimer = setInterval(fetchLatest, POLL_MS);
    }
  }

  function activateSetupTab(tab) {
    const group = tab.dataset.tabGroup;
    const groupRoot = tab.closest('#setup-' + group + '-group');
    if (!groupRoot) return;
    groupRoot.querySelectorAll('.tab-btn').forEach((t) => {
      const active = t === tab;
      t.classList.toggle('is-active', active);
      t.setAttribute('aria-selected', active ? 'true' : 'false');
      t.tabIndex = active ? 0 : -1;
    });
    groupRoot.querySelectorAll('.step-list').forEach((p) => {
      p.classList.toggle('is-active', p.id === 'panel-' + tab.dataset.tab);
    });
    if (group === 'dedicated') {
      activeDedicatedSetupTab = tab.dataset.tab;
      updateSetupURLBarVisibility(true);
    }
  }

  function bindSetupTabs() {
    document.querySelectorAll('[data-tab-group]').forEach((tab) => {
      tab.addEventListener('click', () => activateSetupTab(tab));
    });
    document.querySelectorAll('#setup-public-group .segmented-tabs, #setup-dedicated-group .segmented-tabs').forEach((list) => {
      bindTablistKeyboard(list, '.tab-btn', activateSetupTab);
    });
  }

  function bindScrollHeader() {
    const header = el('site-header');
    if (!header) return;
    const onScroll = () => {
      header.classList.toggle('is-scrolled', window.scrollY > 8);
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
  }

  function init() {
    bindSetupTabs();
    bindScrollHeader();

    el('btn-poll-auto').addEventListener('click', () => setPolling(true));
    el('btn-poll-pause').addEventListener('click', () => setPolling(false));
    el('btn-refresh-now').addEventListener('click', (e) => {
      const btn = e.currentTarget;
      fetchLatest().then((ok) => {
        if (ok) flashButton(btn, 'Updated');
        else showToast('Could not refresh telemetry');
      });
    });

    el('btn-copy-su3').addEventListener('click', (e) => copyText(currentSU3URL, e.currentTarget));
    el('btn-copy-url').addEventListener('click', (e) => copyText(currentSU3URL, e.currentTarget));
    el('btn-copy-key').addEventListener('click', (e) => copyPublicKey(e.currentTarget));
    el('btn-copy-conf').addEventListener('click', (e) => copyText(el('ded-snippet-conf').textContent, e.currentTarget));
    el('btn-copy-go').addEventListener('click', (e) => copyText(el('ded-snippet-go').textContent, e.currentTarget));

    const modal = el('key-modal');
    el('btn-view-key').addEventListener('click', () => {
      loadKeyTab(currentKeyTab);
      modal.showModal();
    });
    el('btn-modal-close').addEventListener('click', () => modal.close());
    modal.addEventListener('click', (e) => {
      if (e.target === modal) modal.close();
    });
    document.querySelectorAll('#key-modal .tab-btn').forEach((tab) => {
      tab.addEventListener('click', () => loadKeyTab(tab.dataset.mtab));
    });
    bindTablistKeyboard(modal.querySelector('.segmented-tabs'), '.tab-btn', (t) => loadKeyTab(t.dataset.mtab));

    el('btn-copy-displayed').addEventListener('click', (e) => {
      const pem = currentKeyTab === 'cert' ? cachedCertPEM : cachedPubKeyPEM;
      if (pem) copyText(pem, e.currentTarget);
    });

    try {
      const initial = JSON.parse(el('initial-data').textContent || '{}');
      renderDashboard(initial);
    } catch (_) {
      fetchLatest();
    }

    setPolling(true);

    setInterval(() => {
      if (etaSeconds > 0) {
        etaSeconds--;
        renderNextStat();
        if (etaSeconds === 0 && autoRefresh) fetchLatest();
      }
    }, 1000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
