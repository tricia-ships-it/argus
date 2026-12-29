/* liveops.js: the live operations overview visuals for Argus.
   Dependency-free and offline. Draws the attack-surface radar and the stat
   sparklines on <canvas>, reading colours from the active theme so both the
   dark and light themes look right, and redrawing when the theme changes.
   Honours reduced-motion: with it on, the radar is a calm static picture with
   no sweep or moving threats. All data comes from the page, never the network. */
(function () {
  "use strict";
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function cssvar(name, fallback) {
    var v = getComputedStyle(document.documentElement).getPropertyValue(name);
    return (v && v.trim()) || fallback;
  }
  function palette() {
    return {
      crit: cssvar("--crit", "#ff4d5e"),
      high: cssvar("--high", "#ff8c42"),
      med: cssvar("--med", "#ffc53d"),
      low: cssvar("--low", "#51cf66"),
      info: cssvar("--info", "#8c9bab"),
      accent: cssvar("--accent", "#4f9dff"),
      ink: cssvar("--ink", "#eef3f9"),
      dim: cssvar("--ink-dim", "#9fb0c2"),
      faint: cssvar("--ink-faint", "#6b7c8e"),
      line: cssvar("--line", "#32404f"),
      ringface: cssvar("--ink", "#ffffff"),
    };
  }
  function sevColor(p, sev) {
    return { Critical: p.crit, High: p.high, Medium: p.med, Low: p.low }[sev] || p.accent;
  }
  function readJSON(id, dflt) {
    var el = document.getElementById(id);
    if (!el) return dflt;
    try { return JSON.parse(el.textContent); } catch (e) { return dflt; }
  }

  /* ---------- stat sparklines ---------- */
  function drawSparks() {
    var series = readJSON("lo-spark-data", {});
    var p = palette();
    document.querySelectorAll(".lo-spark").forEach(function (c) {
      var data = series[c.getAttribute("data-series")] || [];
      var tone = { accent: p.accent, crit: p.crit, high: p.high, low: p.low }[c.getAttribute("data-tone")] || p.accent;
      var dpr = window.devicePixelRatio || 1;
      var w = c.clientWidth || 180, h = c.clientHeight || 56;
      c.width = w * dpr; c.height = h * dpr;
      var x = c.getContext("2d");
      x.setTransform(dpr, 0, 0, dpr, 0, 0);
      x.clearRect(0, 0, w, h);
      if (!data.length) return;
      var max = Math.max.apply(null, data) || 1;
      var pad = 4, step = (w - pad * 2) / Math.max(1, data.length - 1);
      var pts = data.map(function (v, i) {
        return { x: pad + i * step, y: h - pad - (v / max) * (h - pad * 2) };
      });
      var g = x.createLinearGradient(0, 0, 0, h);
      g.addColorStop(0, tone + "3a"); g.addColorStop(1, tone + "00");
      x.beginPath(); x.moveTo(pts[0].x, h);
      pts.forEach(function (pt) { x.lineTo(pt.x, pt.y); });
      x.lineTo(pts[pts.length - 1].x, h); x.closePath();
      x.fillStyle = g; x.fill();
      x.beginPath();
      pts.forEach(function (pt, i) { i ? x.lineTo(pt.x, pt.y) : x.moveTo(pt.x, pt.y); });
      x.strokeStyle = tone; x.lineWidth = 1.6; x.lineJoin = "round"; x.stroke();
      var last = pts[pts.length - 1];
      x.beginPath(); x.arc(last.x, last.y, 2.4, 0, 7); x.fillStyle = tone; x.fill();
    });
  }

  /* ---------- attack-surface radar ---------- */
  var radar = {
    canvas: null, ctx: null, assets: [], threats: [], lastSpawn: 0,
    filter: "all", hovered: null, W: 0, H: 0, raf: 0,
  };

  function layoutAssets() {
    var tiers = [[], []];
    radar.assets.forEach(function (a) { tiers[a.tier].push(a); });
    tiers.forEach(function (grp, tier) {
      grp.forEach(function (a, i) {
        a.ang = (i / Math.max(1, grp.length)) * Math.PI * 2 + (tier ? 0.3 : 0);
        a.pulse = 0;
      });
    });
  }

  function sizeRadar() {
    var wrap = radar.canvas.parentElement;
    var dpr = window.devicePixelRatio || 1;
    radar.W = wrap.clientWidth;
    radar.H = wrap.clientHeight;
    radar.canvas.width = radar.W * dpr;
    radar.canvas.height = radar.H * dpr;
    radar.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function spawnThreat(t) {
    var active = radar.assets.filter(function (a) { return a.active && a._x != null; });
    if (!active.length) return;
    var a = active[(Math.random() * active.length) | 0];
    var blocked = a.sev === "Low" || Math.random() < 0.15;
    radar.threats.push({ a: a, born: t, dur: 1500 + Math.random() * 1000, blocked: blocked, bAt: 0.52 + Math.random() * 0.12 });
  }

  function drawRadar(t) {
    var p = palette(), c = radar.ctx, W = radar.W, H = radar.H;
    if (!W || !H) return;
    var cx = W / 2, cy = H * 0.54, R = Math.min(W, H) * 0.46;
    var r1 = R * 0.42, r2 = R * 0.76;
    c.clearRect(0, 0, W, H);

    for (var i = 1; i <= 4; i++) {
      c.beginPath(); c.arc(cx, cy, R * i / 4, 0, 7);
      c.strokeStyle = p.line; c.globalAlpha = i === 4 ? 0.55 : 0.28; c.lineWidth = 1; c.stroke();
    }
    c.globalAlpha = 1;
    c.strokeStyle = p.line; c.globalAlpha = 0.35;
    c.beginPath(); c.moveTo(cx - R, cy); c.lineTo(cx + R, cy);
    c.moveTo(cx, cy - R); c.lineTo(cx, cy + R); c.stroke();
    c.globalAlpha = 1;

    if (!reduce) {
      var sw = ((t / 2800) % 1) * Math.PI * 2;
      var lg = c.createRadialGradient(cx, cy, 0, cx, cy, R);
      lg.addColorStop(0, hexA(p.accent, 0)); lg.addColorStop(1, hexA(p.accent, 0.20));
      c.save();
      c.beginPath(); c.moveTo(cx, cy); c.arc(cx, cy, R, sw - 0.5, sw); c.closePath();
      c.fillStyle = lg; c.fill();
      c.strokeStyle = hexA(p.accent, 0.55); c.lineWidth = 1.4;
      c.beginPath(); c.moveTo(cx, cy); c.lineTo(cx + Math.cos(sw) * R, cy + Math.sin(sw) * R); c.stroke();
      c.restore();
    }

    radar.assets.forEach(function (a) {
      var rr = a.tier ? r2 : r1;
      var ax = cx + Math.cos(a.ang) * rr, ay = cy + Math.sin(a.ang) * rr;
      if (radar.filter === "active" && !a.active) { a._x = null; return; }
      a._x = ax; a._y = ay;
      if (a.pulse > 0) {
        c.beginPath(); c.arc(ax, ay, 6 + (1 - a.pulse) * 20, 0, 7);
        c.strokeStyle = hexA(sevColor(p, a.sev), a.pulse * 0.6); c.lineWidth = 2; c.stroke();
        a.pulse -= 0.02;
      }
      var rad = a.active ? (a.tier ? 5 : 6.5) : 3;
      c.beginPath(); c.arc(ax, ay, rad, 0, 7);
      c.fillStyle = a.active ? sevColor(p, a.sev) : p.faint;
      if (a.active) { c.shadowColor = c.fillStyle; c.shadowBlur = 11; }
      c.fill(); c.shadowBlur = 0;
      if (a.active || radar.hovered === a) {
        var big = radar.hovered === a;
        c.font = (big ? "600 " : "500 ") + "10px 'IBM Plex Mono', ui-monospace, monospace";
        c.fillStyle = big ? p.ink : p.dim;
        c.textAlign = "center";
        c.fillText(a.name, ax, ay + (ay > cy ? 15 : -9));
      }
    });

    var pulse = reduce ? 0.5 : (0.5 + 0.5 * Math.sin(t / 650));
    var cg = c.createRadialGradient(cx, cy, 2, cx, cy, 32);
    cg.addColorStop(0, hexA(p.accent, 0.8)); cg.addColorStop(1, hexA(p.accent, 0));
    c.beginPath(); c.arc(cx, cy, 15 + pulse * 5, 0, 7); c.fillStyle = cg; c.fill();
    c.beginPath(); c.arc(cx, cy, 4.5, 0, 7); c.fillStyle = p.ink; c.fill();

    if (!reduce) {
      if (t - radar.lastSpawn > 620) { spawnThreat(t); radar.lastSpawn = t; }
      radar.threats = radar.threats.filter(function (th) { return t - th.born < th.dur + 250 && th.a._x != null; });
      radar.threats.forEach(function (th) {
        var pr = Math.min(1, (t - th.born) / th.dur);
        var end = th.blocked ? th.bAt : 1, pp = Math.min(pr, end);
        var sx = cx + Math.cos(th.a.ang) * R * 1.02, sy = cy + Math.sin(th.a.ang) * R * 1.02;
        var tx = sx + (th.a._x - sx) * pp, ty = sy + (th.a._y - sy) * pp;
        var back = Math.max(0, pp - 0.12);
        var bx = sx + (th.a._x - sx) * back, by = sy + (th.a._y - sy) * back;
        var col = sevColor(p, th.a.sev);
        var gr = c.createLinearGradient(bx, by, tx, ty);
        gr.addColorStop(0, hexA(col, 0)); gr.addColorStop(1, col);
        c.strokeStyle = gr; c.lineWidth = 2;
        c.beginPath(); c.moveTo(bx, by); c.lineTo(tx, ty); c.stroke();
        c.beginPath(); c.arc(tx, ty, 2.4, 0, 7); c.fillStyle = col;
        c.shadowColor = col; c.shadowBlur = 9; c.fill(); c.shadowBlur = 0;
        if (th.blocked && pp >= end) {
          c.beginPath(); c.arc(bx, by, 6.5, 0, 7);
          c.strokeStyle = p.low; c.globalAlpha = Math.max(0, 1 - (pr - end) / 0.25);
          c.lineWidth = 2; c.stroke(); c.globalAlpha = 1;
        }
        if (!th.blocked && pr >= 1 && !th.hit) { th.hit = true; th.a.pulse = 1; }
      });
    }
  }

  function hexA(hex, a) {
    hex = (hex || "").trim();
    if (hex[0] !== "#") return hex;
    if (hex.length === 4) hex = "#" + hex[1] + hex[1] + hex[2] + hex[2] + hex[3] + hex[3];
    var n = parseInt(hex.slice(1), 16);
    return "rgba(" + ((n >> 16) & 255) + "," + ((n >> 8) & 255) + "," + (n & 255) + "," + a + ")";
  }

  function loop(t) { drawRadar(t); radar.raf = requestAnimationFrame(loop); }

  function initRadar() {
    radar.canvas = document.getElementById("loRadar");
    if (!radar.canvas) return;
    radar.ctx = radar.canvas.getContext("2d");
    radar.assets = readJSON("lo-radar-data", []);
    layoutAssets();
    sizeRadar();

    radar.canvas.addEventListener("mousemove", function (e) {
      var r = radar.canvas.getBoundingClientRect();
      var mx = e.clientX - r.left, my = e.clientY - r.top, best = null, bd = 16;
      radar.assets.forEach(function (a) {
        if (a._x == null) return;
        var d = Math.hypot(mx - a._x, my - a._y);
        if (d < bd) { bd = d; best = a; }
      });
      radar.hovered = best;
      radar.canvas.style.cursor = best ? "pointer" : "default";
    });
    radar.canvas.addEventListener("mouseleave", function () { radar.hovered = null; });

    document.querySelectorAll(".lo-seg button").forEach(function (b) {
      b.addEventListener("click", function () {
        document.querySelectorAll(".lo-seg button").forEach(function (x) { x.classList.remove("on"); });
        b.classList.add("on");
        radar.filter = b.getAttribute("data-filter");
      });
    });

    if (reduce) { drawRadar(0); } else { radar.raf = requestAnimationFrame(loop); }
  }

  function onResize() { if (radar.canvas) { sizeRadar(); if (reduce) drawRadar(0); } drawSparks(); }
  var rt;
  window.addEventListener("resize", function () { clearTimeout(rt); rt = setTimeout(onResize, 150); });
  window.addEventListener("themechange", function () { drawSparks(); if (radar.canvas && reduce) drawRadar(0); });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { drawSparks(); initRadar(); });
  } else { drawSparks(); initRadar(); }
})();
