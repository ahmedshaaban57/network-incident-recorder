/* Behaviour of the viewer: theme, drop zone, chart filters, request journey, tooltips.
   Everything shown comes from the page itself; nothing is sent anywhere. */
(function () {
  'use strict';
  var root = document.documentElement, KEY = 'viewer-theme';
  function saved() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  var dark = window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches;
  root.setAttribute('data-theme', saved() || (dark ? 'dark' : 'light'));

  function all(sel, from) { return Array.prototype.slice.call((from || document).querySelectorAll(sel)); }
  function id(x) { return document.getElementById(x); }

  document.addEventListener('DOMContentLoaded', function () {
    var theme = id('theme');
    if (theme) theme.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem(KEY, next); } catch (e) { /* private window: only for this page */ }
    });

    // Printing: always the light colours, whatever the screen shows.
    var print = id('print'), before = null;
    if (print) print.addEventListener('click', function () { window.print(); });
    window.addEventListener('beforeprint', function () { before = root.getAttribute('data-theme'); root.setAttribute('data-theme', 'light'); });
    window.addEventListener('afterprint', function () { if (before) root.setAttribute('data-theme', before); });

    // Incident picker: go to the chosen one at once.
    var scope = id('scope');
    if (scope) {
      var fill = function () {
        var v = JSON.parse(scope.value);
        scope.form.elements.branch.value = v[0];
        scope.form.elements.service.value = v[1];
      };
      fill();
      scope.addEventListener('change', function () { fill(); scope.form.submit(); });
    }

    // Drop zone
    var drop = id('drop'), files = id('files'), picked = id('picked');
    if (drop) {
      var show = function () {
        picked.textContent = files.files.length ? picked.dataset.label + ' ' + Array.prototype.map.call(files.files, function (f) {
          return f.name + ' (' + (f.size < 1048576 ? Math.max(1, Math.round(f.size / 1024)) + ' KB'
            : (f.size / 1048576).toFixed(1) + ' MB') + ')';
        }).join(', ') : '';
      };
      ['dragenter', 'dragover'].forEach(function (n) {
        drop.addEventListener(n, function (e) { e.preventDefault(); drop.classList.add('over'); });
      });
      ['dragleave', 'drop'].forEach(function (n) {
        drop.addEventListener(n, function (e) { e.preventDefault(); drop.classList.remove('over'); });
      });
      drop.addEventListener('drop', function (e) {
        if (e.dataTransfer && e.dataTransfer.files.length) { files.files = e.dataTransfer.files; show(); }
      });
      files.addEventListener('change', show);
    }
    all('form.busy').forEach(function (f) {
      f.addEventListener('submit', function () {
        if (f.dataset.busy) {
          id('busy').querySelector('h2').textContent = f.dataset.busy;
          id('busy').querySelector('p').textContent = f.dataset.busy2;
        }
        id('busy').hidden = false;
      });
    });
    window.addEventListener('pageshow', function () { if (id('busy')) id('busy').hidden = true; });

    // Request chart
    var rows = all('.row'), box = id('rows'), slow = '';
    function choose(row) {
      rows.forEach(function (r) {
        var on = r === row;
        r.classList.toggle('on', on);
        r.setAttribute('aria-pressed', on);
        id('j' + r.dataset.i).hidden = !on;
      });
    }
    rows.forEach(function (r) { r.addEventListener('click', function () { choose(r); }); });
    function filter() {
      var q = (id('q').value || '').trim().toLowerCase(), left = 0;
      rows.forEach(function (r) {
        var ok = (!q || r.dataset.find.indexOf(q) >= 0) && (!slow || r.dataset.slow.split(' ').indexOf(slow) >= 0);
        r.hidden = !ok;
        left += ok ? 1 : 0;
      });
      id('nomatch').hidden = left > 0;
      var cur = rows.filter(function (r) { return r.classList.contains('on') && !r.hidden; })[0];
      var first = all('.row', box).filter(function (r) { return !r.hidden; })[0];
      if (!cur && first) choose(first);
    }
    if (id('q')) {
      id('q').addEventListener('input', filter);
      all('.chip').forEach(function (c) {
        c.addEventListener('click', function () {
          all('.chip').forEach(function (o) { o.classList.toggle('on', o === c); });
          slow = c.dataset.slow;
          filter();
        });
      });
      id('sort').addEventListener('change', function () {
        var time = this.value === 'time';
        rows.slice().sort(function (a, b) {
          return time ? a.dataset.order - b.dataset.order : b.dataset.total - a.dataset.total;
        }).forEach(function (r) { box.appendChild(r); });
      });
    }

    // Journey: one open explanation per request; arrow keys move between steps.
    all('.steps').forEach(function (g) {
      var tabs = all('.step', g);
      function open(t) {
        tabs.forEach(function (o) {
          o.setAttribute('aria-selected', o === t);
          o.tabIndex = o === t ? 0 : -1;
          id(o.getAttribute('aria-controls')).hidden = o !== t;
        });
      }
      tabs.forEach(function (t, k) {
        t.tabIndex = t.getAttribute('aria-selected') === 'true' ? 0 : -1;
        t.addEventListener('click', function () { open(t); });
        t.addEventListener('keydown', function (e) {
          var d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
          if (root.dir === 'rtl') d = -d;
          if (d) { var n = tabs[(k + d + tabs.length) % tabs.length]; open(n); n.focus(); e.preventDefault(); }
        });
      });
    });

    // Tooltip for every bar
    var tip = document.createElement('div'), big = document.createElement('b'), small = document.createElement('span');
    tip.id = 'tip'; tip.hidden = true; tip.appendChild(big); tip.appendChild(small);
    document.body.appendChild(tip);
    document.addEventListener('pointermove', function (e) {
      var m = e.target.closest ? e.target.closest('[data-tip]') : null;
      tip.hidden = !m;
      if (!m) return;
      big.textContent = m.getAttribute('data-tip');
      small.textContent = m.getAttribute('data-tip2') || '';
      tip.style.left = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8) + 'px';
      tip.style.top = Math.max(8, e.clientY - tip.offsetHeight - 12) + 'px';
    });
  });
})();
