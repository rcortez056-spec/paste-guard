(function () {
  'use strict';

  var PG = window.PasteGuard;
  var input = document.getElementById('input');
  var output = document.getElementById('output');
  var backdrop = document.getElementById('backdrop');
  var list = document.getElementById('list');
  var status = document.getElementById('status');
  var copyStatus = document.getElementById('copy-status');
  var MAX_ROWS = 200;

  // Findings the user chose to keep, remembered by what they matched so the
  // choice survives edits elsewhere in the text.
  var kept = {};
  var current = [];
  var pending = false;

  function keyOf(f) {
    return f.id + '|' + f.match;
  }

  function schedule() {
    if (pending) return;
    pending = true;
    requestAnimationFrame(function () {
      pending = false;
      render();
    });
  }

  function drawBackdrop(text) {
    backdrop.textContent = '';
    PG.segments(text, current).forEach(function (seg) {
      if (!seg.finding) {
        backdrop.appendChild(document.createTextNode(seg.text));
        return;
      }
      var m = document.createElement('mark');
      m.className = kept[keyOf(seg.finding)] ? 'off' : seg.finding.severity;
      m.textContent = seg.text;
      backdrop.appendChild(m);
    });
    // A final newline is collapsed by the browser unless something follows it.
    backdrop.appendChild(document.createTextNode('\n'));
    backdrop.scrollTop = input.scrollTop;
  }

  function drawList() {
    list.textContent = '';
    if (!current.length) {
      var empty = document.createElement('li');
      empty.className = 'empty';
      empty.textContent = input.value ? 'Nothing matched.' : 'Nothing yet. Paste something above.';
      list.appendChild(empty);
      return;
    }
    current.slice(0, MAX_ROWS).forEach(function (f) {
      var li = document.createElement('li');
      var off = !!kept[keyOf(f)];
      li.className = f.severity + (off ? ' off' : '');

      var sev = document.createElement('span');
      sev.className = 'sev';
      sev.textContent = f.severity;

      var what = document.createElement('span');
      what.className = 'what';
      var b = document.createElement('b');
      b.textContent = f.label;
      var code = document.createElement('code');
      code.textContent = PG.mask(f.match);
      what.appendChild(b);
      what.appendChild(code);

      var where = document.createElement('button');
      where.type = 'button';
      where.className = 'where';
      where.textContent = 'line ' + f.line;
      where.setAttribute('aria-label', 'Select ' + f.label + ' on line ' + f.line);
      where.addEventListener('click', function () {
        input.focus();
        input.setSelectionRange(f.start, f.end);
      });

      var keep = document.createElement('label');
      keep.className = 'keep';
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = !off;
      cb.addEventListener('change', function () {
        if (cb.checked) delete kept[keyOf(f)];
        else kept[keyOf(f)] = true;
        render();
      });
      keep.appendChild(cb);
      keep.appendChild(document.createTextNode('Redact'));

      li.appendChild(sev);
      li.appendChild(what);
      li.appendChild(where);
      li.appendChild(keep);
      list.appendChild(li);
    });
    if (current.length > MAX_ROWS) {
      var more = document.createElement('li');
      more.className = 'empty';
      more.textContent = '+ ' + (current.length - MAX_ROWS) + ' more. All of them are redacted in the copy.';
      list.appendChild(more);
    }
  }

  function render() {
    var text = input.value;
    current = PG.scan(text);
    var toRedact = current.filter(function (f) {
      return !kept[keyOf(f)];
    });
    drawBackdrop(text);
    drawList();
    output.value = PG.redact(text, toRedact);

    var s = PG.summarize(current);
    status.className = 'status';
    if (!text) {
      status.textContent = '';
    } else if (!s.total) {
      status.textContent = 'No known patterns matched. That does not prove the text is safe.';
    } else {
      status.className = 'status' + (s.high ? ' alert' : '');
      status.textContent =
        s.total + (s.total === 1 ? ' finding' : ' findings') + ': ' + s.high + ' high, ' + s.medium + ' medium, ' + s.low + ' low.';
    }
    copyStatus.textContent = '';
  }

  function sample() {
    // Every value is fake, and each is assembled here so no real-looking key
    // is stored as one string in this file.
    var j = function () {
      return Array.prototype.join.call(arguments, '');
    };
    return [
      '# Ticket 4411: deploy fails on staging (all values below are fake)',
      '',
      'Hi team, here is the config I am using:',
      '',
      'AWS_ACCESS_KEY_ID=' + j('AKIA', 'IOSFODNN7', 'EXAMPLE'),
      'DB_PASSWORD=' + j('hunter', '2hunter2'),
      'DATABASE_URL=' + j('postgres', '://admin:', 'S3cretPass9', '@db.internal:5432/app'),
      '',
      'curl -H "Authorization: Bearer ' + j('ey', 'JhbGciOiJIUzI1NiJ9', '.', 'ey', 'JzdWIiOiIxMjM0NTY3ODkwIn0', '.', 'dBjftJeZ4CVPmB92K27uhbUJU1p1r') + '" https://api.example.com/v1/jobs',
      '',
      'The customer is Jane Doe, jane.doe@example.com, 619-555-0147.',
      'She paid with 4111 1111 1111 1111 and her SSN on the form was 123-45-6789.',
      '',
      'Nothing secret in this line: build 2026-12-14, version 1.2.3, 12 items.',
      ''
    ].join('\n');
  }

  input.addEventListener('input', schedule);
  input.addEventListener('scroll', function () {
    backdrop.scrollTop = input.scrollTop;
  });
  input.addEventListener('paste', schedule);

  document.getElementById('sample').addEventListener('click', function () {
    input.value = sample();
    kept = {};
    render();
  });

  document.getElementById('clear').addEventListener('click', function () {
    input.value = '';
    kept = {};
    render();
    input.focus();
  });

  document.getElementById('copy').addEventListener('click', function () {
    var text = output.value;
    function fallback() {
      output.focus();
      output.select();
      copyStatus.className = 'status';
      copyStatus.textContent = 'Selected. Press Ctrl+C (Cmd+C on a Mac) to copy.';
    }
    if (!text) {
      copyStatus.className = 'status';
      copyStatus.textContent = 'Nothing to copy yet.';
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () {
          copyStatus.className = 'status ok';
          copyStatus.textContent = 'Copied the redacted text.';
        },
        fallback
      );
    } else {
      fallback();
    }
  });

  render();
})();
