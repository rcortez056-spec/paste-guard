/*
 * paste-guard: find secrets and personal data in text before you paste it.
 * One file, no dependencies, no network. Works in the browser and in Node.
 *
 *   const { scan, redact } = require('./paste-guard.js');
 *   const findings = scan(text);
 *   const safe = redact(text, findings);
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.PasteGuard = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var SEVERITY = { high: 3, medium: 2, low: 1 };

  // ---- validators -------------------------------------------------------

  function luhnOk(digits) {
    var sum = 0;
    var alt = false;
    for (var i = digits.length - 1; i >= 0; i--) {
      var n = digits.charCodeAt(i) - 48;
      if (alt) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  // Values that are obviously not real: placeholders, env lookups, templates.
  var PLACEHOLDER = new RegExp(
    '^(?:' +
      '[x*#.\\-_]+|' +
      'change[_-]?me.*|your[_-].*|example.*|sample.*|dummy.*|placeholder.*|' +
      'redacted.*|\\[redacted.*|password|secret|token|' +
      '<.*>|\\$.*|%.*%|\\{.*\\}|' +
      'process\\.env.*|os\\.environ.*|os\\.getenv.*|getenv.*|env\\[.*' +
      ')$',
    'i'
  );

  function isPlaceholder(value) {
    return PLACEHOLDER.test(value);
  }

  // ---- detectors --------------------------------------------------------
  //
  // Each detector has a global regex. If it has `prefix: true`, group 1 is
  // context that is NOT part of the finding and group 2 is the finding.
  // Order matters only to break ties; severity and length decide overlaps.

  var DETECTORS = [
    {
      id: 'private-key',
      label: 'Private key',
      severity: 'high',
      re: /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----|$)/g
    },
    {
      id: 'aws-access-key',
      label: 'AWS access key ID',
      severity: 'high',
      re: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b/g
    },
    {
      id: 'github-token',
      label: 'GitHub token',
      severity: 'high',
      re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])/g
    },
    {
      id: 'anthropic-key',
      label: 'Anthropic API key',
      severity: 'high',
      re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g
    },
    {
      id: 'openai-key',
      label: 'OpenAI-style API key',
      severity: 'high',
      re: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}/g
    },
    {
      id: 'stripe-key',
      label: 'Stripe live key',
      severity: 'high',
      re: /\b[sr]k_live_[A-Za-z0-9]{16,}(?![A-Za-z0-9])/g
    },
    {
      id: 'slack-token',
      label: 'Slack token',
      severity: 'high',
      re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g
    },
    {
      id: 'google-api-key',
      label: 'Google API key',
      severity: 'high',
      re: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g
    },
    {
      id: 'jwt',
      label: 'JSON Web Token',
      severity: 'medium',
      re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g
    },
    {
      id: 'bearer-token',
      label: 'Bearer token',
      severity: 'high',
      prefix: true,
      re: /(\bBearer\s+)([A-Za-z0-9._~+\/=-]{20,})/g,
      accept: function (v) {
        return !isPlaceholder(v);
      }
    },
    {
      id: 'url-password',
      label: 'Password in URL',
      severity: 'high',
      prefix: true,
      re: /(\b[a-z][a-z0-9+.-]{0,19}:\/\/[^\s:@\/]{1,64}:)([^\s@\/]{3,128})(?=@)/gi,
      accept: function (v) {
        return !isPlaceholder(v);
      }
    },
    {
      id: 'secret-assignment',
      label: 'Secret in an assignment',
      severity: 'medium',
      prefix: true,
      re: /(\b[\w.-]{0,40}(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|private[_-]?key|client[_-]?secret)[\w.-]{0,20}["']?\s*[:=]\s*["']?)([^\s"'`,;]{8,})/gi,
      accept: function (v) {
        // Needs a digit or symbol, which skips plain words and variable names.
        return !isPlaceholder(v) && /[^A-Za-z]/.test(v);
      }
    },
    {
      id: 'ssn',
      label: 'US Social Security number',
      severity: 'high',
      prefix: true,
      re: /(^|[^\d-])(\d{3}-\d{2}-\d{4})(?![\d-])/g,
      accept: function (v) {
        var a = v.slice(0, 3);
        return a !== '000' && a !== '666' && a[0] !== '9' && v.slice(4, 6) !== '00' && v.slice(7) !== '0000';
      }
    },
    {
      id: 'credit-card',
      label: 'Payment card number',
      severity: 'high',
      prefix: true,
      re: /(^|[^\d])((?:\d[ -]?){12,18}\d)(?!\d)/g,
      accept: function (v) {
        var digits = v.replace(/[ -]/g, '');
        if (digits.length < 13 || digits.length > 19) return false;
        if ('3456'.indexOf(digits[0]) === -1) return false;
        return luhnOk(digits);
      }
    },
    {
      id: 'email',
      label: 'Email address',
      severity: 'low',
      re: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,24}\b/g
    },
    {
      id: 'us-phone',
      label: 'US phone number',
      severity: 'medium',
      prefix: true,
      re: /(^|[^\d-])((?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4})(?![\d-])/g
    }
  ];

  // ---- scanning ---------------------------------------------------------

  function lineStarts(text) {
    var starts = [0];
    for (var i = 0; i < text.length; i++) {
      if (text.charCodeAt(i) === 10) starts.push(i + 1);
    }
    return starts;
  }

  function lineOf(starts, index) {
    var lo = 0;
    var hi = starts.length - 1;
    while (lo < hi) {
      var mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }

  function collect(text, opts) {
    var skip = {};
    ((opts && opts.ignore) || []).forEach(function (id) {
      skip[id] = true;
    });
    var out = [];
    DETECTORS.forEach(function (d, order) {
      if (skip[d.id]) return;
      var re = new RegExp(d.re.source, d.re.flags);
      var m;
      while ((m = re.exec(text)) !== null) {
        if (m[0].length === 0) {
          re.lastIndex++;
          continue;
        }
        var value;
        var start;
        if (d.prefix) {
          value = m[2];
          start = m.index + m[1].length;
        } else {
          value = m[0];
          start = m.index;
        }
        if (d.accept && !d.accept(value)) continue;
        out.push({
          id: d.id,
          label: d.label,
          severity: d.severity,
          start: start,
          end: start + value.length,
          match: value,
          order: order
        });
      }
    });
    return out;
  }

  // Overlaps: the more severe finding wins, then the longer one, then the
  // earlier detector. This is why a password inside a URL is reported as a
  // password, not as the email address next to it.
  function resolve(found) {
    var ranked = found.slice().sort(function (a, b) {
      return (
        SEVERITY[b.severity] - SEVERITY[a.severity] ||
        b.end - b.start - (a.end - a.start) ||
        a.order - b.order
      );
    });
    var kept = [];
    ranked.forEach(function (f) {
      for (var i = 0; i < kept.length; i++) {
        if (f.start < kept[i].end && kept[i].start < f.end) return;
      }
      kept.push(f);
    });
    return kept.sort(function (a, b) {
      return a.start - b.start;
    });
  }

  function scan(text, opts) {
    text = String(text == null ? '' : text);
    var found = resolve(collect(text, opts));
    var starts = lineStarts(text);
    found.forEach(function (f) {
      f.line = lineOf(starts, f.start);
      delete f.order;
    });
    return found;
  }

  // ---- output helpers ---------------------------------------------------

  function redact(text, findings, opts) {
    text = String(text == null ? '' : text);
    var style = (opts && opts.style) || 'label';
    var out = '';
    var pos = 0;
    (findings || [])
      .slice()
      .sort(function (a, b) {
        return a.start - b.start;
      })
      .forEach(function (f) {
        if (f.start < pos) return;
        out += text.slice(pos, f.start);
        out += style === 'block' ? '█'.repeat(Math.min(f.end - f.start, 12)) : '[REDACTED:' + f.id + ']';
        pos = f.end;
      });
    return out + text.slice(pos);
  }

  // Split text into plain and flagged pieces, for drawing highlights.
  function segments(text, findings) {
    text = String(text == null ? '' : text);
    var out = [];
    var pos = 0;
    (findings || [])
      .slice()
      .sort(function (a, b) {
        return a.start - b.start;
      })
      .forEach(function (f) {
        if (f.start < pos) return;
        if (f.start > pos) out.push({ text: text.slice(pos, f.start), finding: null });
        out.push({ text: text.slice(f.start, f.end), finding: f });
        pos = f.end;
      });
    if (pos < text.length) out.push({ text: text.slice(pos), finding: null });
    return out;
  }

  // Short form safe to show on screen: enough to recognise, not enough to use.
  function mask(value) {
    var s = String(value);
    if (s.indexOf('\n') !== -1) return s.split('\n')[0].slice(0, 12) + '…';
    if (s.length <= 8) return s.slice(0, 1) + '•'.repeat(s.length - 1);
    return s.slice(0, 3) + '…' + s.slice(-2);
  }

  function summarize(findings) {
    var s = { total: findings.length, high: 0, medium: 0, low: 0, byType: {} };
    findings.forEach(function (f) {
      s[f.severity]++;
      s.byType[f.id] = (s.byType[f.id] || 0) + 1;
    });
    return s;
  }

  return {
    scan: scan,
    redact: redact,
    segments: segments,
    mask: mask,
    summarize: summarize,
    detectors: DETECTORS.map(function (d) {
      return { id: d.id, label: d.label, severity: d.severity };
    })
  };
});
