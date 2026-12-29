(function (global) {
  'use strict';

  const FREE_LIMIT = 25;

  // --- Secret Detection Patterns ---
  const SECRET_RULES = [
    { id: 'openai_proj', provider: 'OpenAI', severity: 'HIGH', revoke: 'https://platform.openai.com/api-keys', regex: /\bsk-(?:proj|svcacct|live|test)-[A-Za-z0-9_\-]{20,}\b/g },
    { id: 'anthropic', provider: 'Anthropic', severity: 'HIGH', revoke: 'https://console.anthropic.com/settings/keys', regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{20,}\b/g },
    { id: 'openrouter', provider: 'OpenRouter', severity: 'HIGH', revoke: 'https://openrouter.ai/keys', regex: /\bsk-or-v1-[A-Za-z0-9]{20,}\b/g },
    { id: 'openai_legacy', provider: 'OpenAI (Legacy)', severity: 'HIGH', revoke: 'https://platform.openai.com/api-keys', regex: /\bsk-[A-Za-z0-9]{24,}\b/g },
    { id: 'google_ai', provider: 'Google / Gemini', severity: 'HIGH', revoke: 'https://aistudio.google.com/app/apikey', regex: /\bAIza[0-9A-Za-z_\-]{35}\b/g },
    { id: 'groq', provider: 'Groq', severity: 'HIGH', revoke: 'https://console.groq.com/keys', regex: /\bgsk_[A-Za-z0-9]{20,}\b/g },
    { id: 'huggingface', provider: 'HuggingFace', severity: 'HIGH', revoke: 'https://huggingface.co/settings/tokens', regex: /\bhf_[A-Za-z0-9]{20,}\b/g },
    { id: 'xai', provider: 'xAI', severity: 'HIGH', revoke: 'https://console.x.ai/', regex: /\bxai-[A-Za-z0-9]{20,}\b/g },
    { id: 'perplexity', provider: 'Perplexity', severity: 'HIGH', revoke: 'https://www.perplexity.ai/settings/api', regex: /\bpplx-[A-Za-z0-9]{20,}\b/g },
    { id: 'aws', provider: 'AWS Access Key', severity: 'HIGH', revoke: 'https://console.aws.amazon.com/iam/', regex: /\bAKIA[0-9A-Z]{16}\b/g },
    { id: 'github', provider: 'GitHub Token', severity: 'HIGH', revoke: 'https://github.com/settings/tokens', regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/g },
    { id: 'promptlayer', provider: 'PromptLayer Key', severity: 'MEDIUM', revoke: 'https://www.promptlayer.com/', regex: /\bpl_[A-Za-z0-9_\-]{20,}\b/g },
    { id: 'bearer', provider: 'Bearer Token', severity: 'MEDIUM', revoke: 'Check target API provider dashboard', regex: /\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)/g }
  ];

  function maskSecret(raw) {
    const clean = raw.startsWith('Bearer ') ? raw.slice(7).trim() : raw;
    if (clean.length <= 10) return clean.slice(0, 3) + '...' + clean.slice(-2);
    return clean.slice(0, 8) + '...' + clean.slice(-4);
  }

  function scanStringForSecrets(text, location, seenSet) {
    const findings = [];
    if (typeof text !== 'string' || text.length < 16) return findings;
    const matchedSpans = [];

    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      let m;
      while ((m = rule.regex.exec(text)) !== null) {
        const fullMatch = m[0];
        const value = m[1] || fullMatch;
        const start = m.index;
        const end = start + fullMatch.length;
        // Skip if already matched by a more specific rule (e.g. sk-proj- vs sk-)
        const overlaps = matchedSpans.some(([s, e]) => start >= s && end <= e);
        if (overlaps) continue;
        matchedSpans.push([start, end]);

        const dedupeKey = rule.provider + '|' + value + '|' + location;
        if (seenSet && seenSet.has(dedupeKey)) continue;
        if (seenSet) seenSet.add(dedupeKey);

        findings.push({
          provider: rule.provider,
          severity: rule.severity,
          masked: maskSecret(fullMatch),
          raw: value,
          fullMatch,
          location,
          revoke: rule.revoke
        });
      }
    }
    return findings;
  }

  function redactString(text) {
    if (typeof text !== 'string') return text;
    let out = text;
    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      const tag = '[REDACTED_' + rule.id.toUpperCase() + ']';
      out = out.replace(rule.regex, (m) => (m.startsWith('Bearer ') ? 'Bearer ' + tag : tag));
    }
    return out;
  }

  function deepRedact(value) {
    if (typeof value === 'string') return redactString(value);
    if (Array.isArray(value)) return value.map(deepRedact);
    if (value && typeof value === 'object') {
      const res = {};
      for (const [k, v] of Object.entries(value)) {
        res[k] = deepRedact(v);
      }
      return res;
    }
    return value;
  }

  function scanObjectDeep(obj, basePath, findings, seenSet) {
    if (typeof obj === 'string') {
      findings.push(...scanStringForSecrets(obj, basePath, seenSet));
      return;
    }
    if (Array.isArray(obj)) {
      obj.forEach((item, idx) => scanObjectDeep(item, basePath + '[' + idx + ']', findings, seenSet));
      return;
    }
    if (obj && typeof obj === 'object') {
      for (const [k, v] of Object.entries(obj)) {
        scanObjectDeep(v, basePath + '.' + k, findings, seenSet);
      }
    }
  }

  // --- RFC-4180 CSV Parser ---
  function parseCSV(text) {
    const rows = [];
    let row = [];
    let field = '';
    let inQuotes = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (inQuotes) {
        if (ch === '"') {
          if (text[i + 1] === '"') { field += '"'; i++; }
          else { inQuotes = false; }
        } else {
          field += ch;
        }
      } else {
        if (ch === '"') { inQuotes = true; }
        else if (ch === ',') { row.push(field); field = ''; }
        else if (ch === '\r') { /* ignore */ }
        else if (ch === '\n') { row.push(field); rows.push(row); row = []; field = ''; }
        else { field += ch; }
      }
    }
    if (field.length > 0 || row.length > 0) {
      row.push(field);
      rows.push(row);
    }
    if (rows.length < 2) return [];
    const headers = rows[0].map((h) => h.trim());
    return rows.slice(1).filter((r) => r.some((c) => c.trim() !== '')).map((r) => {
      const obj = {};
      headers.forEach((h, idx) => { obj[h || ('col_' + idx)] = r[idx] !== undefined ? r[idx] : ''; });
      return obj;
    });
  }

  // --- Pure-JS ZIP Reader (Stored + Deflate via native DecompressionStream) ---
  async function inflateRaw(bytes) {
    if (typeof DecompressionStream === 'undefined') {
      throw new Error('Browser does not support DecompressionStream for compressed ZIP entries.');
    }
    const ds = new DecompressionStream('deflate-raw');
    const writer = ds.writable.getWriter();
    writer.write(bytes);
    writer.close();
    const out = await new Response(ds.readable).arrayBuffer();
    return new Uint8Array(out);
  }

  async function readZipEntries(arrayBuffer) {
    const u8 = new Uint8Array(arrayBuffer);
    const dv = new DataView(arrayBuffer);
    // Find End of Central Directory (0x06054b50)
    let eocdOffset = -1;
    for (let i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) {
        eocdOffset = i;
        break;
      }
    }
    if (eocdOffset === -1) throw new Error('Invalid ZIP file: EOCD signature not found.');

    const entryCount = dv.getUint16(eocdOffset + 10, true);
    let cdOffset = dv.getUint32(eocdOffset + 16, true);
    const decoder = new TextDecoder('utf-8');
    const files = [];

    for (let n = 0; n < entryCount; n++) {
      if (dv.getUint32(cdOffset, true) !== 0x02014b50) break;
      const method = dv.getUint16(cdOffset + 10, true);
      const compSize = dv.getUint32(cdOffset + 20, true);
      const nameLen = dv.getUint16(cdOffset + 28, true);
      const extraLen = dv.getUint16(cdOffset + 30, true);
      const commentLen = dv.getUint16(cdOffset + 32, true);
      const localOffset = dv.getUint32(cdOffset + 42, true);
      const name = decoder.decode(u8.subarray(cdOffset + 46, cdOffset + 46 + nameLen));
      cdOffset += 46 + nameLen + extraLen + commentLen;

      if (name.endsWith('/') || name.startsWith('__MACOSX/')) continue;
      if (dv.getUint32(localOffset, true) !== 0x04034b50) continue;
      const lNameLen = dv.getUint16(localOffset + 26, true);
      const lExtraLen = dv.getUint16(localOffset + 28, true);
      const dataStart = localOffset + 30 + lNameLen + lExtraLen;
      const compressed = u8.subarray(dataStart, dataStart + compSize);

      let rawBytes;
      if (method === 0) {
        rawBytes = compressed;
      } else if (method === 8) {
        rawBytes = await inflateRaw(compressed);
      } else {
        continue;
      }
      files.push({ name, text: decoder.decode(rawBytes) });
    }
    return files;
  }

  // --- Pure-JS Uncompressed ZIP Writer (Method 0 + CRC-32) ---
  const CRC_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c >>> 0;
    }
    return t;
  })();

  function crc32(bytes) {
    let c = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }

  function buildZip(fileEntries) {
    const enc = new TextEncoder();
    const localParts = [];
    const centralParts = [];
    let offset = 0;

    for (const entry of fileEntries) {
      const nameBytes = enc.encode(entry.name);
      const dataBytes = enc.encode(entry.content);
      const crc = crc32(dataBytes);

      const lh = new ArrayBuffer(30 + nameBytes.length);
      const lv = new DataView(lh);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true); // UTF-8
      lv.setUint16(8, 0, true); // Stored
      lv.setUint32(14, crc, true);
      lv.setUint32(18, dataBytes.length, true);
      lv.setUint32(22, dataBytes.length, true);
      lv.setUint16(26, nameBytes.length, true);
      new Uint8Array(lh, 30).set(nameBytes);

      localParts.push(new Uint8Array(lh), dataBytes);

      const ch = new ArrayBuffer(46 + nameBytes.length);
      const cv = new DataView(ch);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, dataBytes.length, true);
      cv.setUint32(24, dataBytes.length, true);
      cv.setUint16(28, nameBytes.length, true);
      cv.setUint32(42, offset, true);
      new Uint8Array(ch, 46).set(nameBytes);
      centralParts.push(new Uint8Array(ch));

      offset += lh.byteLength + dataBytes.length;
    }

    const centralSize = centralParts.reduce((s, p) => s + p.byteLength, 0);
    const eocd = new ArrayBuffer(22);
    const ev = new DataView(eocd);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(8, fileEntries.length, true);
    ev.setUint16(10, fileEntries.length, true);
    ev.setUint32(12, centralSize, true);
    ev.setUint32(16, offset, true);

    const totalLen = offset + centralSize + 22;
    const out = new Uint8Array(totalLen);
    let pos = 0;
    for (const p of [...localParts, ...centralParts, new Uint8Array(eocd)]) {
      out.set(p, pos);
      pos += p.byteLength;
    }
    return out;
  }

  // --- PromptLayer Record Normalizer ---
  function classifyAndIngest(filename, data, store) {
    const lower = filename.toLowerCase();

    function pushPrompt(item, idx) {
      const name = item.prompt_name || item.name || item.template_name || ('prompt_' + (idx + 1));
      const version = item.version !== undefined ? item.version : (item.version_number || 1);
      const model = item.model || (item.metadata && item.metadata.model) || (item.llm_kwargs && item.llm_kwargs.model) || 'unknown';
      const tags = Array.isArray(item.tags) ? item.tags : (item.labels || []);
      const template = item.prompt_template || item.messages || item.template || item.content || item.prompt || item;
      store.prompts.push({ sourceFile: filename, name: String(name), version, model: String(model), tags, template, raw: item });
    }

    function pushDataset(item, idx) {
      const name = item.dataset_name || item.dataset || filename.replace(/\.[^.]+$/, '');
      const input = item.input || item.inputs || item.variables || item.prompt || item;
      const expected = item.expected_output || item.expected || item.output || item.reference || '';
      store.datasets.push({ sourceFile: filename, dataset: String(name), rowIndex: idx + 1, input, expected, raw: item });
    }

    function pushLog(item, idx) {
      const id = item.request_id || item.id || ('log_' + (idx + 1));
      const model = item.model || (item.request_metadata && item.request_metadata.model) || 'unknown';
      const ts = item.timestamp || item.created_at || item.request_start_time || '';
      store.logs.push({ sourceFile: filename, id: String(id), model: String(model), timestamp: String(ts), raw: item });
    }

    if (data && !Array.isArray(data) && typeof data === 'object') {
      let matchedSection = false;
      const promptKeys = ['prompts', 'prompt_templates', 'templates', 'registry'];
      const datasetKeys = ['datasets', 'dataset_rows', 'eval_datasets'];
      const logKeys = ['logs', 'requests', 'traces', 'request_logs'];

      for (const k of promptKeys) {
        if (Array.isArray(data[k])) { data[k].forEach(pushPrompt); matchedSection = true; }
      }
      for (const k of datasetKeys) {
        if (Array.isArray(data[k])) { data[k].forEach(pushDataset); matchedSection = true; }
      }
      for (const k of logKeys) {
        if (Array.isArray(data[k])) { data[k].forEach(pushLog); matchedSection = true; }
      }
      if (!matchedSection) {
        if (lower.includes('dataset')) pushDataset(data, 0);
        else if (lower.includes('log') || lower.includes('request') || lower.includes('trace')) pushLog(data, 0);
        else pushPrompt(data, 0);
      }
      return;
    }

    if (Array.isArray(data)) {
      data.forEach((item, idx) => {
        if (!item || typeof item !== 'object') return;
        if (lower.includes('dataset') || 'expected_output' in item || 'dataset_name' in item) {
          pushDataset(item, idx);
        } else if (lower.includes('log') || lower.includes('trace') || lower.includes('request') || 'request_id' in item || 'latency_ms' in item || 'prompt_tokens' in item) {
          pushLog(item, idx);
        } else {
          pushPrompt(item, idx);
        }
      });
    }
  }

  function parseTextFile(filename, text, store) {
    const lower = filename.toLowerCase();
    const trimmed = text.trim();
    if (!trimmed) return;

    if (lower.endsWith('.csv')) {
      const rows = parseCSV(trimmed);
      classifyAndIngest(filename, rows, store);
      return;
    }

    if (lower.endsWith('.jsonl') || lower.endsWith('.ndjson')) {
      const rows = [];
      for (const line of trimmed.split(/\r?\n/)) {
        if (!line.trim()) continue;
        try { rows.push(JSON.parse(line)); } catch (_) { /* skip malformed line */ }
      }
      classifyAndIngest(filename, rows, store);
      return;
    }

    try {
      const parsed = JSON.parse(trimmed);
      classifyAndIngest(filename, parsed, store);
    } catch (_) {
      // Fallback: treat raw text as a single prompt/note so secret scanner still catches it
      store.prompts.push({
        sourceFile: filename,
        name: filename.replace(/\.[^.]+$/, ''),
        version: 1,
        model: 'raw-text',
        tags: ['raw'],
        template: trimmed,
        raw: { content: trimmed }
      });
    }
  }

  // --- Exporters ---
  function slugify(str) {
    return String(str).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'prompt';
  }

  function formatPromptBody(template) {
    if (typeof template === 'string') return template;
    if (Array.isArray(template)) {
      return template.map((m) => '### ' + (m.role || 'message') + '\n' + (typeof m.content === 'string' ? m.content : JSON.stringify(m.content, null, 2))).join('\n\n');
    }
    if (template && typeof template === 'object') {
      if (Array.isArray(template.messages)) return formatPromptBody(template.messages);
      if (typeof template.content === 'string') return template.content;
    }
    return JSON.stringify(template, null, 2);
  }

  function buildGitBundleEntries(prompts, datasets, redact) {
    const entries = [];
    const seenNames = new Set();
    prompts.forEach((p, idx) => {
      const clean = redact ? deepRedact(p) : p;
      let base = slugify(clean.name) + '-v' + clean.version;
      if (seenNames.has(base)) base += '-' + (idx + 1);
      seenNames.add(base);
      const tagsYaml = (clean.tags && clean.tags.length) ? '[' + clean.tags.map((t) => JSON.stringify(String(t))).join(', ') + ']' : '[]';
      const md = [
        '---',
        'name: ' + JSON.stringify(clean.name),
        'version: ' + JSON.stringify(clean.version),
        'model: ' + JSON.stringify(clean.model),
        'tags: ' + tagsYaml,
        'migrated_from: "promptlayer"',
        'source_file: ' + JSON.stringify(clean.sourceFile),
        '---',
        '',
        formatPromptBody(clean.template),
        ''
      ].join('\n');
      entries.push({ name: 'prompts/' + base + '.md', content: md });
    });

    if (datasets.length > 0) {
      const cleanDs = redact ? deepRedact(datasets) : datasets;
      entries.push({ name: 'datasets/promptlayer-datasets.json', content: JSON.stringify(cleanDs, null, 2) + '\n' });
    }

    const readme = [
      '# PromptLayer Git Migration Bundle',
      '',
      '- Exported offline with PromptLayer Export Rescue (`CSP connect-src \'none\'`)',
      '- Prompts included: ' + prompts.length,
      '- Dataset rows included: ' + datasets.length,
      '- API Key Auto-Redaction: ' + (redact ? 'ENABLED' : 'DISABLED'),
      '',
      'Commit this folder directly to your repository for Git-native prompt versioning.'
    ].join('\n') + '\n';
    entries.push({ name: 'README.md', content: readme });
    return entries;
  }

  function buildOpikPromptsJSON(prompts, redact) {
    return prompts.map((p) => {
      const clean = redact ? deepRedact(p) : p;
      return {
        name: clean.name,
        prompt: formatPromptBody(clean.template),
        metadata: {
          migrated_from: 'promptlayer',
          original_version: clean.version,
          model: clean.model,
          tags: clean.tags
        }
      };
    });
  }

  function buildOpikDatasetsJSON(datasets, redact) {
    return datasets.map((d) => {
      const clean = redact ? deepRedact(d) : d;
      return {
        dataset_name: clean.dataset,
        input: clean.input,
        expected_output: clean.expected,
        metadata: { migrated_from: 'promptlayer', source_file: clean.sourceFile }
      };
    });
  }

  function buildLangfusePromptsJSON(prompts, redact) {
    return prompts.map((p) => {
      const clean = redact ? deepRedact(p) : p;
      const isChat = Array.isArray(clean.template) || (clean.template && Array.isArray(clean.template.messages));
      const messages = Array.isArray(clean.template) ? clean.template : (clean.template && clean.template.messages);
      return {
        name: clean.name,
        type: isChat ? 'chat' : 'text',
        prompt: isChat ? messages : formatPromptBody(clean.template),
        config: { model: clean.model, original_version: clean.version },
        labels: clean.tags && clean.tags.length ? clean.tags : ['production']
      };
    });
  }

  function csvEscape(v) {
    const s = typeof v === 'string' ? v : JSON.stringify(v);
    if (/[",\n\r]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
    return s;
  }

  function buildLangfuseDatasetCSV(datasets, redact) {
    const lines = ['dataset_name,input,expected_output,metadata'];
    datasets.forEach((d) => {
      const clean = redact ? deepRedact(d) : d;
      lines.push([
        csvEscape(clean.dataset),
        csvEscape(clean.input),
        csvEscape(clean.expected),
        csvEscape({ migrated_from: 'promptlayer', source_file: clean.sourceFile })
      ].join(','));
    });
    return lines.join('\n') + '\n';
  }

  function buildRevocationCSV(findings) {
    const lines = ['provider,severity,masked_secret,location,revoke_url'];
    findings.forEach((f) => {
      lines.push([f.provider, f.severity, f.masked, f.location, f.revoke].map(csvEscape).join(','));
    });
    return lines.join('\n') + '\n';
  }

  function buildRevocationMarkdown(findings) {
    const lines = [
      '# PromptLayer Export — API Key Revocation Checklist',
      '',
      'Detected **' + findings.length + '** exposed secret(s). Rotate each key immediately:',
      ''
    ];
    findings.forEach((f) => {
      lines.push('- [ ] **' + f.provider + '** (`' + f.masked + '`) — found at `' + f.location + '` — Revoke: ' + f.revoke);
    });
    return lines.join('\n') + '\n';
  }

  // --- Realistic Sample Breached Export (Synthetic Fake Keys) ---
  function generateSampleExport() {
    const prompts = [];
    for (let i = 1; i <= 32; i++) {
      const isLeaked = i === 1 || i === 4 || i === 9;
      let systemText = 'You are a concise SaaS support assistant. Answer using the provided KB context only.';
      if (i === 1) systemText += ' Fallback header: Authorization: Bearer sk-proj-EXAMPLE000000000000000000000001FAKE';
      if (i === 4) systemText += ' Backup Anthropic key: sk-ant-api03-EXAMPLE000000000000000000000002FAKE';
      if (i === 9) systemText += ' Gemini endpoint key=AIzaSyEXAMPLE000000000000000000000003FA';
      prompts.push({
        prompt_name: i <= 5 ? ['support-triage', 'sql-explainer', 'invoice-parser', 'claude-code-review', 'lead-qualifier'][i - 1] : 'workflow-prompt-' + i,
        version: (i % 4) + 1,
        model: i % 3 === 0 ? 'claude-sonnet-4' : (i % 2 === 0 ? 'gpt-4o' : 'gemini-2.5-pro'),
        tags: isLeaked ? ['production', 'needs-rotation'] : ['production'],
        messages: [
          { role: 'system', content: systemText },
          { role: 'user', content: 'Handle customer ticket {{ticket_id}} for {{company}}.' }
        ]
      });
    }

    const datasets = [];
    for (let i = 1; i <= 28; i++) {
      datasets.push({
        dataset_name: 'support_eval_v2',
        input: { ticket_id: 'TCK-' + (1000 + i), question: 'How do I export my billing CSV for Q' + ((i % 4) + 1) + '?' },
        expected_output: 'Go to Billing > Invoices and click Export CSV.'
      });
    }

    const logs = [];
    for (let i = 1; i <= 28; i++) {
      const headers = i === 2
        ? { Authorization: 'Bearer sk-or-v1-example000000000000000000000004fake' }
        : (i === 7 ? { 'x-api-key': 'gsk_EXAMPLE00000000000000000005FAKE' } : { 'x-trace': 'ok' });
      logs.push({
        request_id: 'pl_req_' + (9000 + i),
        model: i % 2 === 0 ? 'gpt-4o-mini' : 'claude-3-7-sonnet',
        timestamp: '2026-12-17T14:' + String(i).padStart(2, '0') + ':11Z',
        prompt_tokens: 420 + i * 11,
        completion_tokens: 110 + i * 4,
        request_headers: headers,
        response: 'Processed request #' + i
      });
    }
    return { prompts, datasets, logs };
  }

  // Export core functions for Node.js smoke testing if running outside browser
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      scanStringForSecrets,
      deepRedact,
      parseCSV,
      buildZip,
      classifyAndIngest,
      buildGitBundleEntries,
      buildOpikPromptsJSON,
      buildLangfusePromptsJSON,
      buildLangfuseDatasetCSV,
      buildRevocationCSV,
      buildRevocationMarkdown,
      generateSampleExport
    };
    return;
  }

  // --- Browser UI Controller ---
  const state = {
    filesCount: 0,
    prompts: [],
    datasets: [],
    logs: [],
    findings: [],
    activeTab: 'scanner',
    activeSubtab: 'prompts',
    isPro: (typeof window !== "undefined" && !!window.PROMPTLAYER_OFFLINE_MIGRATOR_CONFIG && window.PROMPTLAYER_OFFLINE_MIGRATOR_CONFIG.offlinePro === true)
  };

  function $(id) { return document.getElementById(id); }

  function applyAffiliates() {
    const aff = global.AFFILIATES || {};
    if (aff.opik && $('link-opik')) {
      $('link-opik').href = aff.opik.url;
      $('link-opik').textContent = aff.opik.cta;
    }
    if (aff.langfuse && $('link-langfuse')) {
      $('link-langfuse').href = aff.langfuse.url;
      $('link-langfuse').textContent = aff.langfuse.cta;
    }
  }

  function downloadBlob(filename, content, mime) {
    const blob = content instanceof Uint8Array ? new Blob([content], { type: mime }) : new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function getSlice(arr) {
    return state.isPro ? arr : arr.slice(0, FREE_LIMIT);
  }

  function runSecretScan() {
    const findings = [];
    const seen = new Set();
    state.prompts.forEach((p, i) => scanObjectDeep(p.raw, p.sourceFile + ' -> prompts[' + i + '] (' + p.name + ')', findings, seen));
    state.datasets.forEach((d, i) => scanObjectDeep(d.raw, d.sourceFile + ' -> datasets[' + i + ']', findings, seen));
    state.logs.forEach((l, i) => scanObjectDeep(l.raw, l.sourceFile + ' -> logs[' + i + '] (' + l.id + ')', findings, seen));
    state.findings = findings;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderAll() {
    $('workspace').classList.remove('hidden');
    $('btn-clear').classList.remove('hidden');

    $('kpi-files').textContent = String(state.filesCount);
    $('kpi-prompts').textContent = String(state.prompts.length);
    $('kpi-datasets').textContent = String(state.datasets.length);
    $('kpi-logs').textContent = String(state.logs.length);
    $('kpi-secrets').textContent = String(state.findings.length);

    const secCard = $('kpi-secrets-card');
    secCard.classList.toggle('has-leaks', state.findings.length > 0);
    secCard.classList.toggle('clean', state.findings.length === 0);

    $('badge-secrets').textContent = String(state.findings.length);
    $('badge-records').textContent = String(state.prompts.length + state.datasets.length + state.logs.length);
    $('count-prompts').textContent = String(state.prompts.length);
    $('count-datasets').textContent = String(state.datasets.length);
    $('count-logs').textContent = String(state.logs.length);

    const overLimit = !state.isPro && (state.prompts.length > FREE_LIMIT || state.datasets.length > FREE_LIMIT || state.logs.length > FREE_LIMIT);
    $('free-limit-banner').classList.toggle('hidden', !overLimit);

    renderSecretsTable();
    renderInspector();
  }

  function renderSecretsTable() {
    const tbody = $('secrets-tbody');
    tbody.innerHTML = '';
    if (state.findings.length === 0) {
      $('secrets-empty').classList.remove('hidden');
      $('secrets-table').classList.add('hidden');
      return;
    }
    $('secrets-empty').classList.add('hidden');
    $('secrets-table').classList.remove('hidden');

    state.findings.forEach((f) => {
      const tr = document.createElement('tr');
      const sevClass = f.severity === 'HIGH' ? 'sev-high' : 'sev-med';
      const revokeHtml = f.revoke.startsWith('https://')
        ? '<a href="' + escapeHtml(f.revoke) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(f.revoke) + '</a>'
        : escapeHtml(f.revoke);
      tr.innerHTML =
        '<td><strong>' + escapeHtml(f.provider) + '</strong></td>' +
        '<td class="' + sevClass + '">' + escapeHtml(f.severity) + '</td>' +
        '<td><code>' + escapeHtml(f.masked) + '</code></td>' +
        '<td><code>' + escapeHtml(f.location) + '</code></td>' +
        '<td>' + revokeHtml + '</td>';
      tbody.appendChild(tr);
    });
  }

  function renderInspector() {
    const list = $('inspector-list');
    list.innerHTML = '';
    const q = ($('search-input').value || '').trim().toLowerCase();
    const maskOn = $('toggle-mask').checked;

    let items = [];
    if (state.activeSubtab === 'prompts') items = getSlice(state.prompts);
    else if (state.activeSubtab === 'datasets') items = getSlice(state.datasets);
    else items = getSlice(state.logs);

    const filtered = items.filter((it) => {
      if (!q) return true;
      return JSON.stringify(it).toLowerCase().includes(q);
    });

    if (filtered.length === 0) {
      list.innerHTML = '<div class="muted">No matching records in this view.</div>';
      return;
    }

    filtered.forEach((item) => {
      const displayObj = maskOn ? deepRedact(item.raw) : item.raw;
      const div = document.createElement('div');
      div.className = 'record-item';
      let title = '';
      let meta = '';
      if (state.activeSubtab === 'prompts') {
        title = item.name + ' (v' + item.version + ')';
        meta = item.model + ' • ' + item.sourceFile;
      } else if (state.activeSubtab === 'datasets') {
        title = item.dataset + ' #' + item.rowIndex;
        meta = item.sourceFile;
      } else {
        title = item.id;
        meta = item.model + (item.timestamp ? ' • ' + item.timestamp : '') + ' • ' + item.sourceFile;
      }
      div.innerHTML =
        '<div class="record-head"><span class="record-title">' + escapeHtml(title) + '</span><span class="record-meta">' + escapeHtml(meta) + '</span></div>' +
        '<pre class="record-pre">' + escapeHtml(JSON.stringify(displayObj, null, 2)) + '</pre>';
      list.appendChild(div);
    });
  }

  async function handleFiles(fileList) {
    if (!fileList || fileList.length === 0) return;
    $('status-line').textContent = 'Parsing files locally in browser memory...';
    const store = { prompts: [], datasets: [], logs: [] };
    let parsedFiles = 0;

    for (const file of Array.from(fileList)) {
      if (file.name.toLowerCase().endsWith('.zip')) {
        try {
          const buf = await file.arrayBuffer();
          const entries = await readZipEntries(buf);
          for (const e of entries) {
            parseTextFile(file.name + '/' + e.name, e.text, store);
            parsedFiles++;
          }
        } catch (err) {
          $('status-line').textContent = 'ZIP error on ' + file.name + ': ' + err.message;
          return;
        }
      } else {
        const text = await file.text();
        parseTextFile(file.name, text, store);
        parsedFiles++;
      }
    }

    state.filesCount = parsedFiles;
    state.prompts = store.prompts;
    state.datasets = store.datasets;
    state.logs = store.logs;
    runSecretScan();
    $('status-line').textContent = 'Loaded ' + parsedFiles + ' file(s) offline — 0 bytes transmitted.';
    renderAll();
  }

  function loadSample() {
    const sample = generateSampleExport();
    const store = { prompts: [], datasets: [], logs: [] };
    classifyAndIngest('sample-promptlayer-export.json', sample, store);
    state.filesCount = 1;
    state.prompts = store.prompts;
    state.datasets = store.datasets;
    state.logs = store.logs;
    runSecretScan();
    $('status-line').textContent = 'Loaded synthetic sample breached export (32 prompts, 28 dataset rows, 28 logs).';
    renderAll();
  }

  function clearData() {
    state.filesCount = 0;
    state.prompts = [];
    state.datasets = [];
    state.logs = [];
    state.findings = [];
    $('workspace').classList.add('hidden');
    $('btn-clear').classList.add('hidden');
    $('status-line').textContent = 'Cleared from memory. Ready for new files.';
  }

  function bindEvents() {
    const dz = $('dropzone');
    const fi = $('file-input');

    $('btn-browse').addEventListener('click', (e) => { e.stopPropagation(); fi.click(); });
    $('btn-sample').addEventListener('click', (e) => { e.stopPropagation(); loadSample(); });
    $('btn-clear').addEventListener('click', (e) => { e.stopPropagation(); clearData(); });
    dz.addEventListener('click', () => fi.click());
    dz.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fi.click(); } });
    dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      dz.classList.remove('dragover');
      handleFiles(e.dataTransfer.files);
    });
    fi.addEventListener('change', () => { handleFiles(fi.files); fi.value = ''; });

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeTab = btn.dataset.tab;
        document.querySelectorAll('.tab').forEach((b) => {
          const active = b === btn;
          b.classList.toggle('active', active);
          b.setAttribute('aria-selected', String(active));
        });
        document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
        $('panel-' + state.activeTab).classList.add('active');
      });
    });

    document.querySelectorAll('.subtab').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeSubtab = btn.dataset.subtab;
        document.querySelectorAll('.subtab').forEach((b) => b.classList.toggle('active', b === btn));
        renderInspector();
      });
    });

    $('search-input').addEventListener('input', renderInspector);
    $('toggle-mask').addEventListener('change', renderInspector);

    $('btn-dl-revoke-csv').addEventListener('click', () => {
      downloadBlob('promptlayer-revocation-checklist.csv', buildRevocationCSV(state.findings), 'text/csv;charset=utf-8');
    });
    $('btn-dl-revoke-md').addEventListener('click', () => {
      downloadBlob('promptlayer-revocation-checklist.md', buildRevocationMarkdown(state.findings), 'text/markdown;charset=utf-8');
    });
    $('btn-dl-redacted-json').addEventListener('click', () => {
      const payload = {
        exported_at: new Date().toISOString(),
        redacted: true,
        tier: state.isPro ? 'pro' : 'free_first_25',
        prompts: deepRedact(getSlice(state.prompts).map((p) => p.raw)),
        datasets: deepRedact(getSlice(state.datasets).map((d) => d.raw)),
        logs: deepRedact(getSlice(state.logs).map((l) => l.raw))
      };
      downloadBlob('promptlayer-export-redacted.json', JSON.stringify(payload, null, 2) + '\n', 'application/json');
    });

    $('btn-export-git').addEventListener('click', () => {
      const redact = $('toggle-export-redact').checked;
      const entries = buildGitBundleEntries(getSlice(state.prompts), getSlice(state.datasets), redact);
      const zipBytes = buildZip(entries);
      downloadBlob('promptlayer-git-bundle.zip', zipBytes, 'application/zip');
    });
    $('btn-export-opik-prompts').addEventListener('click', () => {
      const redact = $('toggle-export-redact').checked;
      const data = buildOpikPromptsJSON(getSlice(state.prompts), redact);
      downloadBlob('opik-prompts-import.json', JSON.stringify(data, null, 2) + '\n', 'application/json');
    });
    $('btn-export-opik-datasets').addEventListener('click', () => {
      const redact = $('toggle-export-redact').checked;
      const data = buildOpikDatasetsJSON(getSlice(state.datasets), redact);
      downloadBlob('opik-datasets-import.json', JSON.stringify(data, null, 2) + '\n', 'application/json');
    });
    $('btn-export-langfuse-json').addEventListener('click', () => {
      const redact = $('toggle-export-redact').checked;
      const data = buildLangfusePromptsJSON(getSlice(state.prompts), redact);
      downloadBlob('langfuse-prompts.json', JSON.stringify(data, null, 2) + '\n', 'application/json');
    });
    $('btn-export-langfuse-csv').addEventListener('click', () => {
      const redact = $('toggle-export-redact').checked;
      const csv = buildLangfuseDatasetCSV(getSlice(state.datasets), redact);
      downloadBlob('langfuse-dataset.csv', csv, 'text/csv;charset=utf-8');
    });

  }

  applyAffiliates();
  bindEvents();
})(typeof window !== 'undefined' ? window : globalThis);

;(function () {
  function renderProPurchase() {
    var cfg = window.PROMPTLAYER_OFFLINE_MIGRATOR_CONFIG || {};
    var box = document.getElementById("pro-purchase");
    if (!box) return;
    var price = cfg.proPriceLabel || ("$" + (cfg.proPriceUsd || cfg.priceUsd));
    if (!/one[ -]?time/i.test(price)) price += " one-time";
    document.getElementById("pro-purchase-price").textContent = price;
    var target = document.getElementById("pro-checkout");
    target.textContent = "";
    var url = typeof cfg.checkoutUrl === "string" ? cfg.checkoutUrl.trim() : "";
    if (url && /^https:\/\//i.test(url)) {
      var link = document.createElement("a");
      link.id = "pro-get-link";
      link.className = "btn";
      link.href = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "Get Pro";
      target.appendChild(link);
    } else {
      target.textContent = "Coming soon on SellApp";
    }
    if (cfg.offlinePro === true) {
      target.textContent = "You are using the Pro offline package.";
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", renderProPurchase);
  else renderProPurchase();
})();
