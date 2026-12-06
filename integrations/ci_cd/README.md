# MalPDF DeepDetection — Production CLI, Folder Guard, SARIF 2.1.0 & Enterprise CI/CD

Torch-free ONNX-first command-line tools, continuous directory protection, OASIS SARIF 2.1.0 reporting, and turnkey CI/CD + Docker Compose deployment templates.

## 1. Unified CLI Entrypoints

All production guard commands run identically through either entrypoint:

```bash
malpdf <subcommand> ...
python -m malpdf.guard_cli <subcommand> ...
```

Default backend is `--backend auto`, which loads `ONNXMalPDFScannerEngine` (`production/models/pdf_transgraph_v4.onnx`) with zero `torch` dependency. Pass `--backend onnx` to require ONNX strictly or `--backend pytorch` for local PyTorch checkpoints.

### `guard-scan` — CI/CD Threat & Policy Gate

```bash
malpdf guard-scan docs/ incoming/report.pdf \
  --recursive \
  --json \
  --sarif malpdf.sarif \
  --fail-on-threat \
  --backend onnx
```

- Skips all symlinks (`path.is_symlink()`).
- Emits machine-readable JSON (`--json`) and/or OASIS SARIF 2.1.0 (`--sarif`).

### `disarm` — Fail-Closed CDR Sanitizer

```bash
malpdf disarm suspicious.pdf \
  -o clean.pdf \
  --mode full \
  --quarantine-dir ./quarantine \
  --json
```

Writes `-o <output.pdf>` atomically **only** when every fail-closed invariant passes:

1. `audit.is_sanitized` is `True` and `audit.quarantine_recommended` is `False`
2. `audit.original_pages > 0` and `audit.sanitized_pages == audit.original_pages`
3. `len(clean_bytes) > 0.8 * len(raw_bytes)`
4. `audit.text_integrity_verified` is `True`
5. Mandatory post-CDR neural rescan satisfies `post_scan.prediction_available is True` and `post_scan.verdict == "BENIGN"`

If any check fails (including password-locked PDFs without a valid `--password`), no clean file is written, the original PDF + `<sha256>.quarantine.json` are optionally written to `--quarantine-dir`, and the command exits `20`.

### `gateway-eml` — RFC 822 Email Attachment Sanitizer

```bash
malpdf gateway-eml inbound.eml \
  -o sanitized.eml \
  --quarantine-dir ./quarantine \
  --json
```

### `watch-dir` — Continuous Folder Guard

```bash
malpdf watch-dir \
  --inbox /data/inbox \
  --clean-out /data/clean \
  --quarantine-out /data/quarantine \
  --audit-log /data/audit/events.jsonl \
  --poll-seconds 1.0 \
  --backend onnx
```

Use `--once` for a single cron/batch pass or `--max-cycles N` for bounded polling.

**Safety invariants:**
- Resolves `inbox`, `clean-out`, and `quarantine-out` and refuses identical or nested folders (exit `2`).
- Skips symlinks in `inbox` without following or deleting them.
- Sanitizes every output filename via basename extraction and verifies containment (`is_relative_to`) before atomic writes.
- Routing policy:
  - `BENIGN` PDF -> copied intact to `clean-out`.
  - `MALICIOUS` PDF -> disarmed + post-CDR verified -> clean copy to `clean-out`, original to `quarantine-out`.
  - Password-locked / `UNAVAILABLE` / failed-CDR PDF -> original to `quarantine-out` + `<name>.quarantine.txt` notice; nothing written to `clean-out`.
  - `.eml` -> processed by `MailGatewayFilter` -> sanitized `.eml` to `clean-out`.
- Inbox source file is deleted **only** after verified output write(s) succeed.

---

## 2. Deterministic Exit Codes

| Exit Code | Meaning | Commands |
|---:|---|---|
| `0` | All scanned PDFs clean / CDR approved / processing succeeded | `guard-scan`, `disarm`, `gateway-eml`, `watch-dir` |
| `10` | At least one `MALICIOUS` PDF detected (precedence over `20`) | `guard-scan --fail-on-threat` |
| `20` | No malicious PDFs, but `>=1` `UNAVAILABLE` or password-locked PDF; or fail-closed CDR rejection | `guard-scan --fail-on-threat`, `disarm` |
| `2` | Usage error, missing input, refused symlink, overlapping watch directories, or I/O failure | All |

---

## 3. OASIS SARIF 2.1.0 Rules

Generated SARIF logs target schema `https://json.schemastore.org/sarif-2.1.0.json` (`version: "2.1.0"`) with `partialFingerprints.sha256` and forensic `properties` (`malware_probability`, `score_source`, `conformal`, `trigger_objects`):

- `MALPDF-001` (`error`): Neural malicious PDF detection (`PDF-TransGraph`)
- `MALPDF-002` (`warning`): Password-locked PDF policy block
- `MALPDF-003` (`warning`): Scan prediction unavailable
- `MALPDF-TAX-js_script_exec` (`T1059.007`): Embedded JavaScript
- `MALPDF-TAX-auto_open_trigger` (`T1204.002`): Automatic open/action trigger
- `MALPDF-TAX-obfuscated_payload` (`T1027`): Obfuscated JavaScript payload
- `MALPDF-TAX-buffer_loop_staging` (`T1203`): Loop / heap staging
- `MALPDF-TAX-active_form_or_exploit` (`T1203`): Active XFA form or reader exploit API
- `MALPDF-TAX-embedded_dropper_or_launch` (`T1027.009`): Embedded dropper or `/Launch`
- `MALPDF-TAX-suspicious_uri_redirect` (`T1566.002`): Suspicious URI redirect or `/SubmitForm`
- `MALPDF-TAX-structural_parser_evasion` (`T1027.006`): Structural/stream parser evasion

---

## 4. CI/CD & Enterprise Docker Stack

- **GitHub Actions:** Copy `integrations/ci_cd/github-actions-sarif.yml` into `.github/workflows/malpdf-sarif.yml`. Requires `security-events: write` for `github/codeql-action/upload-sarif@v3`.
- **GitLab CI:** Include `integrations/ci_cd/gitlab-ci.yml` from `.gitlab-ci.yml` to publish `malpdf.sarif` and `malpdf-report.json` as pipeline SAST artifacts.
- **Enterprise Docker Compose:**
  ```bash
  docker compose -f integrations/ci_cd/docker-compose.enterprise.yml up -d --build
  ```
  Exposes:
  - REST API & Web Dashboard (`production/Dockerfile`): `127.0.0.1:7860`
  - Inline SMTP Content-Filter Relay (`malpdf.daemons.smtp_relay`): `127.0.0.1:10025` -> upstream MTA `10026`
  - RFC 3507 ICAP Server (`malpdf.daemons.icap_server`): `127.0.0.1:1344`
  - Folder Guard (`malpdf watch-dir`): `/data/inbox` -> `/data/clean` & `/data/quarantine` + `/data/audit/events.jsonl`
