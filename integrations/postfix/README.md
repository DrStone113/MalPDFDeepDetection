# Postfix Inline SMTP Content-Filter Integration

`malpdf.daemons.smtp_relay` runs a live RFC 5321 ESMTP content-filter relay that inspects every PDF attachment with **PDF-TransGraph v4.2** (ONNX Runtime first, torch-free) and applies fail-closed Content Disarm & Reconstruction (CDR) before reinjecting clean mail into Postfix.

## Mail Flow

```text
Internet / MUA
     |
     v  (TCP 25 / 587)
Postfix smtpd  ──(content_filter)──>  malpdf-smtp-relay (127.0.0.1:10025)
                                             │
                                             ├─ CLEAN      -> prepend X-MalPDF-* headers -> relay
                                             ├─ DISARMED   -> quarantine original + replace with verified CDR PDF -> relay
                                             ├─ QUARANTINED (fail-closed / locked) -> replace with notice or 554 reject
                                             └─ Upstream down -> 451 4.3.0 (Postfix retries; zero silent drops)
                                             │
                                             v  (TCP 10026)
                                      Postfix reinjection smtpd (-o content_filter=) -> Local / Relay Delivery
```

## 1. Start the MalPDF SMTP Relay

Disarm-and-relay mode (default):

```bash
python -m malpdf.daemons.smtp_relay \
  --listen-host 127.0.0.1 \
  --listen-port 10025 \
  --upstream-host 127.0.0.1 \
  --upstream-port 10026 \
  --mode disarm-relay \
  --quarantine-dir /var/spool/malpdf/quarantine \
  --max-message-bytes 26214400
```

Strict reject mode (returns `554 5.7.1 Malicious or locked PDF rejected by MalPDF policy` without relaying):

```bash
python -m malpdf.daemons.smtp_relay \
  --listen-host 127.0.0.1 \
  --listen-port 10025 \
  --upstream-host 127.0.0.1 \
  --upstream-port 10026 \
  --mode reject
```

Use `--backend pytorch` only when ONNX Runtime or `production/models/pdf_transgraph_v4.onnx` is unavailable.

## 2. Configure Postfix

1. Append [master.cf.snippet](./master.cf.snippet) to `/etc/postfix/master.cf`.
2. Add the content filter hook to `/etc/postfix/main.cf`:

```ini
content_filter = malpdf-filter:[127.0.0.1]:10025
receive_override_options = no_address_mappings
message_size_limit = 26214400
```

3. Validate and reload Postfix:

```bash
postfix check && systemctl reload postfix
```

## 3. Headers & Operational Guarantees

Every relayed message has spoof-resistant headers prepended by the relay:

| Header | Example Value | Meaning |
| --- | --- | --- |
| `X-MalPDF-Engine` | `PDF-TransGraph-v4.2` | Active detection engine identifier |
| `X-MalPDF-Status` | `CLEAN` \| `DISARMED` \| `QUARANTINED` | Overall filter disposition |
| `X-MalPDF-Attachments-Scanned` | `1` | Total PDF attachments inspected |
| `X-MalPDF-Malicious-Attachments` | `1` | Malicious PDF attachments detected |
| `X-MalPDF-Latency-Ms` | `42.15` | Inspection and CDR latency in milliseconds |

- **Fail-safe queueing:** If the reinjection MTA (`127.0.0.1:10026`) is unreachable, the relay returns `451 4.3.0 Upstream MTA temporarily unavailable` so Postfix defers and retries rather than dropping mail.
- **Size limits:** Advertised via ESMTP `SIZE` and strictly enforced during `DATA` (`552 5.3.4 Message size exceeds fixed maximum`).
- **Quarantine permissions:** Restrict `--quarantine-dir` to the service account (`chmod 0700`) because raw original threat attachments are retained there for SOC triage.
