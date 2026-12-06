# Squid Proxy RFC 3507 ICAP/1.0 Integration

`malpdf.daemons.icap_server` implements an enterprise RFC 3507 ICAP/1.0 server on `/malpdf` supporting `OPTIONS`, `RESPMOD` (downloads), and `REQMOD` (uploads) with `Preview: 1024`, `100 Continue`, and `Allow: 204` fast-path handling.

## Traffic Flow

```text
Browser / Client ──> Squid Proxy ──(ICAP/1.0 :1344/malpdf)──> malpdf-icap-server
                                                                    │
                                   ┌────────────────────────────────┼───────────────────────────────┐
                                   v                                v                               v
                        Non-PDF or BENIGN                 MALICIOUS (disarm mode)        BLOCK / CDR fail-closed
                     204 No Modifications*             CDR + 3 invariants + rescan          HTTP/1.1 403 Forbidden
                     or 200 OK + Verdict               200 OK + X-MalPDF-ICAP-Action        + JSON + X-Infection-Found
                                                       + X-Infection-Found (Res=1)          (Resolution=2)
```

\* `204 No Modifications` is returned when the client advertises `Allow: 204` and `100 Continue` has not been sent (RFC 3507 section 4.5).

## 1. Start the MalPDF ICAP Server

Inline CDR disarm mode (default, fails closed to `403 Forbidden` if any CDR invariant or post-CDR rescan fails):

```bash
python -m malpdf.daemons.icap_server \
  --listen-host 127.0.0.1 \
  --listen-port 1344 \
  --mode disarm \
  --max-body-bytes 52428800
```

Strict block mode (returns `HTTP/1.1 403 Forbidden` JSON for any malicious or password-locked PDF):

```bash
python -m malpdf.daemons.icap_server \
  --listen-host 127.0.0.1 \
  --listen-port 1344 \
  --mode block
```

## 2. Configure Squid

1. Append [squid.conf.snippet](./squid.conf.snippet) to `/etc/squid/squid.conf`.
2. Validate configuration and reload Squid:

```bash
squid -k parse && systemctl reload squid
```

To inspect PDF payloads served with mislabeled MIME types (such as `application/octet-stream`), change `adaptation_access malpdf_resp allow malpdf_resp_pdf` to `adaptation_access malpdf_resp allow all`. Non-PDF payloads are skipped during the 1024-byte `Preview` check via `204 No Modifications`.

## 3. Smoke Testing & Headers

Verify ICAP capability discovery with `c-icap-client` or raw TCP:

```bash
printf 'OPTIONS icap://127.0.0.1:1344/malpdf ICAP/1.0\r\nHost: 127.0.0.1:1344\r\n\r\n' | nc 127.0.0.1 1344
```

Expected response headers include:

- `Methods: RESPMOD, REQMOD`
- `Service: MalPDF DeepDetection ICAP v4.2`
- `ISTag: "MalPDF-v4.2"`
- `Allow: 204`
- `Preview: 1024`
- `Transfer-Complete: *`
- `Encapsulated: null-body=0`

On threat handling:

- **Disarmed:** `X-MalPDF-ICAP-Action: DISARMED`, `X-Infection-Found: Type=0; Resolution=1; Threat=MalPDF.TransGraph.v4.2`, updated `Content-Length`, and chunk-encoded disarmed PDF verified against all three CDR invariants (size retention > 80%, identical page count, verified text integrity) plus a post-CDR `BENIGN` rescan.
- **Blocked / Fail-Closed:** `HTTP/1.1 403 Forbidden` with `Content-Type: application/json` body and `X-Infection-Found: Type=0; Resolution=2; Threat=MalPDF.TransGraph.v4.2`.
