# Merge the enclave into fitzss/valun-core after v0.9.3

Start from Session 1's published `v0.9.3` tag. Keep that tag immutable. Publish the **post-merge Git commit** with the OCI manifest digest so others can reproduce the deployed bytes.

## 1. Copy the release files

Run from a clean `valun-core` checkout in Bash. Paths under `/tmp/valun-enclave` appear on the left. Destinations are relative to `valun-core/`. Keep the Python modules together for relative imports, the build context and the standalone verifier.

| Source | Destination |
|---|---|
| `enclave/.dockerignore` | `enclave/.dockerignore` |
| `enclave/Dockerfile.enclave` | `enclave/Dockerfile.enclave` |
| `enclave/requirements-enclave.lock` | `enclave/requirements-enclave.lock` |
| `enclave/build_reproducible.sh` | `enclave/build_reproducible.sh` |
| `enclave/verify_reproducible.py` | `enclave/verify_reproducible.py` |
| `enclave/tee_attestation.py` | `enclave/tee_attestation.py` |
| `enclave/verify_attestation.py` | `enclave/verify_attestation.py` |
| `enclave/verify_attestation_browser.js` | `enclave/verify_attestation_browser.js` |
| `enclave/BROWSER_VERIFIER_SPEC.md` | `enclave/BROWSER_VERIFIER_SPEC.md` |
| `enclave/kms_seal.py` | `enclave/kms_seal.py` |
| `enclave/enclave_entrypoint.py` | `enclave/enclave_entrypoint.py` |
| `infra/gcp-enclave/setup_gcp_enclave.sh` | `infra/gcp-enclave/setup_gcp_enclave.sh` |
| `infra/gcp-enclave/teardown_gcp_enclave.sh` | `infra/gcp-enclave/teardown_gcp_enclave.sh` |
| `infra/gcp-enclave/main.tf` | `infra/gcp-enclave/main.tf` |
| `infra/gcp-enclave/variables.tf` | `infra/gcp-enclave/variables.tf` |
| `infra/gcp-enclave/outputs.tf` | `infra/gcp-enclave/outputs.tf` |
| `infra/gcp-enclave/Caddyfile` | `infra/gcp-enclave/Caddyfile` |
| `infra/gcp-enclave/README.md` | `infra/gcp-enclave/README.md` |
| `tests/test_tee_attestation.py` | `tests/test_tee_attestation.py` |
| `tests/test_kms_seal.py` | `tests/test_kms_seal.py` |
| `RUNBOOK_LAUNCH_TEE.md` | `docs/RUNBOOK_LAUNCH_TEE.md` |
| `MERGE_PLAN_VALUN_CORE.md` | `docs/MERGE_PLAN_VALUN_CORE.md` |

```bash
set -euo pipefail
src=/tmp/valun-enclave
test -z "$(git status --porcelain)"
git fetch origin tag v0.9.3
git switch -c tee/v0.9.3 v0.9.3
files=(
  enclave/{.dockerignore,Dockerfile.enclave,requirements-enclave.lock,build_reproducible.sh,verify_reproducible.py}
  enclave/{tee_attestation.py,verify_attestation.py,verify_attestation_browser.js,BROWSER_VERIFIER_SPEC.md}
  enclave/{kms_seal.py,enclave_entrypoint.py}
  infra/gcp-enclave/{setup_gcp_enclave.sh,teardown_gcp_enclave.sh,main.tf,variables.tf,outputs.tf,Caddyfile,README.md}
  tests/{test_tee_attestation.py,test_kms_seal.py}
)
docs=(RUNBOOK_LAUNCH_TEE.md MERGE_PLAN_VALUN_CORE.md)
for f in "${files[@]}" "${docs[@]}"; do test -f "$src/$f"; done
for f in "${files[@]}" "${docs[@]/#/docs/}"; do test ! -e "$f"; done
mkdir -p enclave infra/gcp-enclave tests docs
for f in "${files[@]}"; do cp "$src/$f" "$f"; done
for f in "${docs[@]}"; do cp "$src/$f" "docs/$f"; done
chmod +x enclave/build_reproducible.sh infra/gcp-enclave/{setup,teardown}_gcp_enclave.sh
```

## 2. Wire the three Python entry points

These are insertion blocks for Session 1's source. Confirm the transport defines a nested `BaseHTTPRequestHandler` in an instance method and the CLI dispatches through `main`. The staging tree does not contain those files. Preserve existing arguments and routes.

### `valun_core/p2p.py`

Add `import json` and `from urllib.parse import urlsplit` if absent. Append this optional parameter to `DirectPeerTransport.__init__` after the other named parameters.

```python
        get_attestation=None,
```

Store it in the constructor body.

```python
        self._get_attestation = get_attestation
```

Capture it just above the nested handler class, while `self` is the transport.

```python
        get_attestation = self._get_attestation
```

Insert before the final 404 fallback in `do_GET` (inside `_Handler` of `DirectPeerTransport.start`, using its existing `self._send_json(status, payload)` helper which automatically sets `Content-Type: application/json`, `Cache-Control: no-store`, `Access-Control-Allow-Origin: *`, and `HEAD`-safe framing):

```python
                    if path == "/bank/attestation" and get_attestation is not None:
                        try:
                            status, payload = get_attestation(urllib.parse.urlsplit(self.path).query)
                            self._send_json(status, payload)
                        except Exception as exc:
                            self._send_json(500, {"ok": False, "error": str(exc)})
                        return
```

### `valun_core/node.py`

Add this method to `ValunNode`. The adapter parses `GET /bank/attestation?nonce=<hex>` and accepts either compressed bytes or their hex encoding.

```python
    def get_tee_attestation(self, query_string: str):
        from enclave.tee_attestation import handle_bank_attestation_query
        return handle_bank_attestation_query(query_string, self.bank_pubkey33)
```

In the node's `DirectPeerTransport(...)` call, add the keyword below. Use the same key as `bank_pubkey` in `/valun/p2p/card.json`.

```python
            get_attestation=self.get_tee_attestation,
```

### `valun_core/valun_cli.py` · optional

At the start of `main(argv=None)`, before normal argument parsing, delegate to the existing parser. If `main()` takes no arguments, set `args = sys.argv[1:]` instead. Preserve the verifier exit status.

```python
    import sys
    args = sys.argv[1:] if argv is None else list(argv)
    if args[:1] == ["verify-tee"]:
        from enclave.verify_attestation import main as verify_tee
        return verify_tee(args[1:])
```

For installed distributions, include the `enclave` namespace alongside `valun_core` in the existing package list. Check both imports from the installed wheel outside the checkout. Keep `python enclave/verify_attestation.py` usable without installing the node.

## 3. Post-merge release checks

- [ ] In a Linux x86-64 Python 3.12 test environment with pytest installed, run the focused suites and the full repository suite. Require the AES-GCM and SQLite WAL round trips to pass. A skip leaves sealed-state recovery unverified.

```bash
python -m pip install --require-hashes --only-binary=:all: -r enclave/requirements-enclave.lock
python -m pytest -q -rs tests/test_tee_attestation.py tests/test_kms_seal.py
python -m pytest -q
git diff --check
```

- [ ] Test the real HTTP transport against a local node without the launcher. Require `200` with `enclave_mode: false`, matching key and no token for a valid challenge. Require `400` for missing, repeated or malformed nonces, `503` for a failing launcher and existing fallback behavior when no callback is set.
- [ ] Check `enclave/tee_attestation.py` uses `POST /v1/token` via `/run/container_launcher/teeserver.sock` with `audience="https://enclave.valun.tech"`. Keep the STS audience for KMS separate. Bind exactly `binding_hash = sha256(b"valun-tee-bind/1:" + caller_nonce_bytes + peer_pubkey_compressed_bytes).hexdigest()`.
- [ ] Check `enclave/Dockerfile.enclave` for `SOURCE_DATE_EPOCH=0`, `tee.launch_policy.allow_cmd_override="false"`, `tee.launch_policy.log_redirect="never"` and these immutable bases.

```text
python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217
caddy:2.9.1-alpine@sha256:cf1bd22f2415bc99b785ece1df2c49d32985ac4ac42d84df335be17350593693
```

- [ ] Require exactly `cryptography==44.0.2`, `cffi==1.17.1` and `pycparser==2.22` in the lock. Verify the isolated `-I` child interpreter resolves `/app` via the baked-in `/usr/local/lib/python3.12/site-packages/valun.pth` before publishing:

```bash
./enclave/build_reproducible.sh
skopeo copy oci-archive:dist/valun-enclave.oci.tar docker-daemon:valun-tee:check
docker run --rm --network none --platform linux/amd64 --entrypoint /usr/local/bin/python \
  valun-tee:check -I -c 'import valun_core, enclave.tee_attestation, cryptography'
docker run --rm --network none --platform linux/amd64 --entrypoint caddy \
  valun-tee:check validate --config /etc/caddy/Caddyfile --adapter caddyfile
```

- [ ] Verify `setup_gcp_enclave.sh --prepare` prints `us-central1-docker.pkg.dev/$PROJECT_ID/valun-enclave/valun-core`. Require the same digest reference and `443/tcp` as the sole ingress in both setup and Terraform. Confirm the VM service account holds ONLY repository-scoped `roles/artifactregistry.reader` and project-level `roles/confidentialcomputing.workloadUser`, while KMS decrypt stays exclusive to the digest-bound WIF principal.
- [ ] Serve `enclave/verify_attestation_browser.js` as `/assets/verify_attestation_browser.js` on the trusted `/privacy` site. For cross-origin UI requests, allow the UI origin on both `/bank/attestation` and `/valun/p2p/card.json`. Check browser access to Google's keys per `enclave/BROWSER_VERIFIER_SPEC.md`.
- [ ] Commit the reviewed integration. Use a clean checkout of the published merge commit and follow [the launch runbook](RUNBOOK_LAUNCH_TEE.md) from step 0. Run `python enclave/verify_reproducible.py` without a stub. Require identical SHA-256 values for the two clean OCI manifests and the pushed image.
- [ ] Observe the runbook's hardware hold. Exercise setup and attestation first with disposable state. After command 1 sets `IMAGE_DIGEST`, run the following in the same session, completing the DNS step before verification.

```bash
PROJECT_ID="$PROJECT_ID" ENCLAVE_DOMAIN=enclave.valun.tech PINNED_IMAGE_DIGEST="$IMAGE_DIGEST" \
  ./infra/gcp-enclave/setup_gcp_enclave.sh
```

```bash
python enclave/verify_attestation.py https://enclave.valun.tech --expected-digest "$IMAGE_DIGEST" --json
```

- [ ] If wired, run `valun verify-tee https://enclave.valun.tech --expected-digest "$IMAGE_DIGEST"`. Repeat in Chrome on `/privacy`. Confirm a wrong digest fails. Require the same bank key and state after a clean restart, a KMS denial for an unapproved digest and only AES-256-GCM ciphertext leaving RAM for SQLite snapshots.
