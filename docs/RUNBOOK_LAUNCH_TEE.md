# Launch the Valun TEE in five operator minutes

**Pre-traffic rehearsal.** Rehearse with disposable state and require a verified remote proof, KMS round trip, and restart recovery before admitting production traffic.

- Live GCP Confidential Space (`v1.VerifyConfidentialSpace`) supports **Intel TDX** (`c3-standard-4`, `--confidential-compute-type=TDX`) and rejects `SEV_SNP` (`UNSUPPORTED_CC_TECHNOLOGY`). Both `verify_attestation.py` and the WIF CEL policy enforce `hwmodel == "GCP_INTEL_TDX"` strictly, plus RAM-only ephemeral key binding (`valun-tee-bind/2`) and offline PKI (`x5c`) verification.
- `setup_gcp_enclave.sh` and `main.tf` grant `valun-enclave-vm-sa` ONLY `roles/artifactregistry.reader` (repo-scoped) and `roles/confidentialcomputing.workloadUser` (required by [Confidential Space](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/deploy-workloads#attached_service_account) to mint attestation tokens), while keeping KMS decrypt exclusively on the digest-pinned WIF principal.

## Architecture at a glance · 3-layer zero-trust dark-book clearinghouse

| Layer | What to check |
|---|---|
| 1 · Solvency | Check Ergo L1 collateral and Bitcoin PoW evidence independently of the private book. |
| 2 · Operator blindness | Production GCP Confidential Space on Intel TDX isolates the book. RAM-only ephemeral keypair never leaves TDX memory; WIF binds KMS decrypt to the approved image digest. SQLite lives only at `/dev/shm/valun/valun.db`. |
| 3 · Client verification | CLI and Chrome check Google's signature, hardware, release digest and a fresh challenge bound to the bank key. A hardware receipt alone cannot establish solvency. |

## Step 0 — Local prerequisites · 60 seconds

Run from the **clean, published post-merge commit** of `fitzss/valun-core` in a fresh Linux Bash session. Have Python 3.12 (`python` and `python3`), Git, Docker, skopeo, gcloud, OpenSSL, curl, jq and dig installed. Cold builds, API propagation, VM startup, DNS and TLS add elapsed time.

```bash
set -euo pipefail
read -rp 'GCP project ID: ' PROJECT_ID
export PROJECT_ID ZONE=us-central1-a ENCLAVE_DOMAIN=enclave.valun.tech
gcloud auth login
gcloud config set project "$PROJECT_ID"
gcloud billing projects describe "$PROJECT_ID" --format=json | jq -e '.billingEnabled == true'
docker buildx version
skopeo --version
if ! docker buildx inspect | grep -E '^Driver:[[:space:]]+docker-container$'; then
  docker buildx use valun-tee || docker buildx create --name valun-tee --driver docker-container --use
fi
docker buildx inspect --bootstrap
dig +short A "$ENCLAVE_DOMAIN"
```

Require `billingEnabled: true` and a `docker-container` builder supporting [`--output type=oci,rewrite-timestamp=true`](https://docs.docker.com/build/exporters/oci-docker/). Check DNS ownership now. The reserved address arrives in command 2.

**First push.** Prepare [Artifact Registry](https://docs.cloud.google.com/artifact-registry/docs/docker/store-docker-container-images) before command 1. Require the printed image path to end in `/valun-enclave/valun-core`. Stop on any other path.

```bash
./infra/gcp-enclave/setup_gcp_enclave.sh --prepare
gcloud auth print-access-token | skopeo login -u oauth2accesstoken --password-stdin us-central1-docker.pkg.dev
```

## Three-command production launch · 3 minutes

### 1. Rebuild twice, push and pin the OCI manifest

Use `v0.9.4` once as the registry tag. `python enclave/verify_reproducible.py` performs two clean builds. Capture its JSON result and compare it with the pushed manifest and the [registry digest](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/about-container-images). Never pin the tar checksum.

```bash
test -z "$(git status --porcelain)"
release_commit=$(git rev-parse HEAD)
rebuild=$(python enclave/verify_reproducible.py --json | jq -er '.builds[0].manifest_digest')
./enclave/build_reproducible.sh --tag us-central1-docker.pkg.dev/$PROJECT_ID/valun-enclave/valun-core:v0.9.4 --push
IMAGE_DIGEST=$(cat dist/valun-enclave.oci.tar.digest)
[[ $IMAGE_DIGEST =~ ^sha256:[0-9a-f]{64}$ ]]
test "$rebuild" = "$IMAGE_DIGEST"
registry_digest=$(gcloud artifacts docker images describe \
  "us-central1-docker.pkg.dev/$PROJECT_ID/valun-enclave/valun-core:v0.9.4" \
  --format='value(image_summary.digest)')
test "$registry_digest" = "$IMAGE_DIGEST"
printf 'commit=%s\nIMAGE_DIGEST="%s"\n' "$release_commit" "$IMAGE_DIGEST"
```

### 2. Pin WIF and boot the production image

Use a dedicated project with permission to inspect inherited IAM grants. Keep `ENABLE_HTTP_01` unset for the 443-only firewall.

```bash
PROJECT_ID="$PROJECT_ID" ENCLAVE_DOMAIN=enclave.valun.tech PINNED_IMAGE_DIGEST="$IMAGE_DIGEST" \
  ./infra/gcp-enclave/setup_gcp_enclave.sh
```

Require `c3-standard-4`, Intel TDX (`TDX`), `pd-balanced`, `GVNIC`, `us-central1-a` and only `443/tcp` inbound (`tee-container-log-redirect=false`). The WIF provider CEL condition must enforce `GCP_INTEL_TDX`, `CONFIDENTIAL_SPACE`, `disabled-since-boot`, `secboot == true` and the exact digest. Grant KMS decrypt only to the WIF `attribute.image_digest` principal set for that digest.

Point the `enclave.valun.tech` A record to the printed reserved IPv4. Use **DNS only** in Cloudflare and remove stale A/AAAA records. Keep the proxy off for [Caddy TLS-ALPN on 443](https://caddyserver.com/docs/automatic-https#tls-alpn-challenge). Check `dig +short A enclave.valun.tech` against the reserved IP before continuing.

### 3. Verify independently and save a fresh receipt

From a trusted client with the release digest from command 1, run both checks. Each generates its own nonce.

```bash
python enclave/verify_attestation.py https://enclave.valun.tech --expected-digest "$IMAGE_DIGEST"
python enclave/verify_attestation.py https://enclave.valun.tech --expected-digest "$IMAGE_DIGEST" --json > tee-receipt.json
jq -e --arg digest "$IMAGE_DIGEST" 'select(.ok == true and .image_digest == $digest)' tee-receipt.json
```

Require exit zero on both. The verifier uses [Google OIDC discovery](https://confidentialcomputing.googleapis.com/.well-known/openid-configuration) and RS256 JWKS verification. Require valid timestamps, `audience="https://enclave.valun.tech"`, `iss == https://confidentialcomputing.googleapis.com` and the claims below. Reject `enclave_mode: false` even on HTTP 200.

## Public proof receipts · Show HN, ErgoForum and `/privacy`

Publish the commit, `IMAGE_DIGEST`, bank public key and reviewed receipt. Omit credentials and raw bearer tokens. Print this one-liner for strangers so their clean clone checks out the actual release source, even if `v0.9.3` predates the merge.

```bash
printf "git clone https://github.com/fitzss/valun-core.git && cd valun-core && git checkout --detach %s && python enclave/verify_reproducible.py --json | jq -e '.builds[0].manifest_digest == \"%s\"' && python enclave/verify_attestation.py https://enclave.valun.tech --expected-digest %s\n" "$release_commit" "$IMAGE_DIGEST" "$IMAGE_DIGEST"
```

Compare the local rebuild digest to the published pin. Both must equal the signed `submods.container.image_digest`.

**Inspect decoded claims only.** The server's `claims` field is untrusted until the independent verifier checks the signed token.

```bash
NONCE=$(openssl rand -hex 32); curl -sS "https://enclave.valun.tech/bank/attestation?nonce=$NONCE" |
  jq -e --arg nonce "$NONCE" '
    select(.enclave_mode == true and .caller_nonce_hex == $nonce) |
    .claims | {hwmodel, dbgstat, secboot, swname,
      "submods.container.image_digest": .submods.container.image_digest, eat_nonce}'
```

Expect `hwmodel: GCP_INTEL_TDX`, `dbgstat: disabled-since-boot`, `secboot: true`, `swname: CONFIDENTIAL_SPACE`, `submods.container.image_digest == expected_release_sha256`, and verified `state_receipt` signed by the RAM-only `ephemeral_pubkey_hex`. Require `binding_hash in eat_nonce` as an exact value. Decode the caller nonce and compressed 33-byte bank key from hex first.

```python
binding_hash = sha256(b"valun-tee-bind/1:" + caller_nonce_bytes + peer_pubkey_compressed_bytes).hexdigest()
```

### Chrome WebCrypto on `/privacy`

Serve `enclave/verify_attestation_browser.js` at `/assets/verify_attestation_browser.js` on the trusted HTTPS site hosting `/privacy`. In Chrome DevTools on that page, supply the digest and compressed bank key from the independent release announcement. Require `ok: true`. A rejected promise, CORS failure or missing module leaves the service unverified.

```js
const { verifyRemoteEnclave } = await import("/assets/verify_attestation_browser.js")
const expectedDigest = prompt("Published OCI digest including sha256:")?.trim()
const expectedPubkey = prompt("Published bank key, 66 lowercase hex digits")?.trim()
if (!/^(02|03)[0-9a-f]{64}$/.test(expectedPubkey)) throw Error("Invalid bank key")
const receipt = await verifyRemoteEnclave("https://enclave.valun.tech", {
  expectedDigest, expectedPubkey, expectedAudience: "https://enclave.valun.tech", crossCheckCard: true
})
if (receipt.exp * 1000 <= Date.now()) throw Error("Evidence expired")
console.table(receipt)
```

## Budget · about $70–$75/month

USD, 730 hours on demand in `us-central1-a`, before credits or tax. [Confidential Space](https://cloud.google.com/confidential-computing/confidential-space/pricing) adds no separate service fee.

| Item | Calculation | Monthly |
|---|---|---:|
| [n2d-standard-2](https://cloud.google.com/products/compute/pricing/general-purpose) | 730 × $0.084492 | $61.68 |
| [SEV-SNP](https://cloud.google.com/confidential-computing/confidential-vm/pricing) | 730 × (2 × $0.0027502 + 8 × $0.0003686) | $6.17 |
| [pd-standard](https://cloud.google.com/products/block-storage) | 20 GB × $0.04 | $0.80 |
| [Cloud KMS](https://cloud.google.com/kms/pricing) | One active software AES key version | $0.06 |
| [Artifact Registry](https://cloud.google.com/artifact-registry/pricing) | Within first 0.5 GiB per billing account | $0.00 |
| [Attached static external IPv4](https://cloud.google.com/vpc/network-pricing) | 730 × $0.005, $0 extra for static over ephemeral | $3.65 |
| **Total** | Excludes operations, snapshots, egress and excess storage | **$72.36** |

## Upgrade or roll back

1. Save the previous receipt and artifact. Repeat step 0 and command 1 from the new clean commit with a **new** tag in both places.
2. Pause writes. Confirm a final encrypted checkpoint and preserve `seed.kms.bin` with the matching `valun.db.enc` generation in GCS. Verify recovery before replacing the sole writer. Keep the same public URL, bucket, object name and KMS key. The 32-byte `VALUN_NODE_SEED` is sealed at birth and unsealed via STS WIF → Cloud KMS. Never supply it in VM metadata. SQLite snapshots use AES-256-GCM before disk or GCS.
3. With `IMAGE_DIGEST` set to the newly verified manifest, run the digest update. Expect downtime.

```bash
./infra/gcp-enclave/setup_gcp_enclave.sh --update-digest "$IMAGE_DIGEST"
```

Repeat command 3 with `--expected-pubkey` followed by the previous receipt's `peer_pubkey_hex`. Confirm restored state, fresh checkpoints and removal of the previous digest grant before reopening writes. On failure keep writes paused. If state is backward compatible, rerun the update and verification with the previous digest. Otherwise recover the matching checkpoint first.

## One-command teardown

Confirm `PROJECT_ID`, pause writes, verify the final checkpoint and remove the DNS record before releasing the IP. Default cleanup removes the VM, firewall, address, subnet and network. It retains encrypted state, KMS, registry, WIF pool and service account. Retained resources may still incur charges.

```bash
./infra/gcp-enclave/teardown_gcp_enclave.sh
```
