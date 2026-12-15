# Valun Confidential Space deployment

**Rehearse with disposable state before admitting production traffic.** Verify live attestation, KMS release, and restart recovery on first boot.

* `setup_gcp_enclave.sh` and `main.tf` grant the VM account ONLY repository-scoped `roles/artifactregistry.reader` and project-level `roles/confidentialcomputing.workloadUser` (required by [Confidential Space](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/deploy-workloads) to mint attestation tokens), and audit that ZERO non-WIF principals hold KMS decrypt permissions.
* Both the WIF CEL policy and `enclave/verify_attestation.py` require `hwmodel == "GCP_INTEL_TDX"` strictly and fail closed if the live launcher emits any weaker hardware model (live GCP `v1.VerifyConfidentialSpace` rejects `SEV_SNP` with `UNSUPPORTED_CC_TECHNOLOGY`).

Runs on a single c3-standard-4 Intel TDX Confidential Space VM, 20 GB pd-balanced boot disk, gVNIC, static IPv4, and in-guest Caddy (with RAM-only ephemeral secp256k1 key binding + OIDC/PKI attestation). This is a planning target. Check current compute, IPv4, confidential computing, disk, egress, registry, storage and KMS charges for your account. There is no Cloud Load Balancer. Maintenance terminates the VM and replacement interrupts service.

## Before provisioning

Use a dedicated billed project, one writer, a clean VPC and a dedicated identity pool. Use one deployment method per project. Reserve the name `valun-enclave` for this stack. The scripts expect Bash, Python 3, an authenticated current Google Cloud CLI, Service Usage enabled, resource administration rights and IAM policy and role read access through the organization. Keep authority to edit IAM, WIF, images and VM metadata separate from routine operations.

Build the merged Linux amd64 image with the pinned Caddy binary, this Caddyfile, the locked cryptography dependency, and `/usr/local/lib/python3.12/site-packages/valun.pth` (pointing to `/app` so `python -I` isolated mode resolves both `valun_core` and `enclave`). Require this check to pass in the final pinned image before deployment:

```bash
docker run --rm --network none --entrypoint /usr/local/bin/python "$LOCAL_IMAGE" \
  -I -c 'import valun_core, enclave.tee_attestation, cryptography'
docker run --rm --network none --entrypoint caddy "$LOCAL_IMAGE" \
  validate --config /etc/caddy/Caddyfile --adapter caddyfile
```

## CLI deployment

Run from the merged repository root. Use the single-platform registry manifest digest agreed by independent builds. Keep the same environment for upgrades and teardown.

```bash
export PROJECT_ID=my-dedicated-project
export ZONE=us-central1-a ENCLAVE_DOMAIN=enclave.valun.tech
bash infra/gcp-enclave/setup_gcp_enclave.sh --prepare
# Push the verified image to the printed repository path before continuing.
export PINNED_IMAGE_DIGEST="$IMAGE_DIGEST"
bash infra/gcp-enclave/setup_gcp_enclave.sh
```

The image path is `us-central1-docker.pkg.dev/PROJECT_ID/valun-enclave/valun-core@sha256:…` in the default zone. The script checks the manifest before replacement. It grants KMS encrypt/decrypt on the key and object access on the bucket to the pool's digest principal set. It reads back key, key ring, project and ancestor allow policies before creating the VM. It resolves predefined and custom role permissions and rejects unexpected decrypt grants, including conditional grants. Missing audit access stops deployment. This is a point-in-time check. An administrator who can change IAM or provider configuration can change the trust boundary. The requested CEL admits any qualifying instance of the pinned image and does not identify a unique VM or constrain its public configuration.

Only public Dockerfile-listed variables belong in metadata. Never supply credentials, private node URLs with tokens, a seed or TLS keys. The script sets KMS and WIF resource names. Defaults are `VALUN_NODE_NAME=valun-enclave`, `VALUN_PUBLIC_URL=https://enclave.valun.tech`, the public URL as attestation audience, `VALUN_SEALED_STATE_GCS_BUCKET=PROJECT_ID-valun-sealed`, and `VALUN_SEALED_STATE_OBJECT=valun.db.enc`. VALUN_TLS_DOMAIN overrides ENCLAVE_DOMAIN. The Ergo, keeper and preview variables pass through only when set.

Point the DNS A record directly to the reserved IPv4 for ACME. TCP 443 is the default. The CLI adds port 80 only when both `TLS_MODE=acme` and `ENABLE_HTTP_01=1`. Terraform always uses 443 alone. Caddy stores its ACME state in tmpfs, so repeated cold starts may hit issuance limits. The off mode leaves the node on loopback for local checks. No SSH or serial debugging is configured.

`CLOUDFLARE_ONLY=1` limits ingress to the listed [Cloudflare IPv4 ranges](https://www.cloudflare.com/ips-v4) on TCP 443. Review the list before rollout. A proxied hostname prevents direct ACME challenges. Provision an Origin CA certificate and key securely in RAM and enable the commented Caddy directive in a reviewed image before using Full (strict). Setting origin mode alone does not provision certificates. A proxy also terminates client TLS at its edge.

## Terraform alternative

Use Terraform 1.4+ and the Google provider 6.0+ with Application Default Credentials. Supply the verified digest from the local build. Bootstrap only the repository for the first push, then apply the whole plan. Inspect inherited IAM separately, including custom roles. Terraform manages the named bindings and does not execute the CLI audit.

```bash
cd infra/gcp-enclave
export TF_VAR_project_id="$PROJECT_ID" TF_VAR_pinned_image_digest="$IMAGE_DIGEST"
terraform init
terraform validate
terraform apply -target=google_artifact_registry_repository.image
# Push the matching valun-core image.
terraform plan
terraform apply
```

Use `tls_domain`, `bucket_name`, `zone`, `cloudflare_only` and the allowlisted `public_env` map for overrides. Digest changes trigger VM replacement. Keep state identity fields stable. The bucket and key have destruction guards. Manage Terraform-owned resources through Terraform.

## State, upgrades and recovery

The launcher [Unix socket](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/connect-external-resources) supplies an OIDC token for STS. The node's public attestation audience is separate. First boot generates a 32-byte seed and conditionally creates `seed.kms.bin` with KMS AAD `valun-enclave-seed/1:<public_url>`. A concurrent loser reads the winning object. A missing seed with existing state stops boot.

HKDF-SHA256 derives a separate SQLite key. The node opens `/dev/shm/valun/valun.db` on tmpfs. Size shared memory for the live database, WAL, backup and TLS data. Disable swap and core dumps in the deployment environment. Each online backup is encrypted with AES-256-GCM and AAD `valun-enclave-sqlite/1:<public_url>`. A fresh nonce follows the nine-byte VALUNENC1 header. GCS writes require the generation last read or written. A failed checkpoint stops the workload. Allow shutdown time for the node to exit and the final snapshot to upload.

Keep verified recovery copies of the sealed seed and matching encrypted snapshot generations. Never change the public URL, KMS key or storage location during a normal upgrade. Missing SQLite state permits an empty database. Deletion of both objects permits a new identity. Authentication and generation checks cannot detect an authorized rollback across boots. A hard stop can lose writes since the last successful 60-second checkpoint.

1. Rehearse with disposable data. Verify the signed digest and hardware claims independently, enforce denial for an unapproved digest, and observe the seed object and advancing encrypted state generations.
2. Pause writes, confirm a recent checkpoint, preserve both objects and record the bank public key. Run `bash infra/gcp-enclave/setup_gcp_enclave.sh --update-digest "$NEW_DIGEST"` after pushing the approved image. The CLI retires the old writer before changing WIF and replacing the two digest grants.
3. Verify the previous grant is absent, the bank key and records survived, fresh checkpoints advance, and the new public proof verifies before resuming. To roll back, repeat with the previous approved digest and a compatible snapshot.

## Teardown

Remove DNS and confirm a recovery checkpoint first. For CLI-managed resources, `bash infra/gcp-enclave/teardown_gcp_enclave.sh` deletes the VM, firewall, IP, subnet and network. Retained resources can still incur charges.

`bash infra/gcp-enclave/teardown_gcp_enclave.sh --purge-all` requires typed confirmation and also deletes the entire repository, identity pool, VM account and bucket contents including the seed. Recovery may become impossible. Retention and soft-delete policies can delay deletion. KMS keys remain. [Key version destruction](https://docs.cloud.google.com/kms/docs/destroy-restore) must be scheduled separately and cannot hard-delete key material immediately.
