#!/usr/bin/env bash
# Run from an authenticated gcloud shell. See README for prerequisites and rollout checks.
set -euo pipefail
die() { echo "$*" >&2; exit 1; }
: "${PROJECT_ID:?Set PROJECT_ID}"
ZONE=${ZONE:-us-central1-a}
REGION=${ZONE%-*}
MACHINE_TYPE=${MACHINE_TYPE:-c3-standard-4}
[[ $MACHINE_TYPE == c3-standard-4 ]] || die "Only c3-standard-4 (Intel TDX) is allowed"
VM=valun-enclave
REPO=valun-enclave
SA="valun-enclave-vm-sa@$PROJECT_ID.iam.gserviceaccount.com"
WIF_POOL=valun-enclave
PROVIDER=valun-attestation
RING=valun-enclave
KEY=valun-seed
IMAGE="$REGION-docker.pkg.dev/$PROJECT_ID/$REPO/valun-core"
TLS_MODE=${TLS_MODE:-${VALUN_TLS_MODE:-acme}}
CLOUDFLARE_ONLY=${CLOUDFLARE_ONLY:-0}
[[ $CLOUDFLARE_ONLY =~ ^[01]$ ]] || die "Invalid CLOUDFLARE_ONLY"
[[ $TLS_MODE =~ ^(acme|origin|off)$ ]] || die "Invalid TLS_MODE"
prepare=0
case "${1:-}" in
  --prepare) [[ $# == 1 ]] || die "Unexpected arguments"; prepare=1 ;;
  --update-digest) [[ $# == 2 ]] || die "Supply a digest"; PINNED_IMAGE_DIGEST=$2 ;;
  "") ;;
  *) die "Usage: $0 [--prepare | --update-digest sha256:...]" ;;
esac
if (( ! prepare )); then
  [[ ${PINNED_IMAGE_DIGEST:-} =~ ^sha256:[0-9a-f]{64}$ ]] || die "Invalid SHA-256 digest"
fi

gc() { gcloud --quiet --project="$PROJECT_ID" "$@"; }
gc services enable compute.googleapis.com confidentialcomputing.googleapis.com \
  artifactregistry.googleapis.com cloudkms.googleapis.com iamcredentials.googleapis.com \
  sts.googleapis.com storage.googleapis.com iam.googleapis.com cloudresourcemanager.googleapis.com
gc artifacts repositories describe "$REPO" --location="$REGION" >/dev/null 2>&1 ||
  gc artifacts repositories create "$REPO" --repository-format=docker --location="$REGION"
if (( prepare )); then
  echo "Push the pinned workload to $IMAGE"
  exit 0
fi
PROJECT_NUMBER=$(gc projects describe "$PROJECT_ID" --format='value(projectNumber)')
[[ $PROJECT_NUMBER =~ ^[0-9]+$ ]] || die "Missing project number"
IMAGE_REF="$IMAGE@$PINNED_IMAGE_DIGEST"
gc artifacts docker images describe "$IMAGE_REF" >/dev/null
BUCKET="${VALUN_SEALED_STATE_GCS_BUCKET:-$PROJECT_ID-valun-sealed}"
[[ $BUCKET =~ ^[a-z0-9][a-z0-9._-]+$ ]] || die "Invalid bucket name"
KMS_KEY="projects/$PROJECT_ID/locations/$REGION/keyRings/$RING/cryptoKeys/$KEY"
POOL_PATH="iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/$WIF_POOL"
PRINCIPAL="principalSet://$POOL_PATH/attribute.image_digest/$PINNED_IMAGE_DIGEST"

VALUN_NODE_NAME=${VALUN_NODE_NAME:-valun-enclave}
VALUN_TLS_DOMAIN=${VALUN_TLS_DOMAIN:-${ENCLAVE_DOMAIN:-enclave.valun.tech}}
[[ $VALUN_TLS_DOMAIN =~ ^[a-zA-Z0-9.-]+$ ]] || die "Invalid TLS domain"
VALUN_PUBLIC_URL=${VALUN_PUBLIC_URL:-https://$VALUN_TLS_DOMAIN}
VALUN_ATTESTATION_AUDIENCE=${VALUN_ATTESTATION_AUDIENCE:-$VALUN_PUBLIC_URL}
VALUN_KMS_KEY_RESOURCE=$KMS_KEY
VALUN_WIF_AUDIENCE="//$POOL_PATH/providers/$PROVIDER"
VALUN_SEALED_STATE_GCS_BUCKET=$BUCKET
VALUN_SEALED_STATE_OBJECT=${VALUN_SEALED_STATE_OBJECT:-valun.db.enc}
[[ $VALUN_SEALED_STATE_OBJECT != seed.kms.bin ]] || die "Reserved object name"
VALUN_TLS_MODE=$TLS_MODE
metadata="tee-container-log-redirect=false,tee-restart-policy=Always,tee-image-reference=$IMAGE_REF"
for name in VALUN_NODE_NAME VALUN_PUBLIC_URL VALUN_ATTESTATION_AUDIENCE VALUN_ERGO_NODE_URL \
  VALUN_ERGO_MAINNET_PRIMARY VALUN_ERGO_MAINNET_SECONDARY VALUN_ERGO_MAINNET_EXPLORER \
  VALUN_KMS_KEY_RESOURCE VALUN_WIF_AUDIENCE VALUN_SEALED_STATE_GCS_BUCKET VALUN_SEALED_STATE_OBJECT \
  VALUN_TLS_DOMAIN VALUN_TLS_MODE VALUN_PUBLIC_PREVIEW_ONLY VALUN_KEEPER_INTERVAL_SEC VALUN_KEEPER_CUSHION_NANOERG \
  VALUN_OWNER_COLD_PUBKEY_HEX VALUN_L1_VAULT_NFT_ID VALUN_L1_ANCHOR_MODE VALUN_L1_MIN_CONFIRMATIONS
do
  value=${!name:-}
  [[ -n $value ]] || continue
  [[ $value != *,* && $value != *[[:cntrl:]]* ]] || die "Invalid metadata for $name"
  metadata+=",tee-env-$name=$value"
done

gc iam service-accounts describe "$SA" >/dev/null 2>&1 ||
  gc iam service-accounts create valun-enclave-vm-sa
gc artifacts repositories add-iam-policy-binding "$REPO" --location="$REGION" \
  --member="serviceAccount:$SA" --role=roles/artifactregistry.reader >/dev/null
gc projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:$SA" --role=roles/confidentialcomputing.workloadUser >/dev/null
gc kms keyrings describe "$RING" --location="$REGION" >/dev/null 2>&1 ||
  gc kms keyrings create "$RING" --location="$REGION"
kms=(--location="$REGION" --keyring="$RING")
gc kms keys describe "$KEY" "${kms[@]}" >/dev/null 2>&1 ||
  gc kms keys create "$KEY" "${kms[@]}" --purpose=encryption
gc storage buckets describe "gs://$BUCKET" >/dev/null 2>&1 ||
  gc storage buckets create "gs://$BUCKET" --location="$REGION" --uniform-bucket-level-access --public-access-prevention
[[ $(gc storage buckets describe "gs://$BUCKET" --format='value(projectNumber)' --raw) == "$PROJECT_NUMBER" ]] ||
  die "Bucket must belong to PROJECT_ID"
gc storage buckets update "gs://$BUCKET" --uniform-bucket-level-access --public-access-prevention

pool=(--location=global)
provider=(--location=global --workload-identity-pool="$WIF_POOL")
gc iam workload-identity-pools describe "$WIF_POOL" "${pool[@]}" >/dev/null 2>&1 ||
  gc iam workload-identity-pools create "$WIF_POOL" "${pool[@]}"
providers=$(gc iam workload-identity-pools providers list "${provider[@]}" --format='value(name)')
[[ -z $providers || $providers == "projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/$WIF_POOL/providers/$PROVIDER" ]] ||
  die "A dedicated single-provider pool is required"

# Retire the old writer while it still has permission to flush the final generation.
existing=$(gc compute instances list --filter="name=$VM" --format='value(zone.basename())')
if [[ -n $existing ]]; then
  [[ $existing == "$ZONE" ]] || die "Unexpected VM zone or duplicate VM"
  change=$(gc compute instances describe "$VM" --zone="$ZONE" --format=json |
    python3 -c '
import json, sys
instance = json.load(sys.stdin)
actual = {item["key"]: item["value"] for item in instance["metadata"]["items"]}
expected = dict(item.split("=", 1) for item in sys.argv[1].split(","))
if not actual.get("tee-image-reference", "").startswith(sys.argv[2]+"@"):
    sys.exit("Refusing to replace an unrelated VM")
for key in ("PUBLIC_URL", "SEALED_STATE_GCS_BUCKET", "SEALED_STATE_OBJECT", "KMS_KEY_RESOURCE"):
    name = "tee-env-VALUN_"+key
    if actual.get(name) != expected[name]:
        sys.exit("State identity changed. Restore the original "+name)
shield = instance.get("shieldedInstanceConfig", {})
if (instance["machineType"].split("/")[-1] != "c3-standard-4" or
    instance.get("confidentialInstanceConfig", {}).get("confidentialInstanceType") != "TDX" or
    instance.get("scheduling", {}).get("onHostMaintenance") != "TERMINATE" or
    not all(shield.get(k) for k in ("enableSecureBoot","enableVtpm","enableIntegrityMonitoring")) or
    actual != expected):
    print("replace")
' "$metadata" "$IMAGE")
  if [[ $change == replace ]]; then
    gc compute instances delete "$VM" --zone="$ZONE"
    existing=
  fi
fi
action=create-oidc
[[ -z $providers ]] || action=update-oidc
gc iam workload-identity-pools providers "$action" "$PROVIDER" "${provider[@]}" \
  --issuer-uri="https://confidentialcomputing.googleapis.com" \
  --allowed-audiences="https://sts.googleapis.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.hwmodel=assertion.hwmodel,attribute.dbgstat=assertion.dbgstat,attribute.secboot=string(assertion.secboot),attribute.swname=assertion.swname,attribute.image_digest=assertion.submods.container.image_digest" \
  --attribute-condition="assertion.hwmodel == 'GCP_INTEL_TDX' && assertion.swname == 'CONFIDENTIAL_SPACE' && assertion.dbgstat == 'disabled-since-boot' && assertion.secboot == true && int(assertion.swversion[0]) >= 261001 && assertion.submods.container.image_digest == '${PINNED_IMAGE_DIGEST}'"

# Replace only this pool's old digest grants. Audit inherited and custom roles too.
python3 - "$PROJECT_ID" "$REGION" "$RING" "$KEY" "$BUCKET" "$PRINCIPAL" "$SA" <<'PY'
import functools, json, os, subprocess, sys
project, region, ring, key, bucket, principal, sa = sys.argv[1:]
allow_owner = os.environ.get("ALLOW_PROJECT_OWNER_KMS_AUDIT", "0")
def gc(*args, with_project=True):
    cmd = ["gcloud", "--quiet"]
    if with_project:
        cmd.append("--project=" + project)
    cmd.extend(args)
    cmd.append("--format=json")
    result = subprocess.check_output(cmd)
    if not any(arg in args for arg in ("add-iam-policy-binding", "remove-iam-policy-binding")):
        return json.loads(result)

key_args = ["kms", "keys"]
key_id = [key, "--location="+region, "--keyring="+ring]
kms_role = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
for resource, identity, role in [
    (key_args, key_id, kms_role),
    (["storage", "buckets"], ["gs://"+bucket], "roles/storage.objectUser"),
]:
    policy = gc(*resource, "get-iam-policy", *identity)
    for binding in policy.get("bindings", []):
        if binding["role"] == role:
            for member in binding["members"]:
                if member != principal and member.startswith(principal.rsplit("/", 1)[0]+"/"):
                    gc(*resource, "remove-iam-policy-binding", *identity,
                       "--member="+member, "--role="+role)
    gc(*resource, "add-iam-policy-binding", *identity, "--member="+principal, "--role="+role)

@functools.lru_cache(None)
def decrypts(role):
    parts = role.split("/")
    if len(parts) == 2:
        info = gc("iam", "roles", "describe", role, with_project=False)
    else:
        info = gc("iam", "roles", "describe", parts[-1], "--"+parts[0][:-1]+"="+parts[1], with_project=False)
    return bool({"cloudkms.cryptoKeyVersions.useToDecrypt",
                 "cloudkms.cryptoKeyVersions.useToDecryptViaDelegation"}.intersection(info.get("includedPermissions", [])))

def audit(policy, on_key=False, on_project=False):
    found = False
    for binding in policy.get("bindings", []):
        members = binding["members"]
        if "serviceAccount:"+sa in members:
            if not (on_project and binding["role"] == "roles/confidentialcomputing.workloadUser"
                    and "condition" not in binding):
                sys.exit("VM service account has unexpected IAM grants: "+binding["role"])
        if decrypts(binding["role"]):
            if on_project and binding["role"] == "roles/owner" and allow_owner == "1":
                print("NOTE: standalone project roles/owner retains implicit KMS decrypt; in-enclave RAM-only ephemeral key binding prevents receipt forgery.", file=sys.stderr)
                continue
            if not (on_key and binding["role"] == kms_role and members == [principal]
                    and "condition" not in binding):
                sys.exit("Unexpected KMS decrypt grant: "+binding["role"])
            found = True
    if on_key and not found:
        sys.exit("Missing pinned KMS decrypt grant")

audit(gc(*key_args, "get-iam-policy", *key_id), on_key=True)
audit(gc("kms", "keyrings", "get-iam-policy", ring, "--location="+region))
ancestors = gc("projects", "get-ancestors", project)
if not any(a["type"] == "project" for a in ancestors):
    sys.exit("Incomplete project ancestry")
for ancestor in ancestors:
    audit(gc(ancestor["type"]+"s", "get-iam-policy", str(ancestor["id"])),
          on_project=(ancestor["type"] == "project"))
print("KMS IAM audit passed")
PY

# Isolate the tag from default-network ingress rules.
gc compute networks describe "$VM" >/dev/null 2>&1 ||
  gc compute networks create "$VM" --subnet-mode=custom
gc compute networks subnets describe "$VM" --region="$REGION" >/dev/null 2>&1 ||
  gc compute networks subnets create "$VM" --network="$VM" --region="$REGION" --range=10.88.0.0/24
gc compute addresses describe "$VM" --region="$REGION" >/dev/null 2>&1 ||
  gc compute addresses create "$VM" --region="$REGION"
ip=$(gc compute addresses describe "$VM" --region="$REGION" --format='value(address)')
ranges=0.0.0.0/0
ports=tcp:443
if [[ $CLOUDFLARE_ONLY == 1 ]]; then
  ranges="173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22"
elif [[ $TLS_MODE == acme && ${ENABLE_HTTP_01:-0} == 1 ]]; then
  ports+=,tcp:80
fi
firewall=(--allow="$ports" --source-ranges="$ranges" --target-tags=valun-enclave)
if gc compute firewall-rules describe "$VM" >/dev/null 2>&1; then
  gc compute firewall-rules update "$VM" "${firewall[@]}"
else
  gc compute firewall-rules create "$VM" --network="$VM" --direction=INGRESS "${firewall[@]}"
fi
if [[ -z $existing ]]; then
  gc compute instances create "$VM" --zone="$ZONE" --machine-type=c3-standard-4 \
    --confidential-compute-type=TDX \
    --maintenance-policy=TERMINATE --shielded-secure-boot --shielded-vtpm \
    --shielded-integrity-monitoring --image-family=confidential-space \
    --image-project=confidential-space-images --boot-disk-type=pd-balanced --boot-disk-size=20GB \
    --service-account="$SA" --scopes=cloud-platform \
    --network-interface="nic-type=GVNIC,subnet=$VM,address=$ip" \
    --tags=valun-enclave --metadata="$metadata"
fi
echo "Reserved IPv4 $ip. Verify live attestation and encrypted checkpoints before use."
