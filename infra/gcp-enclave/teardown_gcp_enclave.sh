#!/usr/bin/env bash
set -euo pipefail
: "${PROJECT_ID:?Set PROJECT_ID}"
ZONE=${ZONE:-us-central1-a}
REGION=${ZONE%-*}
VM=valun-enclave
BUCKET=${VALUN_SEALED_STATE_GCS_BUCKET:-$PROJECT_ID-valun-sealed}
SA="valun-enclave-vm-sa@$PROJECT_ID.iam.gserviceaccount.com"
gc() { gcloud --quiet --project="$PROJECT_ID" "$@"; }
purge=0
if [[ $# != 0 ]]; then
  [[ $# == 1 && $1 == --purge-all ]] || { echo "Usage: $0 [--purge-all]" >&2; exit 2; }
  [[ $BUCKET =~ ^[a-z0-9][a-z0-9._-]+$ ]] || exit 2
  echo "Purge deletes ALL images in $VM, WIF pool, VM account, gs://$BUCKET and its seed and state."
  echo "Losing the seed can permanently prevent recovery. KMS versions require separate scheduled destruction."
  read -r -p "Type PURGE $PROJECT_ID $BUCKET to continue: " answer
  [[ $answer == "PURGE $PROJECT_ID $BUCKET" ]] || exit 1
  purge=1
fi

# Ignore only explicit not-found responses. Permissions and API failures must surface.
delete_if_present() {
  local resource=$1 description
  shift
  local -a parts
  read -r -a parts <<< "$resource"
  if description=$(gc "${parts[@]}" describe "$@" 2>&1); then
    gc "${parts[@]}" delete "$@"
  elif ! grep -Eiq 'NOT_FOUND|was not found|does not exist|HTTPError 404' <<< "$description"; then
    echo "$description" >&2
    return 1
  fi
}
delete_if_present "compute instances" "$VM" --zone="$ZONE"
delete_if_present "compute firewall-rules" "$VM"
delete_if_present "compute addresses" "$VM" --region="$REGION"
delete_if_present "compute networks subnets" "$VM" --region="$REGION"
delete_if_present "compute networks" "$VM"
if (( purge )); then
  delete_if_present "artifacts repositories" "$VM" --location="$REGION"
  delete_if_present "iam workload-identity-pools" "$VM" --location=global
  delete_if_present "iam service-accounts" "$SA"
  number=$(gc projects describe "$PROJECT_ID" --format='value(projectNumber)')
  [[ -n $number && $(gc storage buckets describe "gs://$BUCKET" --raw --format='value(projectNumber)') == "$number" ]] ||
    { echo "Cannot verify bucket ownership" >&2; exit 1; }
  gc storage rm --recursive "gs://$BUCKET"
  echo "KMS key retained. Schedule version destruction separately after recovery review."
else
  echo "Retained encrypted state, KMS, registry, WIF pool and service account."
fi
