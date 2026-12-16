terraform {
  required_version = ">= 1.4"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = local.region
  zone    = var.zone
}

locals {
  name   = "valun-enclave"
  region = replace(var.zone, "/-[a-z]$/", "")
  image  = "${local.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.image.repository_id}/valun-core@${var.pinned_image_digest}"
  pool   = "projects/${data.google_project.current.number}/locations/global/workloadIdentityPools/${google_iam_workload_identity_pool.enclave.workload_identity_pool_id}"
  member = "principalSet://iam.googleapis.com/${local.pool}/attribute.image_digest/${var.pinned_image_digest}"
  url    = lookup(var.public_env, "VALUN_PUBLIC_URL", "https://${var.tls_domain}")
  env = merge({
    VALUN_NODE_NAME               = local.name
    VALUN_PUBLIC_URL              = local.url
    VALUN_ATTESTATION_AUDIENCE    = local.url
    VALUN_KMS_KEY_RESOURCE        = google_kms_crypto_key.seed.id
    VALUN_WIF_AUDIENCE            = "//iam.googleapis.com/${local.pool}/providers/${google_iam_workload_identity_pool_provider.attestation.workload_identity_pool_provider_id}"
    VALUN_SEALED_STATE_GCS_BUCKET = google_storage_bucket.state.name
    VALUN_SEALED_STATE_OBJECT     = "valun.db.enc"
    VALUN_TLS_DOMAIN              = var.tls_domain
    VALUN_TLS_MODE                = "origin"
  }, var.public_env)
  cloudflare = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"
  ]
}

resource "google_project_service" "api" {
  for_each = toset([
    "compute.googleapis.com", "confidentialcomputing.googleapis.com",
    "artifactregistry.googleapis.com", "cloudkms.googleapis.com", "iamcredentials.googleapis.com",
    "sts.googleapis.com", "storage.googleapis.com", "iam.googleapis.com", "cloudresourcemanager.googleapis.com"
  ])
  service            = each.value
  disable_on_destroy = false
}

data "google_project" "current" {
  project_id = var.project_id
  depends_on = [google_project_service.api]
}

resource "google_artifact_registry_repository" "image" {
  location      = local.region
  repository_id = local.name
  format        = "DOCKER"
  depends_on    = [google_project_service.api]
}

resource "google_service_account" "vm" {
  account_id = "valun-enclave-vm-sa"
  depends_on = [google_project_service.api]
}

resource "google_artifact_registry_repository_iam_member" "reader" {
  location   = local.region
  repository = google_artifact_registry_repository.image.repository_id
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.vm.email}"
}

resource "google_project_iam_member" "attestation_workload_user" {
  project = var.project_id
  role    = "roles/confidentialcomputing.workloadUser"
  member  = "serviceAccount:${google_service_account.vm.email}"
}

resource "google_kms_key_ring" "enclave" {
  name       = local.name
  location   = local.region
  depends_on = [google_project_service.api]
}

resource "google_kms_crypto_key" "seed" {
  name     = "valun-seed"
  key_ring = google_kms_key_ring.enclave.id
  purpose  = "ENCRYPT_DECRYPT"
  lifecycle {
    prevent_destroy = true
  }
}

resource "google_iam_workload_identity_pool" "enclave" {
  workload_identity_pool_id = local.name
  depends_on                = [google_project_service.api]
}

resource "google_iam_workload_identity_pool_provider" "attestation" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.enclave.workload_identity_pool_id
  workload_identity_pool_provider_id = "valun-attestation"
  attribute_mapping = {
    "google.subject"         = "assertion.sub"
    "attribute.hwmodel"      = "assertion.hwmodel"
    "attribute.dbgstat"      = "assertion.dbgstat"
    "attribute.secboot"      = "string(assertion.secboot)"
    "attribute.swname"       = "assertion.swname"
    "attribute.image_digest" = "assertion.submods.container.image_digest"
  }
  attribute_condition = "assertion.hwmodel == 'GCP_INTEL_TDX' && assertion.swname == 'CONFIDENTIAL_SPACE' && assertion.dbgstat == 'disabled-since-boot' && assertion.secboot == true && int(assertion.swversion[0]) >= 261200 && assertion.submods.container.image_digest == '${var.pinned_image_digest}'"
  oidc {
    issuer_uri        = "https://confidentialcomputing.googleapis.com"
    allowed_audiences = ["https://sts.googleapis.com"]
  }
}

resource "google_kms_crypto_key_iam_binding" "release" {
  crypto_key_id = google_kms_crypto_key.seed.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  members       = [local.member]
  depends_on    = [google_iam_workload_identity_pool_provider.attestation]
}

resource "google_storage_bucket" "state" {
  name                        = coalesce(var.bucket_name, "${var.project_id}-valun-sealed")
  location                    = upper(local.region)
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  depends_on                  = [google_project_service.api]
  lifecycle {
    prevent_destroy = true
  }
}

resource "google_storage_bucket_iam_binding" "state" {
  bucket     = google_storage_bucket.state.name
  role       = "roles/storage.objectUser"
  members    = [local.member]
  depends_on = [google_iam_workload_identity_pool_provider.attestation]
}

resource "google_compute_network" "enclave" {
  name                    = local.name
  auto_create_subnetworks = false
  depends_on              = [google_project_service.api]
}

resource "google_compute_subnetwork" "enclave" {
  name          = local.name
  region        = local.region
  ip_cidr_range = "10.88.0.0/24"
  network       = google_compute_network.enclave.id
}

resource "google_compute_address" "enclave" {
  name       = local.name
  region     = local.region
  depends_on = [google_project_service.api]
}

resource "google_compute_firewall" "https" {
  name          = local.name
  network       = google_compute_network.enclave.id
  direction     = "INGRESS"
  target_tags   = [local.name]
  source_ranges = var.cloudflare_only ? local.cloudflare : ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["8443"]
  }
}

resource "terraform_data" "pin" {
  triggers_replace = var.pinned_image_digest
}

resource "google_compute_instance" "enclave" {
  name         = local.name
  zone         = var.zone
  machine_type = "c3-standard-4"
  tags         = [local.name]

  confidential_instance_config {
    confidential_instance_type = "TDX"
  }
  scheduling {
    on_host_maintenance = "TERMINATE"
  }
  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
  boot_disk {
    initialize_params {
      image = "projects/confidential-space-images/global/images/family/confidential-space"
      size  = 20
      type  = "pd-balanced"
    }
  }
  network_interface {
    nic_type   = "GVNIC"
    subnetwork = google_compute_subnetwork.enclave.id
    access_config {
      nat_ip = google_compute_address.enclave.address
    }
  }
  service_account {
    email  = google_service_account.vm.email
    scopes = ["cloud-platform"]
  }
  metadata = merge({
    "tee-container-log-redirect" = "false"
    "tee-restart-policy"         = "Always"
    "tee-image-reference"        = local.image
  }, { for k, v in local.env : "tee-env-${k}" => v })

  lifecycle {
    replace_triggered_by = [terraform_data.pin]
  }
  depends_on = [
    google_compute_firewall.https, google_artifact_registry_repository_iam_member.reader,
    google_project_iam_member.attestation_workload_user,
    google_kms_crypto_key_iam_binding.release, google_storage_bucket_iam_binding.state
  ]
}
