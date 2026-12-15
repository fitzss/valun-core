output "external_ipv4" {
  value = google_compute_address.enclave.address
}

output "image_reference" {
  value = local.image
}

output "kms_key_resource" {
  value = google_kms_crypto_key.seed.id
}

output "wif_audience" {
  value = local.env.VALUN_WIF_AUDIENCE
}

output "sealed_state_bucket" {
  value = google_storage_bucket.state.name
}

output "release_principal" {
  value = local.member
}
