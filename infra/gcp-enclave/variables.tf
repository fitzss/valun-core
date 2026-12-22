variable "project_id" {
  type = string
}

variable "zone" {
  type    = string
  default = "us-central1-a"
}

variable "pinned_image_digest" {
  type = string
  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.pinned_image_digest))
    error_message = "Supply a lowercase SHA-256 image digest."
  }
}

variable "tls_domain" {
  type    = string
  default = "enclave.valun.tech"
  validation {
    condition     = can(regex("^[A-Za-z0-9.-]+$", var.tls_domain))
    error_message = "Supply a DNS hostname."
  }
}

variable "cloudflare_only" {
  type    = bool
  default = true
}

check "cloudflare_only_origin" {
  assert {
    condition     = var.cloudflare_only
    error_message = "Production origin TLS requires Cloudflare-only ingress."
  }
}

variable "bucket_name" {
  type    = string
  default = null
}

variable "public_env" {
  description = "Optional public launcher overrides. Infrastructure-owned fields are fixed."
  type        = map(string)
  default     = {}
  validation {
    condition = alltrue([for key, value in var.public_env : contains([
      "VALUN_NODE_NAME", "VALUN_PUBLIC_URL", "VALUN_ATTESTATION_AUDIENCE",
      "VALUN_ERGO_NODE_URL", "VALUN_ERGO_MAINNET_PRIMARY", "VALUN_ERGO_MAINNET_SECONDARY",
      "VALUN_ERGO_MAINNET_EXPLORER", "VALUN_SEALED_STATE_OBJECT", "VALUN_TLS_MODE",
      "VALUN_PUBLIC_PREVIEW_ONLY", "VALUN_KEEPER_INTERVAL_SEC", "VALUN_KEEPER_CUSHION_NANOERG",
      "VALUN_OWNER_COLD_PUBKEY_HEX", "VALUN_L1_VAULT_NFT_ID", "VALUN_L1_ANCHOR_MODE",
      "VALUN_L1_MIN_CONFIRMATIONS"
    ], key) && length(value) > 0 && !can(regex("[,[:cntrl:]]", value))])
    error_message = "Only nonempty public launcher variables from the whitelist are allowed."
  }
  validation {
    condition = (
      lookup(var.public_env, "VALUN_SEALED_STATE_OBJECT", "") != "seed.kms.bin" &&
      contains(["acme", "origin", "off"], lookup(var.public_env, "VALUN_TLS_MODE", "origin"))
      && lookup(var.public_env, "VALUN_TLS_MODE", "origin") == "origin"
    )
    error_message = "Use a separate SQLite object and a valid TLS mode."
  }
}
