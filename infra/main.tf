# =============================================================================
# TP8 - INFRASTRUCTURE VOLONTAIREMENT VULNERABLE
# =============================================================================
# Support pedagogique pour Checkov.
# Analyse statique uniquement.
# NE PAS DEPLOYER - NE PAS EXECUTER TERRAFORM APPLY.
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "esiea-python-insecure-app"
  region  = "europe-west1"
}

# =============================================================================
# 1. STOCKAGE GCS
# =============================================================================
# Erreurs volontaires :
# - Suppression forcee autorisee.
# - Gestion uniforme des permissions desactivee.
# - Versioning absent.
# - Acces public autorise.
# =============================================================================

resource "google_storage_bucket" "app_uploads" {
  name          = "esiea-python-insecure-app-uploads"
  location      = "EU"
  force_destroy = true

  uniform_bucket_level_access = false
}

resource "google_storage_bucket_iam_member" "public_access" {
  bucket = google_storage_bucket.app_uploads.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

# =============================================================================
# 2. PARE-FEU VPC
# =============================================================================
# Erreur volontaire : SSH accessible depuis tout Internet.
# =============================================================================

resource "google_compute_firewall" "allow_ssh_world" {
  name    = "python-app-allow-ssh"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["0.0.0.0/0"]
}

# =============================================================================
# 3. CLOUD SQL - POSTGRESQL
# =============================================================================
# Erreurs volontaires :
# - Adresse IP publique.
# - Connexions non chiffrees autorisees.
# - Acces depuis tout Internet.
# - Sauvegardes desactivees.
# =============================================================================

resource "google_sql_database_instance" "app_db" {
  name             = "python-app-postgres-prod"
  database_version = "POSTGRES_15"
  region           = "europe-west1"

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = true
      require_ssl  = false

      authorized_networks {
        name  = "all-internet"
        value = "0.0.0.0/0"
      }
    }

    backup_configuration {
      enabled = false
    }
  }
}
