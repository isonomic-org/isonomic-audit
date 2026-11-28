resource "kubernetes_secret" "db" {
  metadata { name = "db" }
  data = {
    password = "supersecret-plaintext-value"
  }
}
resource "kubernetes_secret_v1" "api" {
  metadata { name = "api" }
  data = {
    api_key = "AKIAIOSFODNN7EXAMPLE"
  }
}
resource "kubernetes_secret" "tokens" {
  metadata { name = "tokens" }
  data = {
    token = "REDACTED-plaintext-token-value-goes-here"
  }
}