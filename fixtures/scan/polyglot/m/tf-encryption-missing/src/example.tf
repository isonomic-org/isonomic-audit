resource "aws_s3_bucket" "logs" {
  bucket = "my-logs"
}
resource "aws_db_instance" "db" {
  engine = "postgres"
}
resource "aws_rds_cluster" "main" {
  engine = "aurora-postgresql"
}
resource "aws_ebs_volume" "data" {
  size = 100
}
resource "aws_dynamodb_table" "users" {
  name = "users"
  hash_key = "id"
}
resource "aws_sns_topic" "alerts" {
  name = "alerts"
}
resource "aws_sqs_queue" "jobs" {
  name = "jobs"
}
resource "aws_elasticache_replication_group" "cache" {
  replication_group_id = "cache"
}