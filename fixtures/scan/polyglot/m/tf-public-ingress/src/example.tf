ingress {
  from_port = 22
  to_port = 22
  protocol = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
ingress {
  from_port = 3306
  to_port = 3306
  protocol = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_security_group_rule" "open" {
  type = "ingress"
  from_port = 5432
  to_port = 5432
  cidr_blocks = ["0.0.0.0/0"]
}
vpc_config {
  endpoint_public_access = true
  subnet_ids = var.subnets
}