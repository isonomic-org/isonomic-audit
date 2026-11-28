module "vpc" {
  source = "github.com/terraform-aws-modules/terraform-aws-vpc"
}
module "k8s" {
  source = "git::https://github.com/some-org/k8s-module.git"
}
module "iam" {
  source = "git::ssh://git@github.com/org/iam.git?ref=main"
}
module "registry" {
  source = "terraform-aws-modules/eks/aws"
}
module "external" {
  source = "https://example.com/modules/foo.tar.gz"
}