variable "aws_region" {
  description = "배포할 AWS 리전"
  type        = string
  default     = "ap-northeast-2"
}

variable "project_name" {
  description = "리소스 이름 및 태그 접두사"
  type        = string
  default     = "sec-portfolio"
}

variable "vpc_cidr" {
  description = "3-Tier VPC 전체 CIDR 블록"
  type        = string
  default     = "10.0.0.0/16"
}

variable "azs" {
  description = "사용할 가용 영역 2개 (서울 리전)"
  type        = list(string)
  default     = ["ap-northeast-2a", "ap-northeast-2c"]
}

variable "public_subnet_cidrs" {
  description = "Public 서브넷 CIDR (ALB 위치)"
  type        = list(string)
  default     = ["10.0.1.0/24", "10.0.2.0/24"]
}

variable "private_app_subnet_cidrs" {
  description = "Private App 서브넷 CIDR (EC2/App 위치)"
  type        = list(string)
  default     = ["10.0.11.0/24", "10.0.12.0/24"]
}

variable "private_db_subnet_cidrs" {
  description = "Private DB 서브넷 CIDR (RDS 위치)"
  type        = list(string)
  default     = ["10.0.21.0/24", "10.0.22.0/24"]
}