# Version CORREGIDA de infra/lab-inseguro/main.tf
# No se aprovisiona nada: solo se valida con Checkov (terraform no necesita ejecutarse).
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

variable "vpc_id" {
  description = "VPC donde vive la API (valor ficticio de laboratorio)"
  type        = string
  default     = "vpc-00000000000000000"
}

variable "subnet_id" {
  description = "Subred privada de la API (valor ficticio de laboratorio)"
  type        = string
  default     = "subnet-00000000000000000"
}

variable "vpc_cidr" {
  description = "Rango interno de la VPC (balanceador interno y endpoints privados)"
  type        = string
  default     = "10.0.0.0/16"
}

variable "admin_cidr" {
  description = "Red de administracion/VPN autorizada para SSH"
  type        = string
  default     = "10.10.0.0/24"
}

resource "aws_security_group" "notes_api" {
  name        = "notes-api-sg"
  description = "Notes API: HTTPS solo desde la VPC y SSH solo desde la VPN de administracion"
  vpc_id      = var.vpc_id

  # CORREGIDO: SSH solo desde la red de administracion (antes 0.0.0.0/0)
  ingress {
    description = "SSH desde la VPN de administracion"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  # CORREGIDO: la API solo recibe HTTPS del balanceador interno (antes 8000 desde Internet)
  ingress {
    description = "HTTPS desde el balanceador interno"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  # CORREGIDO: salida restringida a HTTPS dentro de la VPC (antes todo a 0.0.0.0/0)
  egress {
    description = "HTTPS hacia endpoints privados de la VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

# El SG queda asociado a la interfaz de red de la API (no queda huerfano).
resource "aws_network_interface" "notes_api" {
  description     = "ENI de la Notes API"
  subnet_id       = var.subnet_id
  security_groups = [aws_security_group.notes_api.id]
}
