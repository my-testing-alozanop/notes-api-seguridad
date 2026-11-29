# =====================================================================
# CONFIGURACION INSEGURA INTENCIONAL - SOLO LABORATORIO - NO APLICAR
# Se usa unicamente para analisis estatico con Checkov (seccion 3.6 b).
# La version corregida esta en infra/corregido/main.tf
# =====================================================================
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
  type    = string
  default = "vpc-00000000000000000" # ficticio
}

resource "aws_security_group" "notes_api" {
  name   = "notes-api-sg"
  vpc_id = var.vpc_id

  # INSEGURO: SSH abierto a todo Internet
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # INSEGURO: la API expuesta directamente a Internet por HTTP sin cifrar
  ingress {
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # INSEGURO: todo el trafico saliente permitido
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
