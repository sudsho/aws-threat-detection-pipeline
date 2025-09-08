resource "aws_guardduty_detector" "main" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"

  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = false
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }
}

# Optional: a small filter that suppresses very low-severity recon hits in
# dev so we are not paged on every random scanner.
resource "aws_guardduty_filter" "suppress_low_recon_dev" {
  count = var.environment == "dev" ? 1 : 0

  name        = "${var.name_prefix}-suppress-low-recon"
  detector_id = aws_guardduty_detector.main.id
  rank        = 1
  action      = "ARCHIVE"

  finding_criteria {
    criterion {
      field  = "type"
      equals = ["Recon:EC2/Portscan"]
    }

    criterion {
      field                 = "severity"
      less_than_or_equal    = "2"
    }
  }
}
