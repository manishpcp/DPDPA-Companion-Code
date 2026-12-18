data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  bucket_name      = "${var.name_prefix}-${data.aws_caller_identity.current.account_id}-${var.bucket_region}"
  cur_source_arn   = "arn:${data.aws_partition.current.partition}:cur:us-east-1:${data.aws_caller_identity.current.account_id}:definition/*"
  results_location = "s3://${aws_s3_bucket.reporting.id}/${var.results_prefix}/heatmap/"

  # Order must match the CSV written by penalty_exposure_model.py
  heatmap_columns = [
    "run_id", "run_timestamp_utc", "obligation_id", "obligation_name", "act_ref",
    "ceiling_inr_crore", "annual_probability_any_action", "mean_penalty_per_action_inr_crore",
    "likelihood_score", "impact_score", "mean_annual_penalty_inr_crore",
    "p95_annual_penalty_inr_crore", "p99_annual_penalty_inr_crore",
    "mean_annual_ancillary_inr_crore", "share_of_portfolio_mean_pct",
  ]

  qs_columns = [
    { name = "run_id", type = "STRING" },
    { name = "run_timestamp_utc", type = "STRING" },
    { name = "obligation_id", type = "STRING" },
    { name = "obligation_name", type = "STRING" },
    { name = "act_ref", type = "STRING" },
    { name = "ceiling_inr_crore", type = "DECIMAL" },
    { name = "annual_probability_any_action", type = "DECIMAL" },
    { name = "mean_penalty_per_action_inr_crore", type = "DECIMAL" },
    { name = "likelihood_score", type = "INTEGER" },
    { name = "impact_score", type = "INTEGER" },
    { name = "mean_annual_penalty_inr_crore", type = "DECIMAL" },
    { name = "p95_annual_penalty_inr_crore", type = "DECIMAL" },
    { name = "p99_annual_penalty_inr_crore", type = "DECIMAL" },
    { name = "mean_annual_ancillary_inr_crore", type = "DECIMAL" },
    { name = "share_of_portfolio_mean_pct", type = "DECIMAL" },
  ]
}

# ----------------------------- Storage ------------------------------------ #
resource "aws_s3_bucket" "reporting" {
  bucket = local.bucket_name
  tags   = var.tags
}

resource "aws_s3_bucket_public_access_block" "reporting" {
  bucket                  = aws_s3_bucket.reporting.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "reporting" {
  bucket = aws_s3_bucket.reporting.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "reporting" {
  bucket = aws_s3_bucket.reporting.id
  versioning_configuration {
    status = "Enabled"
  }
}

# SSE-S3 is used because CUR delivery support for SSE-KMS buckets should be verified
# in current AWS documentation before switching.
resource "aws_s3_bucket_server_side_encryption_configuration" "reporting" {
  bucket = aws_s3_bucket.reporting.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "reporting" {
  bucket = aws_s3_bucket.reporting.id

  rule {
    id     = "expire-athena-results"
    status = "Enabled"
    filter {
      prefix = "athena-results/"
    }
    expiration {
      days = 30
    }
  }

  rule {
    id     = "expire-noncurrent-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
}

data "aws_iam_policy_document" "reporting" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.reporting.arn, "${aws_s3_bucket.reporting.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid       = "CurReadBucketMetadata"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl", "s3:GetBucketPolicy"]
    resources = [aws_s3_bucket.reporting.arn]
    principals {
      type        = "Service"
      identifiers = ["billingreports.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:SourceArn"
      values   = [local.cur_source_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid       = "CurWriteReports"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.reporting.arn}/${var.cur_s3_prefix}/*"]
    principals {
      type        = "Service"
      identifiers = ["billingreports.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:SourceArn"
      values   = [local.cur_source_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_s3_bucket_policy" "reporting" {
  bucket     = aws_s3_bucket.reporting.id
  policy     = data.aws_iam_policy_document.reporting.json
  depends_on = [aws_s3_bucket_public_access_block.reporting]
}

# --------------------- Cost and Usage Report (us-east-1 API) --------------- #
resource "aws_cur_report_definition" "this" {
  count    = var.enable_cur ? 1 : 0
  provider = aws.cur

  report_name                = var.cur_report_name
  time_unit                  = "DAILY"
  format                     = "Parquet"
  compression                = "Parquet"
  additional_schema_elements = ["RESOURCES"]
  s3_bucket                  = aws_s3_bucket.reporting.id
  s3_prefix                  = var.cur_s3_prefix
  s3_region                  = var.bucket_region
  additional_artifacts       = ["ATHENA"]
  report_versioning          = "OVERWRITE_REPORT"
  refresh_closed_reports     = true

  depends_on = [aws_s3_bucket_policy.reporting]
}

# ------------------------------ Athena / Glue ------------------------------ #
resource "aws_athena_workgroup" "risk" {
  name = var.name_prefix

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true

    result_configuration {
      output_location = "s3://${aws_s3_bucket.reporting.id}/athena-results/"
      encryption_configuration {
        encryption_option = "SSE_S3"
      }
    }
  }

  tags = var.tags
}

resource "aws_glue_catalog_database" "risk" {
  name = var.glue_database_name
}

resource "aws_glue_catalog_table" "heatmap" {
  name          = "penalty_heatmap"
  database_name = aws_glue_catalog_database.risk.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    EXTERNAL                 = "TRUE"
    classification           = "csv"
    "skip.header.line.count" = "1"
  }

  storage_descriptor {
    location      = local.results_location
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      serialization_library = "org.apache.hadoop.hive.serde2.OpenCSVSerde"
      parameters = {
        separatorChar = ","
        quoteChar     = "\""
        escapeChar    = "\\"
      }
    }

    dynamic "columns" {
      for_each = local.heatmap_columns
      content {
        name = columns.value
        type = "string"
      }
    }
  }
}

# -------------------------------- QuickSight ------------------------------- #
resource "aws_quicksight_data_source" "athena" {
  count          = var.enable_quicksight ? 1 : 0
  aws_account_id = data.aws_caller_identity.current.account_id
  data_source_id = "${var.name_prefix}-athena"
  name           = "DPDPA penalty exposure (Athena)"
  type           = "ATHENA"

  parameters {
    athena {
      work_group = aws_athena_workgroup.risk.name
    }
  }

  permission {
    principal = var.quicksight_principal_arn
    actions = [
      "quicksight:DescribeDataSource",
      "quicksight:DescribeDataSourcePermissions",
      "quicksight:PassDataSource",
    ]
  }

  lifecycle {
    precondition {
      condition     = var.quicksight_principal_arn != ""
      error_message = "Set quicksight_principal_arn when enable_quicksight is true."
    }
  }

  tags = var.tags
}

resource "aws_quicksight_data_set" "heatmap" {
  count          = var.enable_quicksight ? 1 : 0
  aws_account_id = data.aws_caller_identity.current.account_id
  data_set_id    = "${var.name_prefix}-heatmap"
  name           = "DPDPA penalty exposure heatmap (latest run)"
  import_mode    = "SPICE"

  physical_table_map {
    physical_table_map_id = "heatmap-latest"

    custom_sql {
      data_source_arn = aws_quicksight_data_source.athena[0].arn
      name            = "heatmap_latest"
      sql_query       = <<-SQL
        SELECT run_id, run_timestamp_utc, obligation_id, obligation_name, act_ref,
               CAST(ceiling_inr_crore AS double) AS ceiling_inr_crore,
               CAST(annual_probability_any_action AS double) AS annual_probability_any_action,
               CAST(mean_penalty_per_action_inr_crore AS double) AS mean_penalty_per_action_inr_crore,
               CAST(likelihood_score AS integer) AS likelihood_score,
               CAST(impact_score AS integer) AS impact_score,
               CAST(mean_annual_penalty_inr_crore AS double) AS mean_annual_penalty_inr_crore,
               CAST(p95_annual_penalty_inr_crore AS double) AS p95_annual_penalty_inr_crore,
               CAST(p99_annual_penalty_inr_crore AS double) AS p99_annual_penalty_inr_crore,
               CAST(mean_annual_ancillary_inr_crore AS double) AS mean_annual_ancillary_inr_crore,
               CAST(share_of_portfolio_mean_pct AS double) AS share_of_portfolio_mean_pct
        FROM "${aws_glue_catalog_database.risk.name}"."${aws_glue_catalog_table.heatmap.name}"
        WHERE run_timestamp_utc = (
          SELECT max(run_timestamp_utc)
          FROM "${aws_glue_catalog_database.risk.name}"."${aws_glue_catalog_table.heatmap.name}"
        )
      SQL

      dynamic "columns" {
        for_each = local.qs_columns
        content {
          name = columns.value.name
          type = columns.value.type
        }
      }
    }
  }

  permissions {
    principal = var.quicksight_principal_arn
    actions = [
      "quicksight:DescribeDataSet",
      "quicksight:DescribeDataSetPermissions",
      "quicksight:PassDataSet",
      "quicksight:DescribeIngestion",
      "quicksight:ListIngestions",
      "quicksight:UpdateDataSet",
      "quicksight:DeleteDataSet",
      "quicksight:CreateIngestion",
      "quicksight:CancelIngestion",
      "quicksight:UpdateDataSetPermissions",
    ]
  }

  tags = var.tags
}
