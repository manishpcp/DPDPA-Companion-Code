CREATE EXTERNAL TABLE IF NOT EXISTS inquiry_index (
  category string, name string, sha256 string, size bigint,
  collected_at string, source_ref string, s3_key string
)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
LOCATION 's3://<your-evidence-bucket>/inquiries/<INQUIRY_ID>/index/';
