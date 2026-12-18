export AWS_REGION=ap-south-1 ALLOWED_REGIONS=ap-south-1,ap-south-2
python3 evidence_collector.py --mode daily --out ./evidence-out          # local dry run
python3 evidence_collector.py --mode monthly                              # needs EVIDENCE_BUCKET and EVIDENCE_KMS_KEY_ARN
