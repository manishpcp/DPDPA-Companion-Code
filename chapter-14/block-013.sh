export AWS_REGION=ap-south-1
export BEDROCK_MODEL_ID="<model-id-available-in-your-region>"
python grievance_cluster.py --input tickets.jsonl --output clusters.json
