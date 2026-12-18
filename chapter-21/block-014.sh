export AWS_REGION=ap-south-1
export BEDROCK_MODEL_ID="<a model or inference profile enabled in your account>"
python challenge_assumptions.py --config assumptions.yaml --summary out/summary.json
