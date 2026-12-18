export AWS_REGION=ap-south-1
export BEDROCK_MODEL_ID="<model-id-available-in-your-region>"
python dpa_review.py --dpa signalDeck_dpa.txt --checklist checklist.json --out review.json
