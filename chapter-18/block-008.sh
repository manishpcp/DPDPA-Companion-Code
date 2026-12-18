export ALLOWED_HOST_SUFFIXES=".<vendor-domain-1>,.<vendor-domain-2>"   # hosts already in the register
export BEDROCK_INFERENCE_PROFILE_ID="<profile-or-model-id-you-plan-to-use>"
export OUTPUT_DIR="./scan-output"
python3 residency_scan.py   # exit code 2 means at least one HIGH finding
