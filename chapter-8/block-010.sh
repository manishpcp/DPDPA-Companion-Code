export AWS_REGION="${AWS_REGION:-ap-south-1}"
export CANDIDATES_FILE="./candidates.txt"
export TARGETS_FILE="./erasure_targets.json"
export DRY_RUN=true
python3 erasure_orchestrator.py

# Live run only after the dry-run counts are reviewed and the batch is approved:
export DRY_RUN=false
export APPROVAL_TICKET="${CHANGE_TICKET_ID}"
python3 erasure_orchestrator.py
